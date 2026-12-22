/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * tdns-mp Config: wraps a pointer to tdns.Config, adds MP-specific state.
 * MainInit and StartMPSigner are receiver methods on this type.
 */
package tdnsmp

import (
	"context"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/johanix/tdns-transport/v2/transport"
	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Config wraps a pointer to the tdns.Config (typically &tdns.Conf)
// and adds MP-specific configuration and internal state.
//
// Using a pointer ensures that tdns code accessing the global
// tdns.Conf sees the same state as tdns-mp code.
type Config struct {
	*tdns.Config
	InternalMp InternalMpConf
}

// MpConfig returns the tdns-mp-side parse of the multi-provider
// config. This is the runtime source of truth for all MP config
// accessors. Returns nil if no multi-provider: block is present in
// the config (or if ParseConfig has not yet run).
func (conf *Config) MpConfig() *MultiProviderConf {
	return conf.InternalMp.mpConfig.Load()
}

// SetMpConfig installs the tdns-mp-side parse as the runtime MP config
// and mirrors it into the package-level WiredMpConfig(). The config
// parser hook calls it on every ParseConfig, including reloads, while
// the refresh callbacks read MpConfig() concurrently; the atomic pointer
// is what keeps that from being a data race.
func (conf *Config) SetMpConfig(mp *MultiProviderConf) {
	conf.InternalMp.mpReport.Store(mpConfWithoutKeys(mp))
	conf.InternalMp.mpConfig.Store(mp)
	wiredMpConfig.Store(mp)
}

// RegisterMPRefreshCallbacks appends tdns-mp PreRefresh/PostRefresh
// closures to all MP zones that don't already have them. Called at
// startup and after every zone reload (SIGHUP / "config reload-zones")
// via the PostParseZonesHook. A zone has them once per ZoneData: one a
// reload removed and a later one added back is a new ZoneData, and gets
// them again (tdns-mp #396).
func (conf *Config) RegisterMPRefreshCallbacks() {
	// A zone that leaves the configuration takes its serials with it
	// (design rule 3): at the start, and after every zone reload, which
	// has removed it from tdns's zones by now. What its turns kept of its
	// reconciliation goes too, even if its serials could not be dropped: a
	// zone added back starts afresh.
	conf.pruneInstructions()
	conf.InternalMp.reconciles.prune(inMPConfig)
	// the zones this parse found (#401), and nothing of tdns-mp's keeps a
	// removed or replaced ZoneData alive
	conf.InternalMp.mpZones.refresh()
	Zones.Prune()
	conf.InternalMp.refreshRegistered.prune()
	conf.InternalMp.onFirstLoadRegistered.prune()
	conf.InternalMp.firstLoadSetUp.prune()
	conf.InternalMp.agentFirstLoad.prune()
	for _, zoneName := range conf.mpZoneNames() {
		if zd, ok := Zones.Get(zoneName); ok {
			conf.registerRefreshCallbacks(zd)
		}
	}
}

// inMPConfig: tdns holds the zone as multi-provider, so it is in this
// agent's configuration. A zone a reload removed is not, even while its
// serials outlive it because they could not be dropped.
func inMPConfig(zone string) bool {
	zd, ok := tdns.Zones.Get(zone)
	return ok && zd.Option(tdns.OptMultiProvider)
}

// registerRefreshCallbacks appends tdns-mp's PreRefresh/PostRefresh closures
// to an MP zone, once per ZoneData.
func (conf *Config) registerRefreshCallbacks(zd *MPZoneData) {
	if !zd.Options[tdns.OptMultiProvider] || !conf.InternalMp.refreshRegistered.first(zd.ZoneData) {
		return
	}
	tm := conf.InternalMp.MPTransport
	msgQs := conf.InternalMp.MsgQs
	// Wire SyncQ on every MP zone so PostRefresh can send without blocking
	if zd.SyncQ == nil {
		zd.SyncQ = conf.InternalMp.SyncQ
	}
	// The closure looks up conf.MpConfig() at invocation rather than
	// capturing the current pointer, so PostParseConfigHook can
	// replace the parsed MultiProviderConf on reload (SIGHUP) without
	// leaving these callbacks pointing at a stale copy. It acts only
	// while its zone is the one tdns holds: a refresh still running on a
	// zone a reload removed must not reach the wrapper of the zone added
	// back under the same name.
	zd.OnZonePreRefresh = append(zd.OnZonePreRefresh,
		func(zd, new_zd *tdns.ZoneData) {
			if mpzd, ok := Zones.GetFor(zd); ok {
				mpzd.MPPreRefresh(new_zd, tm, msgQs, conf.MpConfig())
			}
		})
	zd.OnZonePostRefresh = append(zd.OnZonePostRefresh,
		func(zd *tdns.ZoneData) {
			if mpzd, ok := Zones.GetFor(zd); ok {
				// The copy is noted first: every reader after it acts
				// by the active instructions (plan S3).
				conf.noteInstructions(mpzd)
				givenBack := conf.onSetsChanged(mpzd, false)
				mpzd.PostRefresh(tm, msgQs)
				if givenBack {
					// after PostRefresh, which applies this refresh's
					// HSYNC3 change and recomputes the groups: who leads
					// is judged on the groups that change gives. (An
					// edit that also removes this agent's own HSYNC3
					// recomputes nothing, and is judged on the old ones.)
					conf.delegationSyncGivenBack(mpzd.ZoneName)
				}
			}
		})
}

// pruneInstructions drops the serials of every zone that has left the
// configuration (Prune), and the restart rule's wait for it, which Prune,
// the store's, cannot reach: a zone added again in the same run waits
// afresh, not on the time of a wait from before it left, nor on one that a
// rule which read the zone before the prune puts back (restartWaitPruned).
func (conf *Config) pruneInstructions() {
	var left []string
	conf.InternalMp.Instructions.Prune(func(zone string) bool {
		if inMPConfig(zone) {
			return true
		}
		left = append(left, zone)
		return false
	})
	for _, zone := range left {
		conf.InternalMp.thaws.restartWaitPruned(zone)
	}
}

// ForEachMPZone iterates all zones with OptMultiProvider and calls
// the supplied function for each. Used as the "second-pass loop"
// for attaching OnFirstLoad callbacks, populating MPdata, and
// other MP-specific per-zone setup after ParseZones returns.
//
// Caller must ensure ParseZones has completed (i.e. call after
// conf.Config.MainInit returns). OnFirstLoad callbacks attached
// here will fire later when RefreshEngine processes initial loads.
func (conf *Config) ForEachMPZone(fn func(zd *MPZoneData)) {
	for _, zoneName := range conf.mpZoneNames() {
		zd, exists := Zones.Get(zoneName)
		if !exists {
			continue
		}
		if !zd.Options[tdns.OptMultiProvider] {
			continue
		}
		fn(zd)
	}
}

// RegisterCombinerOnFirstLoad restores the persisted contributions of the
// MP zones that have not had them (and the PersistContributions callback),
// and attaches their OnFirstLoad callbacks (the combine, signal keys).
// Called at startup, before the refresh engine and the message router
// start, and on reload via PostParseZonesHook for mpcombiner.
//
// The contributions are restored here, before the zone's first load, and
// not in OnFirstLoad: the first load combines and publishes in
// MPPreRefresh, before the OnFirstLoad callbacks run, and the copy it
// publishes is the first one the signer is sent. Restored after it, that
// copy was the upstream's alone, without the other providers' DNSKEYs
// (tdns-mp #207).
func (conf *Config) RegisterCombinerOnFirstLoad() {
	hdb := NewHsyncDB(conf.Config.Internal.KeyDB)
	if hdb == nil {
		return
	}
	// the REPLACE order guard, before the router delivers any REPLACE; at a
	// reload each key keeps the newer of what it holds and what is stored
	loadCombinerReplaceOrigins(hdb)
	// the zones this parse found (#401): the combiner's reload hook runs
	// this before RegisterMPRefreshCallbacks
	conf.InternalMp.mpZones.refresh()
	for _, zone := range providerZonesWithoutOption(conf.mpZoneNames()) {
		lgCombiner.Warn("a provider zone lacks the multi-provider option: its _signal KEYs are not put back at a restart or a refresh, and a withdrawal from it waits for good",
			"zone", zone)
	}

	// Load contributions snapshot once for all new zones
	allContribs, err := LoadAllContributions(hdb)
	if err != nil {
		lgCombiner.Error("RegisterCombinerOnFirstLoad: failed to load contributions", "err", err)
		allContribs = nil
	}
	// And the stored publish instructions, to find the zones whose at-ns
	// publication is to be checked against the customer's consent. When
	// they cannot be read now, each zone reads them at its first load: the
	// provider zones' re-apply reads them for itself by then, and a KEY it
	// puts back has to meet the check all the same.
	allInstr, instrErr := LoadAllPublishInstructions(hdb)
	if instrErr != nil {
		lgCombiner.Error("RegisterCombinerOnFirstLoad: failed to load publish instructions; each zone reads them at its first load", "err", instrErr)
		allInstr = nil
	}

	for _, zoneName := range conf.mpZoneNames() {
		mpzd, exists := Zones.Get(zoneName)
		if !exists || !conf.InternalMp.onFirstLoadRegistered.first(mpzd.ZoneData) {
			continue
		}
		mpzd.restoreContributions(hdb, allContribs[zoneName], err == nil)

		// under the zone's lock, as tdns drains OnFirstLoad: a zone a reload
		// added may be loading already
		mpzd.Lock()
		mpzd.OnFirstLoad = append(mpzd.OnFirstLoad, func(zd *tdns.ZoneData) {
			if !zd.Options[tdns.OptMultiProvider] {
				return
			}
			// mpzd is the captured outer loop variable and is the
			// authoritative wrapper for this zone; no need to re-lookup.
			w := mpzd
			w.Lock()
			w.EnsureMP()
			doCombine := w.MPOptions[tdns.OptAllowEdits]
			w.Unlock()
			// The first-load combine in MPPreRefresh published the restored
			// contributions already; this one normally finds them in place.
			// CombineWithLocalChanges takes its own locks.
			if doCombine {
				success, err := w.CombineWithLocalChanges()
				if err != nil {
					lgCombiner.Error("CombineWithLocalChanges failed in OnFirstLoad", "zone", zd.ZoneName, "err", err)
				} else if success {
					lgCombiner.Info("applied local changes after the first load", "zone", zd.ZoneName)
				}
			}
			// on the combiner's message loop, one at a time with its
			// updates and hand-overs
			w.postDsbootSync("its first load")
		})

		if GetProviderZoneRRtypes(zoneName) != nil {
			// The restored _dsboot names are held back from the zone's
			// first load on, until the message loop's publish of them after
			// the syncs its re-apply posts (serveDsbootNamesAtFirstLoad):
			// the first-load combine of a zone that allows edits, and any
			// combine before the re-apply, served them as the restart
			// restored them (cubic on #365). Only for a zone not yet
			// published: under the zone's lock, its first-load callbacks,
			// which release the hold, are still to run.
			if !mpzd.HasPublishedData() {
				mpzd.MP.dsbootHeldBack.Store(true)
			}
			mpzd.OnFirstLoad = append(mpzd.OnFirstLoad, func(zd *tdns.ZoneData) {
				if w, ok := Zones.GetFor(zd); ok {
					w.ApplyPendingSignalKeys(hdb)
				}
			})
		}

		// A zone with a stored at-ns instruction: once it has loaded, its
		// HSYNCPARAM can be read, and the instruction is checked against the
		// customer's consent. The provider zones' re-apply asks the same, but
		// may have run before this zone could answer.
		atNSSenders := atNSSendersOf(allInstr[zoneName])
		if len(atNSSenders) > 0 || instrErr != nil {
			mpzd.OnFirstLoad = append(mpzd.OnFirstLoad, func(zd *tdns.ZoneData) {
				w, ok := Zones.GetFor(zd)
				if !ok {
					return
				}
				senders := atNSSenders
				if instrErr != nil {
					instr, err := LoadAllPublishInstructions(hdb)
					if err != nil {
						lgCombiner.Error("failed to load publish instructions; the zone's at-ns publication is not checked against the customer's consent",
							"zone", zd.ZoneName, "err", err)
						return
					}
					senders = atNSSendersOf(instr[zd.ZoneName])
				}
				for _, senderID := range senders {
					w.withdrawSignalKeysWithoutConsent(senderID, zd.ZoneName, hdb)
				}
			})
		}
		mpzd.Unlock()
	}
}

// providerZonesWithoutOption is the configured provider zones that are not
// among the multi-provider zones. Everything the combiner does for a
// provider zone at a start and a refresh is attached to its multi-provider
// zones only (this function's caller and RegisterMPRefreshCallbacks), so
// such a zone is published to by the next instruction and loses the names
// again at the next restart or refresh.
func providerZonesWithoutOption(mpZoneNames []string) []string {
	mp := map[string]bool{}
	for _, z := range mpZoneNames {
		mp[dns.Fqdn(z)] = true
	}
	var missing []string
	for zone := range providerZoneRRtypes {
		if !mp[zone] {
			missing = append(missing, zone)
		}
	}
	sort.Strings(missing)
	return missing
}

// atNSSendersOf is the senders among a zone's stored publish instructions
// that ask for the at-ns location.
func atNSSendersOf(stored map[string]*StoredPublishInstruction) []string {
	var senders []string
	for senderID, instr := range stored {
		if containsString(instr.Locations, "at-ns") {
			senders = append(senders, senderID)
		}
	}
	return senders
}

// restoreContributions sets the zone's PersistContributions callback and
// puts its persisted contributions back in AgentContributions, before
// anything is combined for the zone (RegisterCombinerOnFirstLoad).
// zoneContribs is the zone's part of the snapshot, nil when it has none.
// read says that the snapshot was read without an error: only then is the
// zone's store read (ContributionsRead), also when it holds nothing.
func (mpzd *MPZoneData) restoreContributions(hdb *HsyncDB, zoneContribs map[string]map[string]map[uint16]core.RRset, read bool) {
	mpzd.Lock()
	defer mpzd.Unlock()
	mpzd.EnsureMP()
	if mpzd.MP.PersistContributions == nil {
		mpzd.MP.PersistContributions = func(zone, senderID string, contribs map[string]map[uint16]core.RRset) error {
			return SaveContributions(hdb, zone, senderID, contribs)
		}
	}
	if read {
		mpzd.MP.ContributionsRead = true
	}
	if mpzd.MP.AgentContributions != nil || len(zoneContribs) == 0 {
		return
	}
	mpzd.MP.AgentContributions = make(map[string]map[string]map[uint16]core.RRset, len(zoneContribs))
	for senderID, ownerMap := range zoneContribs {
		mpzd.MP.AgentContributions[senderID] = ownerMap
	}
	mpzd.RebuildCombinerData()
	lgCombiner.Info("restored the persisted contributions before the first load",
		"zone", mpzd.ZoneName, "agents", len(zoneContribs))
}

// InternalMpConf holds multi-provider internal state local to
// tdns-mp. Mirrors tdns.InternalMpConf field-by-field. During
// migration, both exist — code in tdns-mp reads from here,
// code in tdns reads from tdns.Config.Internal.
type InternalMpConf struct {
	// IdentityReady opens once the agent's identity zone is published; the
	// sync engine's first hello waits on it (agent_identity_ready.go).
	IdentityReady         *identityReadiness
	KeyLifecycle          *KeyLifecycleEngine
	KeyLifecycleOwner     *MPKeyLifecycleOwner
	HsyncDB               *HsyncDB
	Instructions          *InstructionStore // the zones' serials, on the agent and the auditor
	Handover              *handoverTracker  // the hand-over to the agent's combiner (S10); nil elsewhere
	SignerHandover        *handoverTracker  // the hand-over to the agent's signer (S11); nil elsewhere
	SyncQ                 chan SyncRequest
	MsgQs                 *MsgQs
	SyncStatusQ           chan SyncStatus
	AgentRegistry         *AgentRegistry
	ZoneDataRepo          *ZoneDataRepo
	CombinerState         *CombinerState
	TransportManager      *transport.TransportManager
	MPTransport           *MPTransportBridge
	LeaderElectionManager *LeaderElectionManager
	DistributionCache     *DistributionCache
	AuditStateManager     *AuditStateManager
	AuditWebAuth          *AuditWebAuth
	// The per-zone hooks done, once per ZoneData (zone_hooks.go, #396):
	// the refresh callbacks, the combiner's OnFirstLoad callbacks, the
	// set-up before the first load, and the agent's first-load callbacks.
	refreshRegistered     zoneOnce
	onFirstLoadRegistered zoneOnce
	firstLoadSetUp        zoneOnce
	agentFirstLoad        zoneOnce
	// mpZones: the multi-provider zones of the last parse (mp_zone_names.go,
	// #401); read through conf.mpZoneNames().
	mpZones mpZoneNameSet

	// mpConfig is the tdns-mp-side parse of the multi-provider: config
	// block, installed by SetMpConfig from the config parser hook
	// (RegisterMpConfigParser) on every parse. Read through
	// conf.MpConfig(); an atomic pointer because reloads store it while
	// runtime goroutines read it.
	mpConfig atomic.Pointer[MultiProviderConf]
	// mpReport is mpConfig as the config report gives it, copied by
	// SetMpConfig before mpConfig is stored: the report never reads the
	// live config, into which SetupAgent writes the agent API's
	// certificate and private key while the API already serves.
	mpReport atomic.Pointer[MultiProviderConf]

	// delegationSyncChains: the zones whose last delegation sync failed, or
	// went to the parent as a NOTIFY, and how often, for the asks that
	// follow, and what is scheduled for them (mp_s5_leader_sync.go)
	delegationSyncChains delegationSyncChains
	// parentNotices: the zones whose parent offers no usable delegation
	// sync scheme, or no UPDATE scheme for the SIG(0) bootstrap, as the log
	// has been told once (parent_offer.go)
	parentNotices parentNotices
	// parentOffer stands in for the look at a zone's parent's DSYNC records
	// in a test (parentOfferOf). Nil looks them up.
	parentOffer func(ctx context.Context, zd *tdns.ZoneData) (parentOffer, error)
	// identityCds stands in for the publish of the identity zone's CDS in
	// a test (publishIdentityCds). Nil publishes it.
	identityCds func(ctx context.Context, zd *tdns.ZoneData) error
	// keyLogs: when the key rounds' lines were last logged (step 7b, the
	// first time and then once an hour).
	keyLogs hourlyLog
	// keyPoll stands in for tdns's poll of the parent for a zone's SIG(0)
	// key in a test (ParentSyncAfterKeyPublication). Nil runs tdns's.
	keyPoll func(ctx context.Context, zone ZoneName, keyName string, keyid uint16, algorithm uint8)
	// keyPolls: per zone, the polls of the zone's SIG(0) key with its parent
	// that run in this process, and what the hold of the leader's sync for
	// the key needs besides (step 7b, key_hold.go).
	keyPolls keyPollBook
	// sig0Rolls: the passes of the leader's rolls of a zone's SIG(0) key
	// that run (plan S17a, parentsync_roll.go); rollParent stands in for the
	// parent in a test. Nil asks the parent through tdns.
	sig0Rolls  rollBook
	rollParent rollParent
	// keyTrust: the parent's word a KEY drop waits for (parentsync_roll.go)
	keyTrust keyTrustBook
	// ownReads counts the re-reads of the agents' own state under way
	// (own_read.go), until each has handed its answer back.
	ownReads sync.WaitGroup
	// editsRequest stands in for requestEdits, the own read's request to the
	// combiner, in a test.
	editsRequest func(ctx context.Context, zd *tdns.ZoneData, tm *MPTransportBridge, msgQs *MsgQs) (*EditsResponseMsg, time.Time, error)
	// CatchUp is the agent's catch-up tracker (catchup.go); nil on every
	// other role.
	CatchUp *catchUpTracker
	// Kept are the agent's lists of its frozen zones (instr_kept.go); nil
	// on every other role.
	Kept *keptLists
	// releases: the frozen zones' releases the data engine's queue had no
	// room for (instr_freeze.go).
	releases releaseBook
	// SignerHolds are the zones whose key machine the signer holds at its
	// agent's word, the hand-over's hold (instr_freeze.go); nil on every
	// other role.
	SignerHolds *signerHolds
	// thaws: what the agent and the auditor keep of their zones' thaws
	// (instr_thaw.go).
	thaws thawBook
	// reconciles: what the agent and the auditor keep of their zones'
	// reconciliations in memory (reconcile.go).
	reconciles reconcileBook
	// ownersNSLogged is when each report of the owner's NS RRset was last
	// logged (nsmgmt.go); the data engine's.
	ownersNSLogged map[string]time.Time
	// transfers: the agent's transfer confirmations for a server role's
	// step (server_role.go).
	transfers transferBook
	// signerAdds is what the agent has looked up for a signer's addition, and
	// signerRoles the signer's side of it (plan S18b).
	signerAdds  signerAddBook
	signerRoles signerRoleBook
	// servedKeys is what the signer has seen the servers of a zone it does not
	// sign yet serve its DNSKEY RRset with (E5).
	servedKeys servedKeysBook
}
