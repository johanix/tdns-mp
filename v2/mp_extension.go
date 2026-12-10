/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * MPState: tdns-mp-local type that replaces tdns.ZoneMPExtension
 * for all MP state accessed from tdns-mp code. The field
 * mpzd.MP (type *MPState) shadows the promoted mpzd.ZoneData.MP
 * (type *tdns.ZoneMPExtension), so all .MP accesses in tdns-mp
 * resolve to the local copy.
 */

package tdnsmp

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// wiredMpConfig is set by RegisterMpConfigParser's hook during
// tdns.ParseConfig (SetMpConfig mirrors it here at the moment the
// parse completes). EnsureMP copies it onto each *MPState
// so lazy-created MPZoneData wrappers see it. It is exposed via
// WiredMpConfig() for callers that do not have a *tdnsmp.Config in
// hand.
//
// Concurrency: ParseConfig runs again on SIGHUP / "config reload-zones"
// while runtime goroutines are reading wiredMpConfig. Use an atomic
// pointer so writes during reload don't race with reads from those
// goroutines.
var wiredMpConfig atomic.Pointer[MultiProviderConf]

// WiredMpConfig returns the MP config wired in by the config parser.
// Returns nil before ParseConfig has run or when no multi-provider:
// block is present in the config.
func WiredMpConfig() *MultiProviderConf {
	return wiredMpConfig.Load()
}

// verifyMpConfigAccessors sanity-checks the two MpConfig accessors
// added in bite 1 of the MP config cutover. Runs once at boot, right
// after wiredMpConfig is assigned. Both accessors must return non-nil
// and the conf-method accessor must return the shadow parse.
//
// The accessors are not yet read by any runtime call site (that lands
// in subsequent bites); this just proves they wire up correctly before
// any call site depends on them.
func verifyMpConfigAccessors(conf *Config) error {
	if WiredMpConfig() == nil {
		return fmt.Errorf("WiredMpConfig() returned nil after MainInit")
	}
	if conf.MpConfig() == nil {
		return fmt.Errorf("conf.MpConfig() returned nil after MainInit")
	}
	if conf.MpConfig() != WiredMpConfig() {
		return fmt.Errorf("conf.MpConfig() and WiredMpConfig() disagree")
	}
	return nil
}

// MPState holds all multi-provider runtime state for a zone.
// Same fields as tdns.ZoneMPExtension plus RemoteDNSKEYs
// (migrated from tdns.ZoneData).
type MPState struct {
	CombinerData         *core.ConcurrentMap[string, OwnerData]
	UpstreamData         *core.ConcurrentMap[string, OwnerData]
	MultiProvider        *MultiProviderConf
	MPdata               *MPdata
	AgentContributions   map[string]map[string]map[uint16]core.RRset
	PersistContributions func(string, string, map[string]map[uint16]core.RRset) error
	LastKeyInventory     *KeyInventorySnapshot
	LocalDNSKEYs         []dns.RR
	LocalKeyStates       []core.KeyState // what was last said about LocalDNSKEYs to the other providers (#58)
	RemoteDNSKEYs        []dns.RR
	KeystateOK           bool
	KeystateError        string
	KeystateTime         time.Time
	RefreshAnalysis      *ZoneRefreshAnalysis
	// ParentSyncFollowed: followParentSyncParam has run for the zone. Its
	// first run is the zone's first load, which has no leader yet and is no
	// give-back. Read and written only by the zone's post-refresh callback.
	ParentSyncFollowed bool
	// ContributionsRead: a combiner has read the zone's stored contributions
	// without an error, also when it found none (restoreContributions,
	// CombinerReapplyContributions). Until then its answer to RFI EDITS is
	// that they are not loaded, not an empty map that an agent would take
	// as its own state. Guarded by the zone's lock.
	ContributionsRead bool
	// ParentSyncNamed: the zone's records named this agent at the last run
	// of followParentSyncParam. An option that comes on because a refresh
	// names this agent where the last one did not is no give-back.
	ParentSyncNamed bool
	// dsSignersSeen are the DS signers the last check for a change of them
	// saw (dsSignersChanged), and dsSignersKnown that one was made. Guarded
	// by the zone's lock.
	dsSignersSeen  []Provider
	dsSignersKnown bool
	// nsmgmtSeen is the nsmgmt the last look saw (nsDropOwed), nsmgmtKnown
	// that one was made, and nsDropIsOwed that a change it saw has not had
	// the agent's data dropped yet. Guarded by the zone's lock.
	nsmgmtSeen   uint8
	nsmgmtKnown  bool
	nsDropIsOwed bool

	// absentForeign: the signer's foreign rows whose keys the last incoming
	// zone lacked, kept because foreignKeyWithdrawn did not let them go
	// (syncForeignDNSKEYs, #207)
	absentForeign []uint16

	// pendingCleanups are the (owner, rrtype) pairs a contribution change may
	// have emptied: the next CombineWithLocalChanges restores or deletes what
	// no agent contributes any more. Its own mutex, because MPZoneData.Lock
	// is the zone's lock and the batch that consumes this list holds that.
	cleanupMu       sync.Mutex
	pendingCleanups []ownerRRtype
	// combineMu serialises "copy the state, then project it" in
	// CombineWithLocalChanges. The copy is taken outside the zone's lock,
	// so without this two concurrent combines could publish out of order:
	// one copying a state without a contribution, another copying and
	// publishing with it, then the first publishing its older copy over it.
	// Never held with the zone's lock already held.
	combineMu sync.Mutex

	// dsbootHeldBack: a provider zone's first load keeps the _dsboot names
	// it holds out of every combine of it until the combiner's message loop
	// publishes them (publishHeldDsbootNames), after the syncs that load
	// posted. A combine before then, the load's own re-apply of the _signal
	// KEYs among them, served the names the restart restored, a CDS those
	// syncs withdraw among them (CodeRabbit on #365). Set when the zone is
	// registered, before its first load (RegisterCombinerOnFirstLoad), and
	// again at its re-apply (serveDsbootNamesAtFirstLoad).
	dsbootHeldBack atomic.Bool
}

// EnsureMP initializes the MP extension if nil. Callers that hold
// mpzd's lock can use this directly; callers that do not should take
// the lock themselves around the full read-modify-write sequence.
func (mpzd *MPZoneData) EnsureMP() {
	if mpzd.MP == nil {
		mpzd.MP = &MPState{}
	}
	if mpzd.MP.MultiProvider == nil {
		mpzd.MP.MultiProvider = wiredMpConfig.Load()
	}
	if mpzd.MPOptions == nil {
		mpzd.MPOptions = make(map[tdns.ZoneOption]bool)
	}
}

// --- Migrated accessors (shadow promoted tdns versions) ---

func (mpzd *MPZoneData) GetLastKeyInventory() *KeyInventorySnapshot {
	mpzd.Lock()
	defer mpzd.Unlock()
	if mpzd.MP == nil {
		return nil
	}
	return mpzd.MP.LastKeyInventory
}

func (mpzd *MPZoneData) SetLastKeyInventory(inv *KeyInventorySnapshot) {
	mpzd.Lock()
	defer mpzd.Unlock()
	mpzd.EnsureMP()
	mpzd.MP.LastKeyInventory = inv
}

// setLastKeyInventoryUnlessOlder records inv unless the recorded inventory
// came later (both counted, the recorded one's seq higher), in one step.
// Reports the inventory recorded before, and whether inv was recorded.
func (mpzd *MPZoneData) setLastKeyInventoryUnlessOlder(inv *KeyInventorySnapshot) (prev *KeyInventorySnapshot, ok bool) {
	mpzd.Lock()
	defer mpzd.Unlock()
	mpzd.EnsureMP()
	prev = mpzd.MP.LastKeyInventory
	if prev != nil && inv.seq != 0 && prev.seq > inv.seq {
		return prev, false
	}
	mpzd.MP.LastKeyInventory = inv
	return prev, true
}

func (mpzd *MPZoneData) GetKeystateOK() bool {
	mpzd.Lock()
	defer mpzd.Unlock()
	if mpzd.MP == nil {
		return false
	}
	return mpzd.MP.KeystateOK
}

func (mpzd *MPZoneData) SetKeystateOK(ok bool) {
	mpzd.Lock()
	defer mpzd.Unlock()
	mpzd.EnsureMP()
	mpzd.MP.KeystateOK = ok
}

func (mpzd *MPZoneData) GetKeystateError() string {
	mpzd.Lock()
	defer mpzd.Unlock()
	if mpzd.MP == nil {
		return ""
	}
	return mpzd.MP.KeystateError
}

func (mpzd *MPZoneData) SetKeystateError(err string) {
	mpzd.Lock()
	defer mpzd.Unlock()
	mpzd.EnsureMP()
	mpzd.MP.KeystateError = err
}

func (mpzd *MPZoneData) GetKeystateTime() time.Time {
	mpzd.Lock()
	defer mpzd.Unlock()
	if mpzd.MP == nil {
		return time.Time{}
	}
	return mpzd.MP.KeystateTime
}

func (mpzd *MPZoneData) SetKeystateTime(t time.Time) {
	mpzd.Lock()
	defer mpzd.Unlock()
	mpzd.EnsureMP()
	mpzd.MP.KeystateTime = t
}

func (mpzd *MPZoneData) GetRemoteDNSKEYs() []dns.RR {
	mpzd.Lock()
	defer mpzd.Unlock()
	if mpzd.MP == nil {
		return nil
	}
	return mpzd.MP.RemoteDNSKEYs
}

func (mpzd *MPZoneData) SetRemoteDNSKEYs(keys []dns.RR) {
	mpzd.Lock()
	defer mpzd.Unlock()
	mpzd.EnsureMP()
	mpzd.MP.RemoteDNSKEYs = keys
}

func (mpzd *MPZoneData) absentForeignKeys() []uint16 {
	mpzd.Lock()
	defer mpzd.Unlock()
	if mpzd.MP == nil {
		return nil
	}
	return append([]uint16(nil), mpzd.MP.absentForeign...)
}

func (mpzd *MPZoneData) setAbsentForeign(keytags []uint16) {
	mpzd.Lock()
	defer mpzd.Unlock()
	mpzd.EnsureMP()
	mpzd.MP.absentForeign = keytags
}
