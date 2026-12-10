/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * The zone's CDS and CDNSKEY at the _signal names (design 5.6, plan S21):
 * _dsboot.<zone>._signal.<ns>, RFC 9615's names, under the nameservers this
 * provider has a provider zone for (signalNSTargets, the KEY's targets). They
 * go by the sets the combiner was handed, its agent's word for the step, not
 * by the zone's copy, and carry the apex as the combiner serves it: only it
 * holds every signer's CDS, and a name that did not follow the apex would
 * give a parent a DS for a key the zone no longer publishes. The provider
 * zone's own contributions are the ledger of what was published, and what a
 * restart loads.
 */
package tdnsmp

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// dsbootTypes are what a _dsboot name carries.
var dsbootTypes = []uint16{dns.TypeCDS, dns.TypeCDNSKEY}

// dsbootRetryInterval is how often a failed sync of the names goes again.
var dsbootRetryInterval = time.Minute

// dsbootPostedQ wakes the combiner's message loop for the syncs a first
// load or a refresh posted (postDsboot). One wake-up waits at most: the
// loop takes every zone posted when it wakes, so a post that finds one
// waiting needs no other. Posted before the loop starts, they wait for it.
var dsbootPostedQ = make(chan struct{}, 1)

// dsbootSyncRead, when set, is called by syncDsbootNames between its read of
// the zone and its writes to the provider zones (a test's hook).
var dsbootSyncRead atomic.Pointer[func(zone string)]

// postedDsboot is a zone posted to the message loop, and what its names
// follow, for the log.
type postedDsboot struct{ zone, after string }

// dsbootOwnerPrefix is what every _dsboot name of the zone starts with.
func dsbootOwnerPrefix(zone string) string {
	return "_dsboot." + dns.Fqdn(zone) + "_signal."
}

// dsbootOwnerName computes the RFC 9615 owner name of a zone's CDS and
// CDNSKEY under a nameserver: _dsboot.<zone>._signal.<nameserver>.
func dsbootOwnerName(zone, nameserver string) string {
	return dsbootOwnerPrefix(zone) + dns.Fqdn(nameserver)
}

// dsbootWanted is what the zone's _dsboot names should hold, by owner and
// type: the apex's CDS and CDNSKEY as served, under each of signalNSTargets;
// nothing while the sets handed do not say pubcds, or the zone has neither.
// Nothing for a zone with no HSYNC3 either: it is not a multi-provider zone,
// and tdns's use-hsyncparam publishes at its names, each provider on its own
// (the project owner, 2026-11-06).
func (mpzd *MPZoneData) dsbootWanted(by string) map[string]map[uint16][]dns.RR {
	want := map[string]map[uint16][]dns.RR{}
	if !mpzd.hasPubcds() || !hasHSYNC3(mpzd.instructions()) {
		return want
	}
	apex, err := mpzd.GetOwner(mpzd.ZoneName)
	if err != nil || apex == nil {
		return want
	}
	targets := mpzd.signalNSTargets(by, mpzd.ZoneName)
	for _, rrtype := range dsbootTypes {
		rrs := apex.RRtypes.GetOnlyRRSet(rrtype).RRs
		if len(rrs) == 0 {
			continue
		}
		for _, ns := range targets {
			owner := dsbootOwnerName(mpzd.ZoneName, ns)
			if want[owner] == nil {
				want[owner] = map[uint16][]dns.RR{}
			}
			for _, rr := range rrs {
				c := dns.Copy(rr)
				c.Header().Name = owner
				want[owner][rrtype] = append(want[owner][rrtype], c)
			}
		}
	}
	return want
}

// syncDsbootNames brings the zone's _dsboot names in the provider zones to
// what the sets handed and the served apex say: called after whatever can
// change them, a hand-over, an update, a refresh or a first load, and a no-op
// when they are already so. Handed nothing, the combiner leaves them as they
// are (rule 5); handed no instructions, the end of the zone's multi-provider
// service, it withdraws them (handedNone). A zone that has not loaded says
// nothing either way. A
// provider zone that has not loaded waits for its own first load
// (serveDsbootNamesAtFirstLoad). A failure is kept, and the combiner tries
// again every minute (syncOwedDsbootNames): an update's data is held and
// served whatever its names do, so no word of the agent's asks for them
// again, and the next update or hand-over may be long in coming.
//
// It runs on the combiner's message loop, one at a time: its read of the
// zone and its writes to the provider zones are separate steps, under no
// one lock. A first load and a refresh post theirs to the loop
// (postDsbootSync); run where they were made, one that read the zone before
// an update or a hand-over on the loop and wrote after it served the older
// CDS, or one the hand-over had withdrawn, and as neither failed nothing
// tried again (CodeRabbit on #365).
func (mpzd *MPZoneData) syncDsbootNames() (err error) {
	if GetProviderZoneRRtypes(mpzd.ZoneName) != nil {
		return nil // what it owes is its first load's publish (publishHeldDsbootNames)
	}
	defer func() { actingHeld.Load().oweDsboot(mpzd.ZoneName, err != nil) }()
	if !mpzd.HasPublishedData() {
		return nil
	}
	store := actingHeld.Load()
	held, ok := store.get(mpzd.ZoneName)
	want := map[string]map[uint16][]dns.RR{}
	switch {
	case ok:
		want = mpzd.dsbootWanted(held.by)
	case !store.handedNone(mpzd.ZoneName):
		return nil
	}
	if read := dsbootSyncRead.Load(); read != nil {
		(*read)(mpzd.ZoneName)
	}
	prefix := dsbootOwnerPrefix(mpzd.ZoneName)
	byProvider := map[string][]string{}
	for owner := range want {
		if pz := findProviderZoneForOwner(owner); pz != "" {
			byProvider[pz] = append(byProvider[pz], owner)
		}
	}
	var errs []error
	published, withdrawn := false, false
	for _, name := range slices.Sorted(maps.Keys(providerZoneRRtypes)) {
		provider, ok := Zones.Get(name)
		if !ok || !provider.contributionsLoaded() {
			continue
		}
		pub, wd, err := provider.settleDsboot(mpzd.ZoneName, prefix, held.by, byProvider[name], want)
		published, withdrawn = published || pub, withdrawn || wd
		if err != nil {
			errs = append(errs, err)
		}
	}
	switch {
	case published:
		lg.Info("the zone's CDS at the _signal names published", "zone", mpzd.ZoneName)
	case withdrawn && len(want) == 0:
		lg.Info("the zone's CDS at the _signal names withdrawn", "zone", mpzd.ZoneName)
	}
	return errors.Join(errs...)
}

// syncOwedDsbootNames tries again the zones whose last sync failed, and the
// provider zones whose first load's publish of the names failed. The
// combiner's message loop runs it, one at a time with the updates and
// hand-overs that sync too: each brings the names to the apex it reads.
func syncOwedDsbootNames() {
	store := actingHeld.Load()
	for _, zone := range store.zonesOwingDsboot() {
		mpzd, ok := Zones.Get(zone)
		if !ok {
			store.oweDsboot(zone, false)
			continue
		}
		if err := mpzd.dsbootSyncOwed()(); err != nil {
			lgCombiner.Error("the zone's _dsboot names still do not follow it; tried again in a minute", "zone", zone, "err", err)
			continue
		}
		lgCombiner.Info("the zone's _dsboot names follow it again", "zone", zone)
	}
}

// dsbootSyncOwed is what the zone owes of the _dsboot names: a customer
// zone's sync, a provider zone's publish of the names it holds.
func (mpzd *MPZoneData) dsbootSyncOwed() func() error {
	if GetProviderZoneRRtypes(mpzd.ZoneName) != nil {
		return mpzd.publishHeldDsbootNames
	}
	return mpzd.syncDsbootNames
}

// postDsbootSync posts the zone's sync of its _dsboot names to the
// combiner's message loop, after what can change them off the loop: a first
// load or a refresh (CodeRabbit on #365; the project owner's choice of
// 2026-12-09). It does not wait for the loop, so it neither blocks a first
// load before the loop starts nor waits on the loop from it. A provider
// zone's sync is a no-op: what it owes is its first load's publish, which
// that load posts (serveDsbootNamesAtFirstLoad).
func (mpzd *MPZoneData) postDsbootSync(after string) {
	if GetProviderZoneRRtypes(mpzd.ZoneName) != nil {
		return
	}
	postDsboot(mpzd.ZoneName, after)
}

// postDsboot has the combiner's message loop bring the zone's _dsboot names
// to what it owes (dsbootSyncOwed) at its next turn.
func postDsboot(zone, after string) {
	actingHeld.Load().postDsboot(zone, after)
	select {
	case dsbootPostedQ <- struct{}{}:
	default: // a wake-up waits already, and the loop takes this zone with it
	}
}

// syncPostedDsbootNames is the message loop's run of the posted syncs, one
// at a time with its updates and hand-overs: customer zones first, so that
// a provider zone's first load publishes after the syncs it posted, as it
// did when it ran them itself. A failure is kept as any sync's is, and the
// loop tries it again every minute (syncOwedDsbootNames).
func syncPostedDsbootNames() {
	posted := actingHeld.Load().takePostedDsboot()
	slices.SortStableFunc(posted, func(a, b postedDsboot) int {
		return cmp.Compare(boolToInt(GetProviderZoneRRtypes(a.zone) != nil), boolToInt(GetProviderZoneRRtypes(b.zone) != nil))
	})
	for _, p := range posted {
		mpzd, ok := Zones.Get(p.zone)
		if !ok {
			continue
		}
		msg := "the zone's _dsboot names could not follow it; tried again every minute"
		if GetProviderZoneRRtypes(p.zone) != nil {
			msg = "publishing the _dsboot names at the provider zone's first load failed; tried again every minute"
		}
		if err := mpzd.dsbootSyncOwed()(); err != nil {
			lgCombiner.Error(msg, "zone", p.zone, "after", p.after, "err", err)
		}
	}
}

// settleDsboot brings one provider zone to what want says for its owners:
// whatever the zone holds under prefix that want does not say, or that its
// allowed-rrtypes no longer allow, goes, from every origin, and what want
// says is held in the name of by. It publishes when anything is wanted or has
// gone: a zone whose names are in place publishes nothing, and one that lost
// them to a failed publish gets them now. So does a withdrawal whose publish
// failed: its contributions are already gone and the publish is all that is
// owed, and the combine has kept the cleanup it could not make.
func (provider *MPZoneData) settleDsboot(zone, prefix, by string, owners []string, want map[string]map[uint16][]dns.RR) (published, withdrawn bool, err error) {
	type contribution struct {
		origin, owner string
		rrtype        uint16
	}
	allowed := GetProviderZoneRRtypes(provider.ZoneName)
	var stale []contribution
	provider.Lock()
	for origin, ownerMap := range provider.MP.AgentContributions {
		for owner, rrtypeMap := range ownerMap {
			if !strings.HasPrefix(owner, prefix) {
				continue
			}
			for rrtype := range rrtypeMap {
				if origin != by || want[owner][rrtype] == nil || !allowed[rrtype] {
					stale = append(stale, contribution{origin, owner, rrtype})
				}
			}
		}
	}
	provider.Unlock()

	var errs []error
	for _, c := range stale {
		changed, rerr := provider.replaceDsboot(c.origin, c.owner, c.rrtype, nil)
		if rerr != nil {
			errs = append(errs, fmt.Errorf("provider zone %s: retracting %s %s: %w", provider.ZoneName, c.owner, dns.TypeToString[c.rrtype], rerr))
		}
		withdrawn = withdrawn || changed
	}
	wanted := false
	for _, owner := range owners {
		for _, rrtype := range dsbootTypes {
			rrs := want[owner][rrtype]
			if len(rrs) == 0 {
				continue
			}
			if !allowed[rrtype] {
				lgCombiner.Warn("the provider zone's allowed-rrtypes lacks a type of the zone's _dsboot names: it is not published", "zone", zone, "providerzone", provider.ZoneName, "rrtype", dns.TypeToString[rrtype])
				continue
			}
			wanted = true
			changed, rerr := provider.replaceDsboot(by, owner, rrtype, rrs)
			if rerr != nil {
				errs = append(errs, fmt.Errorf("provider zone %s: publishing %s %s: %w", provider.ZoneName, owner, dns.TypeToString[rrtype], rerr))
			}
			published = published || changed
		}
	}
	if wanted || len(stale) > 0 || provider.MP.cleanupPendingUnder(prefix) {
		if _, cerr := provider.CombineWithLocalChanges(); cerr != nil {
			errs = append(errs, fmt.Errorf("provider zone %s: publishing the _dsboot names of %s: %w", provider.ZoneName, zone, cerr))
		}
	}
	return published, withdrawn, errors.Join(errs...)
}

// replaceDsboot is ReplaceCombinerDataByRRtype for a _dsboot name, under one
// lock with its undoing: a change whose save failed is put back, as the
// store still holds what was there, for the retry to make again, as a
// dedup's removal is. Left in memory alone, the retry found the change made
// and saved nothing, the sync was booked as done, and a reapply, which
// reloads the store, served the name as it was before: a withdrawn or
// replaced CDS. changed is false for a change put back.
func (provider *MPZoneData) replaceDsboot(origin, owner string, rrtype uint16, rrs []dns.RR) (changed bool, err error) {
	provider.Lock()
	defer provider.Unlock()
	provider.EnsureMP()
	prior := slices.Clone(provider.MP.AgentContributions[origin][owner][rrtype].RRs)
	_, _, changed, err = provider.replaceCombinerDataByRRtypeLocked(origin, owner, rrtype, rrs)
	if err != nil && changed {
		provider.replaceCombinerDataByRRtypeLocked(origin, owner, rrtype, prior)
		changed = false
	}
	return changed, err
}

// serveDsbootNamesAtFirstLoad is a provider zone's first load, for the
// _dsboot names: every customer zone the combiner holds a hand-over for, or
// whose agent handed no instructions (their names go), acts, as it could not
// while this zone had not loaded, and what the zone holds of them goes into
// the copy it serves. Its file has none of them. A customer zone that has
// not loaded says nothing either way, and its names are served as they were
// before the restart until it has.
//
// The syncs and the publish run on the combiner's message loop, which this
// posts them to (postDsbootSync), the publish after the syncs. Until the
// publish, every combine of the zone leaves the names out (dsbootHeldBack):
// the re-apply of the _signal KEYs that follows this, and whatever else
// combines the zone off the loop, served them as the restart restored them,
// a CDS the syncs withdraw among them (CodeRabbit on #365). Held back before
// the posts, so that the loop's publish cannot come first; for the combines
// before this one, from the zone's registration (RegisterCombinerOnFirstLoad).
func (mpzd *MPZoneData) serveDsbootNamesAtFirstLoad() {
	mpzd.holdDsbootBack(true)
	store := actingHeld.Load()
	for _, zone := range append(store.zoneNames(), store.zonesHandedNone()...) {
		child, ok := Zones.Get(zone)
		if !ok {
			continue
		}
		child.postDsbootSync("the provider zone's first load")
	}
	postDsboot(mpzd.ZoneName, "its first load")
}

// publishHeldDsbootNames publishes the _dsboot names a provider zone holds,
// at its first load. A failure is kept, and the combiner tries again every
// minute (syncOwedDsbootNames): a customer zone that has not loaded, or
// holds no hand-over, syncs nothing that would publish them, and they are
// not served until some later combine of the provider zone. From here on the
// zone's combines take the names in (dsbootHeldBack).
func (mpzd *MPZoneData) publishHeldDsbootNames() (err error) {
	defer func() { actingHeld.Load().oweDsboot(mpzd.ZoneName, err != nil) }()
	mpzd.holdDsbootBack(false)
	if !mpzd.holdsDsbootNames() {
		return nil
	}
	_, err = mpzd.CombineWithLocalChanges()
	return err
}

// holdDsbootBack keeps the zone's _dsboot names out of its combines, or lets
// them in again (MPState.dsbootHeldBack). A zone with no MP state holds none.
func (mpzd *MPZoneData) holdDsbootBack(held bool) {
	mpzd.Lock()
	mp := mpzd.MP
	mpzd.Unlock()
	if mp != nil {
		mp.dsbootHeldBack.Store(held)
	}
}

// holdsDsbootNames: some origin contributes a _dsboot name to this zone.
func (mpzd *MPZoneData) holdsDsbootNames() bool {
	mpzd.Lock()
	defer mpzd.Unlock()
	if mpzd.MP == nil {
		return false
	}
	return slices.ContainsFunc(slices.Collect(maps.Values(mpzd.MP.AgentContributions)), func(owners map[string]map[uint16]core.RRset) bool {
		return slices.ContainsFunc(slices.Collect(maps.Keys(owners)), func(owner string) bool { return strings.HasPrefix(owner, "_dsboot.") })
	})
}
