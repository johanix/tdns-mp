/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * The combiner's side of the hand-over (plan S10; acting_handover.go is the
 * agent's): the serial, the instructions and the sets its agent handed it,
 * kept in HsyncDB (MPActingSerial) and read before the zones' first load.
 * Every reader of a zone's instructions at the combiner reads them
 * (instructionsFor, mpzd.instructions and mpzd.roles), for the zone as
 * served and for a copy being analysed alike, so a refresh no longer moves
 * what the combiner acts by. A combiner handed nothing for a zone acts by
 * its own copy (rule 5): provisional for a copy that carries no serial, and
 * waiting for its agent for one that does. From S7 a copy newer than the
 * hand-over is not acted by either: its agent may refuse that serial.
 */
package tdnsmp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// actingStore is what a combiner holds of each zone's hand-over, by zone.
type actingStore struct {
	mu    sync.Mutex
	hdb   *HsyncDB // nil: in memory only
	zones map[string]*heldHandover
	owed  map[string]bool // zones whose combine by the hand-over held failed
	// zones whose _dsboot names the last sync left behind, and provider zones
	// whose first load did not publish the names they hold, by key: their
	// names
	dsbootOwed map[string]string
	// zones whose _dsboot names a first load or a refresh asks the
	// combiner's message loop to bring to what they owe (postDsboot), by
	// key; taken when the loop runs them
	dsbootPosted map[string]postedDsboot
	// zones whose agent handed no instructions since the last hand-over of
	// some, by key: their _dsboot names go (handedNone). Kept on hdb too
	// (CombinerHandedNone), so that after a restart they still go, at the
	// provider zone's first load and at the agent's repeat.
	none map[string]bool
}

type heldHandover struct {
	handover *ActingHandover
	reading  *Instructions // the handover's records, read
	by       string        // the agent that handed it
	since    time.Time
}

// actingHeld is the combiner's store of hand-overs, set by its
// initialisation; nil on every other role, and in a test that sets none.
var actingHeld atomic.Pointer[actingStore]

// errHandoverOlder: a hand-over below the one held, by the order key.
var errHandoverOlder = errors.New("older than the hand-over held")

// handoverKey is the key a zone's hand-over is kept under, at the agent and
// the combiner alike.
func handoverKey(zone string) string { return core.CanonicalizeName(dns.Fqdn(zone)) }

// loadActingStore reads the hand-overs the combiner holds. A row whose
// records no longer read, or give another digest, is dropped with a log
// line: the zone waits for its agent's hand-over.
func loadActingStore(hdb *HsyncDB) (*actingStore, error) {
	s := &actingStore{hdb: hdb, zones: map[string]*heldHandover{}}
	if hdb == nil {
		return s, nil
	}
	hdb.Lock()
	defer hdb.Unlock()
	for _, table := range []string{"MPActingSerial", "CombinerHandedNone"} {
		if _, err := hdb.DB.Exec(HsyncTables[table]); err != nil {
			return nil, fmt.Errorf("the %s table: %w", table, err)
		}
	}
	none, err := hdb.DB.Query(`SELECT zonename FROM CombinerHandedNone`)
	if err != nil {
		return nil, fmt.Errorf("reading the zones handed no instructions: %w", err)
	}
	for none.Next() {
		var zone string
		if err := none.Scan(&zone); err != nil {
			none.Close()
			return nil, fmt.Errorf("reading the zones handed no instructions: %w", err)
		}
		if s.none == nil {
			s.none = map[string]bool{}
		}
		s.none[handoverKey(zone)] = true
	}
	none.Close()
	if err := none.Err(); err != nil {
		return nil, fmt.Errorf("reading the zones handed no instructions: %w", err)
	}
	rows, err := hdb.DB.Query(`SELECT zonename, handover, handed_by, since FROM MPActingSerial`)
	if err != nil {
		return nil, fmt.Errorf("reading the hand-overs held: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var zone, js, by, since string
		if err := rows.Scan(&zone, &js, &by, &since); err != nil {
			return nil, fmt.Errorf("reading the hand-overs held: %w", err)
		}
		h := &ActingHandover{}
		if err := json.Unmarshal([]byte(js), h); err != nil {
			lgCombiner.Error("a stored hand-over does not decode; the zone waits for its agent's", "zone", zone, "err", err)
			continue
		}
		in, err := h.read()
		if err != nil {
			lgCombiner.Error("a stored hand-over does not read; the zone waits for its agent's", "zone", zone, "err", err)
			continue
		}
		at, _ := time.Parse(time.RFC3339, since)
		s.zones[handoverKey(zone)] = &heldHandover{handover: h, reading: in, by: by, since: at}
	}
	return s, rows.Err()
}

// read is the hand-over's records, read, checked against the serial and
// the digest it names; nil for a hand-over of no instructions.
func (h *ActingHandover) read() (*Instructions, error) {
	if len(h.Records) == 0 {
		return nil, nil
	}
	in, err := readInstructionRecords(h.Zone, h.Records)
	if err != nil {
		return nil, fmt.Errorf("its records do not read: %w", err)
	}
	if in == nil || in.Serial != h.Serial || in.Digest() != h.Digest {
		got := "nothing"
		if in != nil {
			got = fmt.Sprintf("%d (%s)", in.Serial, in.Digest())
		}
		return nil, fmt.Errorf("its records give %s, not the %d (%s) it names", got, h.Serial, h.Digest)
	}
	return in, nil
}

func (s *actingStore) get(zone string) (heldHandover, bool) {
	if s == nil {
		return heldHandover{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if held := s.zones[handoverKey(zone)]; held != nil {
		return *held, true
	}
	return heldHandover{}, false
}

// zoneNames are the zones the part holds a hand-over for, by their keys.
func (s *actingStore) zoneNames() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.zones))
}

// reading is the instructions the part was handed for the zone and acts by,
// whatever its own copy says (from S7); nil when it holds none.
func (s *actingStore) reading(zone string) *Instructions {
	held, ok := s.get(zone)
	if !ok {
		return nil
	}
	return held.reading
}

// roles are the sets the part was handed for the zone, and whether it holds
// any.
func (s *actingStore) roles(zone string) (Roles, bool) {
	held, ok := s.get(zone)
	if !ok {
		return Roles{}, false
	}
	return held.handover.Sets, true
}

// owes: the combine by the hand-over held for the zone failed, and is tried
// again at its next hand-over, the same one included.
func (s *actingStore) owes(zone string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.owed[handoverKey(zone)]
}

func (s *actingStore) owe(zone string, owed bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.owed == nil {
		s.owed = map[string]bool{}
	}
	if owed {
		s.owed[handoverKey(zone)] = true
	} else {
		delete(s.owed, handoverKey(zone))
	}
}

// oweDsboot notes whether the last sync of the zone's _dsboot names failed.
func (s *actingStore) oweDsboot(zone string, owed bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !owed {
		delete(s.dsbootOwed, handoverKey(zone))
		return
	}
	if s.dsbootOwed == nil {
		s.dsbootOwed = map[string]string{}
	}
	s.dsbootOwed[handoverKey(zone)] = zone
}

// zonesOwingDsboot are the zones whose last sync of the _dsboot names failed.
func (s *actingStore) zonesOwingDsboot() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Values(s.dsbootOwed))
}

// postDsboot keeps the zone for the message loop's next run of the posted
// syncs (syncPostedDsbootNames). A zone posted again before that run goes
// once, with what the later post follows.
func (s *actingStore) postDsboot(zone, after string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dsbootPosted == nil {
		s.dsbootPosted = map[string]postedDsboot{}
	}
	s.dsbootPosted[handoverKey(zone)] = postedDsboot{zone: zone, after: after}
}

// takePostedDsboot is the zones posted since the last take, by key, and
// empties the list: a zone posted while the loop runs them is kept for its
// next run.
func (s *actingStore) takePostedDsboot() []postedDsboot {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	posted := s.dsbootPosted
	s.dsbootPosted = nil
	keys := slices.Sorted(maps.Keys(posted))
	out := make([]postedDsboot, 0, len(keys))
	for _, k := range keys {
		out = append(out, posted[k])
	}
	return out
}

// take stores a hand-over from the agent by: refused when its records do not
// give the serial and digest it names, or when it is older than the one held
// (errHandoverOlder, with the one held). A hand-over of no instructions drops
// what is held: the combiner acts by its copy. changed says that what the
// combiner acts by changed; prev is what it held before. Stored before it
// returns, so before it is confirmed.
func (s *actingStore) take(h *ActingHandover, by string) (prev *ActingHandover, changed bool, err error) {
	in, err := h.read()
	if err != nil {
		return nil, false, err
	}
	key := handoverKey(h.Zone)
	stored := *h
	stored.Refresh = false
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur := s.zones[key]; cur != nil {
		prev = cur.handover
		if h.olderThan(cur.handover) {
			return prev, false, errHandoverOlder
		}
		if h.sameAs(cur.handover) {
			return prev, false, nil
		}
	}
	if in == nil {
		if s.hdb != nil {
			s.hdb.Lock()
			_, err := s.hdb.DB.Exec(`INSERT INTO CombinerHandedNone (zonename, since) VALUES (?, ?) ON CONFLICT(zonename) DO NOTHING`, key, time.Now().Format(time.RFC3339))
			if err == nil && prev != nil {
				_, err = s.hdb.DB.Exec(`DELETE FROM MPActingSerial WHERE zonename=?`, key)
			}
			s.hdb.Unlock()
			if err != nil {
				return prev, false, fmt.Errorf("dropping the hand-over held: %w", err)
			}
		}
		if s.none == nil {
			s.none = map[string]bool{}
		}
		s.none[key] = true
		if prev == nil {
			return nil, false, nil
		}
		delete(s.zones, key)
		return prev, true, nil
	}
	now := time.Now()
	// a joiner's keys' step handed again, as it is every signerHandoverResend: its
	// keys have gone to the other signers for this step (JoiningSince)
	if cur := s.zones[key]; cur != nil && h.Joining && cur.handover.Joining && cur.handover.Serial == h.Serial && cur.handover.Digest == h.Digest && cur.handover.Step == h.Step {
		now = cur.since
	}
	if s.hdb != nil {
		js, err := json.Marshal(&stored)
		if err != nil {
			return prev, false, err
		}
		s.hdb.Lock()
		_, err = s.hdb.DB.Exec(`INSERT INTO MPActingSerial (zonename, serial, digest, handover, handed_by, since) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(zonename) DO UPDATE SET serial=excluded.serial, digest=excluded.digest, handover=excluded.handover, handed_by=excluded.handed_by, since=excluded.since`,
			key, h.Serial, h.Digest, string(js), by, now.Format(time.RFC3339))
		if err == nil {
			_, err = s.hdb.DB.Exec(`DELETE FROM CombinerHandedNone WHERE zonename=?`, key)
		}
		s.hdb.Unlock()
		if err != nil {
			return prev, false, fmt.Errorf("keeping the hand-over: %w", err)
		}
	}
	s.zones[key] = &heldHandover{handover: &stored, reading: in, by: by, since: now}
	delete(s.none, key)
	return prev, true, nil
}

// handedNone: the agent's latest hand-over for the zone was of no
// instructions. The zone's multi-provider service has ended, and its
// _dsboot names go; a zone never handed anything says nothing (rule 5).
func (s *actingStore) handedNone(zone string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.none[handoverKey(zone)]
}

// zonesHandedNone are the zones handedNone says, by their keys.
func (s *actingStore) zonesHandedNone() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.none))
}

// ownAgent: sender is one of the combiner's agents (its agents: list; the
// config check allows one).
func ownAgent(localAgents map[string]bool, sender string) bool {
	for id := range localAgents {
		if core.EqualNames(dns.Fqdn(id), dns.Fqdn(sender)) {
			return true
		}
	}
	return false
}

// combinerTakeHandover is the combiner's side of a hand-over: taken only
// from its own agent, directly, never kept for manual approval or as a
// pending edit. A hand-over whose records do not give its digest, or older
// than the one held, is refused, with what is held. Taken, the combiner
// acts by it at once: it recomputes its multi-provider data and edit
// rights, merges the stored contributions again by origin and combines.
func (conf *Config) combinerTakeHandover(msg *AgentMsgPostPlus, localAgents map[string]bool) *CombinerSyncResponse {
	h := msg.Acting
	zone := dns.Fqdn(string(msg.Zone))
	sender := string(msg.OriginatorID)
	resp := &CombinerSyncResponse{DistributionID: msg.DistributionID, Zone: zone, Nonce: msg.Nonce, Timestamp: time.Now()}
	refuse := func(why string) *CombinerSyncResponse {
		lgCombiner.Warn("refusing a hand-over", "zone", zone, "sender", sender, "reason", why)
		resp.Status, resp.Message = "error", "hand-over refused: "+why
		return resp
	}
	if !ownAgent(localAgents, sender) || (msg.DeliveredBy != "" && !core.EqualNames(dns.Fqdn(string(msg.DeliveredBy)), dns.Fqdn(sender))) {
		return refuse(fmt.Sprintf("%s is not this combiner's agent", sender))
	}
	if !core.EqualNames(dns.Fqdn(h.Zone), zone) {
		return refuse(fmt.Sprintf("it names zone %s", h.Zone))
	}
	mpzd, ok := Zones.Get(zone)
	if !ok || !mpzd.Options[tdns.OptMultiProvider] {
		return refuse("the zone is not a multi-provider zone here")
	}
	store := actingHeld.Load()
	if store == nil {
		return refuse("this combiner keeps no hand-overs")
	}
	// what the combiner acted by before
	pubkeyBefore := mpzd.pubkeyHere()
	// Before the hand-over is kept: a stop between the two finds the same
	// change at the next hand-over, and drops what is left (design 5.4).
	if store.changesNSmgmt(h) {
		readContributionsAgain(conf, mpzd, zone)
		dropped, err := mpzd.dropStoredNS()
		if err != nil {
			return refuse(fmt.Sprintf("the stored NS could not be dropped: %v", err))
		}
		lgCombiner.Info("the hand-over changes nsmgmt: the stored NS of every origin is dropped", "zone", zone, "records", dropped)
	}
	prev, changed, err := store.take(h, sender)
	switch {
	case errors.Is(err, errHandoverOlder):
		return refuse(fmt.Sprintf("%s is older than the one held: acting by %s", h, prev))
	case err != nil:
		return refuse(err.Error())
	}
	var actErr error
	if changed || store.owes(zone) {
		if changed {
			lgCombiner.Info("acting by the serial the agent handed", "zone", zone, "serial", h.Serial, "step", h.Step, "before", prev.String())
		}
		actErr = mpzd.actByHandover(conf.MpConfig(), pubkeyBefore)
		store.owe(zone, actErr != nil)
	} else if len(h.Records) == 0 {
		// No instructions, with nothing held to drop: a repeat, or the
		// first since a restart. The _dsboot names a restart restored may
		// still be served; a failed sync is tried again every minute.
		if err := mpzd.syncDsbootNames(); err != nil {
			lgCombiner.Error("the zone's _dsboot names could not follow a hand-over of no instructions; tried again in a minute", "zone", zone, "err", err)
		}
	}
	if h.Refresh {
		conf.refreshFromUpstream(mpzd, lgCombiner)
	}
	if actErr != nil {
		// Held and judged by, not served: said so, as a contribution's
		// confirmation says it. The agent hands it again, and the combine is
		// tried again then.
		resp.Status, resp.Message = "partial", fmt.Sprintf("acting by %s; publishing the combined zone failed: %v", h, actErr)
		return resp
	}
	resp.Status, resp.Message = "ok", "acting by "+h.String()
	return resp
}

// actByHandover has the combiner act by what it now holds for the zone: its
// multi-provider data and edit rights, the merge of the stored
// contributions, which judges every origin by the sets handed (design
// 3.5), and the zone's content. Not before the zone's first load, which
// reads what is held. The error is the combine's.
func (mpzd *MPZoneData) actByHandover(mp *MultiProviderConf, pubkeyBefore bool) error {
	if !mpzd.Ready {
		return nil
	}
	r := mpzd.roles() // the sets held
	// Computed on a wrapper of the zone as served, with a map of its own:
	// the zone's options map is read without a lock. One refresh or
	// hand-over at a time (mpDataLock).
	mpMu := mpDataLock(mpzd.ZoneName)
	mpMu.Lock()
	mpzd.Lock()
	mpzd.EnsureMP()
	opts := make(map[tdns.ZoneOption]bool, len(mpzd.MPOptions))
	for o, on := range mpzd.MPOptions {
		opts[o] = on
	}
	w := &MPZoneData{ZoneData: mpzd.ZoneData, MP: &MPState{MPdata: mpzd.MP.MPdata}, MPOptions: opts}
	mpzd.Unlock()
	w.populateMPdata(mp, r)
	if w.MP.MPdata == nil {
		w.MPOptions[tdns.OptAllowEdits] = false
	}
	mpzd.Lock()
	mpzd.MP.MPdata, mpzd.MPOptions = w.MP.MPdata, w.MPOptions
	mpzd.RebuildCombinerData()
	allow := mpzd.MPOptions[tdns.OptAllowEdits]
	mpzd.Unlock()
	mpMu.Unlock()
	var combineErr error
	if allow {
		if _, combineErr = mpzd.CombineWithLocalChanges(); combineErr != nil {
			lgCombiner.Error("combining by the hand-over failed", "zone", mpzd.ZoneName, "err", combineErr)
		}
	}
	if mpzd.pubkeyHere() != pubkeyBefore {
		if err := mpzd.withdrawZoneSignalKeysWithoutConsent(NewHsyncDB(mpzd.KeyDB)); err != nil {
			lgCombiner.Error("failed to load publish instructions; the zone's at-ns publication is not checked against the customer's consent", "zone", mpzd.ZoneName, "err", err)
		} else if pubkeyBefore {
			lg.Info("the zone's KEY at the _signal names withdrawn", "zone", mpzd.ZoneName)
		}
	}
	// after the combine: the names carry the apex as it now reads. Failed,
	// it is said as a failed combine is, and the agent hands it again;
	// logged also when the combine failed first and is what is said.
	if err := mpzd.syncDsbootNames(); err != nil {
		lgCombiner.Error("the zone's _dsboot names could not follow the hand-over; tried again in a minute", "zone", mpzd.ZoneName, "err", err)
		if combineErr == nil {
			combineErr = err
		}
	}
	return combineErr
}

// handedOrigin: by the sets the combiner was handed (design 3.5), the zone
// may carry origin's contribution of rrtype: a DNSKEY from a provider in
// KeySigners, a CDS from one in DSSigners, the origin matched by the
// identity the set names (S3). Every other type passes.
func handedOrigin(r Roles, origin string, rrtype uint16) bool {
	var set []Provider
	switch rrtype {
	case dns.TypeDNSKEY:
		set = r.KeySigners
	case dns.TypeCDS:
		set = r.DSSigners
	default:
		return true
	}
	return slices.ContainsFunc(set, func(p Provider) bool {
		return p.Identity != "" && core.EqualNames(p.Identity, dns.Fqdn(origin))
	})
}

// refreshFromUpstream asks for a refresh of the zone from the combiner's or
// the signer's upstream (the hand-over's Refresh: the fetch down the
// provider's chain, design 3.1), logged by the part's logger. One already
// asked for is enough.
func (conf *Config) refreshFromUpstream(mpzd *MPZoneData, lg *slog.Logger) {
	zr := tdns.ZoneRefresher{Name: mpzd.ZoneName, ZoneType: mpzd.ZoneType, ZoneStore: mpzd.ZoneStore}
	select {
	case conf.Config.Internal.RefreshZoneCh <- zr:
		lg.Info("refreshing the zone from upstream, as the agent asks", "zone", mpzd.ZoneName)
	default:
		lg.Warn("the refresh engine's queue is full; the agent asks again", "zone", mpzd.ZoneName)
	}
}

// waitsForHandover: the combiner holds no hand-over for the zone, and the
// reading it acts by meanwhile (readingOf its copy, as activeOr has it)
// carries a serial. A copy with HSYNC3 alone carries none (107a): the
// combiner acts by it, provisionally. One that drops HSYNCPARAM while the
// last good reading lists several providers with roles keeps that reading,
// and waits. Its agent hands it one at the combiner's start report;
// meanwhile the combiner serves what it served (rule 5).
func (mpzd *MPZoneData) waitsForHandover() bool {
	if _, held := actingHeld.Load().get(mpzd.ZoneName); held {
		return false
	}
	apex, err := mpzd.GetOwner(mpzd.ZoneName)
	if err != nil || apex == nil {
		return false
	}
	in := readingOf(apex)
	return in != nil && in.HasParam
}

// combinerActingLine is what the combiner acts by for the zone, as `zone
// mplist` shows it on a combiner; "" on every other role.
func combinerActingLine(mpzd *MPZoneData) string {
	s := actingHeld.Load()
	if s == nil || mpzd == nil || GetProviderZoneRRtypes(mpzd.ZoneName) != nil {
		return ""
	}
	if held, ok := s.get(mpzd.ZoneName); ok {
		return fmt.Sprintf("acting by %s, handed by its agent at %s", held.handover, held.since.Format(time.TimeOnly))
	}
	if !mpzd.waitsForHandover() {
		return "provisional, by its own copy"
	}
	mpzd.Lock()
	restored := mpzd.MP != nil && len(mpzd.MP.AgentContributions) > 0
	mpzd.Unlock()
	if restored {
		return "waiting for its agent's hand-over, serving what it served"
	}
	return "waiting for its agent's hand-over, serving the copy as it comes"
}

// reportCombinerStart is the combiner's start report: a STATUS-UPDATE
// "combiner-start" to its agent once its router is up, naming no zone of its
// own ("."), on which the agent hands every zone over. Every minute after,
// for each zone whose copy carries a serial and that it holds nothing for
// (waitsForHandover), it sends "combiner-waits" for that zone, rule 5's
// request, since the agent may not have been up; the agent hands that zone
// over, and what the combiner holds for the others stands.
func (conf *Config) reportCombinerStart(ctx context.Context, tm *MPTransportBridge) {
	mp := conf.MpConfig()
	if tm == nil || mp == nil {
		return
	}
	report := func(zone, subtype string) {
		for _, a := range mp.Agents {
			if a != nil && a.Identity != "" {
				sendDelegationStatusUpdate(tm, dns.Fqdn(a.Identity), zone, subtype, nil, nil)
			}
		}
	}
	report(".", "combiner-start")
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, zone := range conf.zonesWaitingForHandover() {
				report(zone, "combiner-waits")
			}
		}
	}
}

// zonesWaitingForHandover are the zones loaded here that wait for their
// agent's hand-over (waitsForHandover).
func (conf *Config) zonesWaitingForHandover() []string {
	var out []string
	for _, zone := range conf.mpZoneNames() {
		if mpzd, ok := Zones.Get(zone); ok && mpzd.Ready && mpzd.waitsForHandover() {
			out = append(out, zone)
		}
	}
	return out
}
