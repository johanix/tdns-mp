/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * The restart rule (design 3.4, plan S9). An agent starts with the serials
 * it stored. A zone with its own enforced record knows its active serial
 * from that record. A zone with none (a record kept before S7 counts as
 * none) knows no active serial: it is placed in its group by its newest
 * serial and talks from it, but it is frozen, keeps what it receives (S8)
 * and hands its parts nothing new until the active serial is known. A
 * member, and the auditor, take the leader's first-hand word, or what every
 * other voting member under a serial tells of it; the leader takes what every
 * voting member with a record tells, or, with no record anywhere, the newest
 * serial every voting member tells.
 */
package tdnsmp

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Where a zone's active serial became known from, as the log names it.
const (
	knownFromRecord  = "own record"
	knownFromLeader  = "leader"
	knownFromRecords = "the voting members with a record"
	knownFromNewest  = "common newest"
	knownFromNoVoter = "no voting member"
)

// reading is the zone's instructions as the readers act by them: the active
// serial's, or, with none known, the newest serial's, for talking (design
// 3.4); nil when the store keeps none.
func (s *InstructionStore) reading(zone string) *Instructions {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	z := s.zones[zone]
	switch {
	case z == nil:
		return nil
	case z.Active != nil:
		return z.Active.Reading
	case z.highest() != nil:
		return z.highest().Reading
	}
	return nil
}

// namedAgain is the serial above the active one that names local, when the
// active one does not: a provider whose removal is over, put back by the owner
// (design 5.1). None for a provider still leaving: it has its record under the
// active serial, or is reconciling to the serial that took it, one edit taking
// its roles and its record included. None from a serial the judge refuses, or
// under an owner error. None when the newest serial held does not name it, as
// the readers read that one once the active serial goes, and it would have no
// peer to learn an active serial from. Of the serials from the newest down that
// name it, the oldest. Called with the store's lock held.
func (z *zoneSerials) namedAgain(local string) *heldSerial {
	if z.Active == nil || z.OwnerError != "" || z.reconciling() {
		return nil
	}
	names := func(in *Instructions) bool {
		members, _, _ := participantsOf(in)
		return memberSetOf(members).has(local)
	}
	if names(z.Active.Reading) {
		return nil
	}
	var named *heldSerial
	for i := len(z.Held) - 1; i >= 0 && names(z.Held[i].Reading); i-- {
		if len(z.Held[i].Refused) == 0 {
			named = &z.Held[i]
		}
	}
	return named
}

// startedOver is what startOver did: the store's name for the zone, the active
// serial dropped and the serial that named this agent.
type startedOver struct {
	name       string
	was, named SerialDigest
}

// startOver has an agent the owner names again know no active serial: its
// serials are held, none judged, as at a first load, and what the active serial
// left goes. Nil when the zone, named in any case, is not one for it
// (namedAgain).
func (s *InstructionStore) startOver(zone, local string) (*startedOver, error) {
	s.mu.Lock()
	name, z := s.zoneLocked(zone)
	due := z != nil && z.namedAgain(local) != nil
	s.mu.Unlock()
	if !due {
		return nil, nil
	}
	var started *startedOver
	err := s.update(name, func(z *zoneSerials) error {
		h := z.namedAgain(local)
		if h == nil {
			return nil
		}
		started = &startedOver{name: name, was: z.Active.SerialDigest, named: h.SerialDigest}
		for i := range z.Held {
			z.Held[i].Refused = nil
		}
		namedAt := h.Serial
		z.Active, z.LastFrom, z.LastThaw, z.NamedAt = nil, nil, nil, &namedAt
		z.Step, z.Taken, z.StepOf, z.StepWhat, z.StepTTL, z.Excused, z.ParentWords = 0, nil, 0, "", 0, nil, nil
		return nil
	})
	if err != nil {
		return nil, err
	}
	return started, nil
}

// namedAt is the serial that named this agent again (zoneSerials.NamedAt), the
// zone named in any case; nil with none. The store replaces it, never changes it.
func (s *InstructionStore) namedAt(zone string) *uint32 {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, z := s.zoneLocked(zone); z != nil {
		return z.NamedAt
	}
	return nil
}

// newestReading is the store's name for zone, named in any case, the newest
// serial held of it and its owner error, for a zone the store knows no
// active serial of; a nil serial otherwise.
func (s *InstructionStore) newestReading(zone string) (string, *heldSerial, string) {
	if s == nil {
		return "", nil, ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name, z := s.zoneLocked(zone)
	if z == nil || z.Active != nil || z.highest() == nil {
		return "", nil, ""
	}
	h := *z.highest()
	return name, &h, z.OwnerError
}

// restartView is what the restart rule makes of a zone whose active serial
// this agent does not know: the serial it takes, with the thaw told with it
// and who told it, or what it waits for; and the serials it fetches first.
type restartView struct {
	zone   string // the store's name for it
	leads  bool   // this agent leads the zone's group by its newest serial
	take   *SerialDigest
	thaw   *Thaw
	by     string // who told the serial taken
	from   string // the rule that took it (knownFrom*)
	fetch  []restartFetch
	waits  []string // whom the leader waits for
	differ []string // the voting members with a record, and what each tells
	// namedAt: the serial that named this agent again; nothing below it counts
	namedAt *uint32
	// reconciling: those it is taken from tell a transition to it under
	// way (plan S12)
	reconciling bool
}

// restartFetch is a serial to fetch from a member before the rule can take
// it.
type restartFetch struct {
	sd     SerialDigest
	member string
	why    string
}

// line is the view as the status shows it.
func (v restartView) line() string {
	switch {
	case len(v.differ) > 0:
		return "no record; the voting members with a record differ (" + strings.Join(v.differ, ", ") +
			"); to start over, run `agent zone instructions forget` at the agents that hold a record"
	case len(v.waits) > 0:
		return "active not known since the start; waiting for " + strings.Join(v.waits, ", ")
	case len(v.fetch) > 0:
		return fmt.Sprintf("active not known since the start; fetching serial %d from %s", v.fetch[0].sd.Serial, v.fetch[0].member)
	case v.namedAt != nil && !v.leads:
		return fmt.Sprintf("named again by serial %d; active not known; waiting for the leader's word", *v.namedAt)
	case !v.leads:
		return "active not known since the start; waiting for the leader's word"
	}
	return "active not known since the start"
}

// notBelow takes out of the view what it would fetch or take below the serial
// that named this agent again: the leader may tell the serial this agent dropped
// until it thaws, and a stamp from before the removal's end stays in the table.
func (v *restartView) notBelow(namedAt *uint32) {
	if namedAt == nil {
		return
	}
	v.namedAt = namedAt
	serial := *namedAt
	v.fetch = slices.DeleteFunc(v.fetch, func(f restartFetch) bool { return CompareSerial(f.sd.Serial, serial) < 0 })
	if v.take != nil && CompareSerial(v.take.Serial, serial) < 0 {
		v.take, v.thaw = nil, nil
	}
}

// restartView is the restart rule for zone at now (design 3.4), for an agent
// named again no lower than the serial that named it; false when this agent
// knows the zone's active serial, or keeps no serials of it.
func (conf *Config) restartView(zone string, now time.Time) (restartView, bool) {
	v, ok := conf.restartRule(zone, now)
	if ok {
		v.notBelow(conf.InternalMp.Instructions.namedAt(zone))
	}
	return v, ok
}

// restartRule is the restart rule as design 3.4 has it.
func (conf *Config) restartRule(zone string, now time.Time) (restartView, bool) {
	s := conf.InternalMp.Instructions
	// read before the store: a prune or a know after it puts no wait back
	// (restartWaitSince)
	gen := conf.InternalMp.thaws.restartGen(zone)
	name, newest, ownerError := s.newestReading(zone)
	if restartReadHook != nil {
		restartReadHook(zone)
	}
	mp := conf.MpConfig()
	if newest == nil || mp == nil {
		return restartView{}, false
	}
	local := dns.Fqdn(mp.Identity)
	v := restartView{zone: name}
	_, voters, _ := participantsOf(newest.Reading)
	var t *stampTable
	if tm := conf.InternalMp.MPTransport; tm != nil {
		t = tm.stamps
	}
	told := t.firstHand(canonicalName(name))
	if len(voters) == 0 {
		conf.noVoterWord(&v, newest, told, gen, now)
		return v, true
	}
	switch {
	case tdns.Globals.App.Type == AppTypeMPAuditor || !isAmong(voters, AgentId(local)):
	case len(voters) == 1:
		v.leads = true // the zone's only voting member, in no group
	case conf.InternalMp.LeaderElectionManager != nil:
		v.leads = conf.InternalMp.LeaderElectionManager.IsLeader(ZoneName(name))
	}
	if !v.leads {
		conf.leadersWord(&v, newest, told)
		if v.take == nil {
			conf.votersWord(&v, told, now)
		}
		return v, true
	}

	// The leader: every other voting member, heard first hand and fresh,
	// tells its active serial or that it knows none (no objection).
	timeout := leavingTimeoutFor(mp)
	records := map[SerialDigest][]string{}
	var thaws []Thaw
	for _, id := range voters {
		if core.EqualNames(id, local) {
			continue
		}
		st, ok := told[canonicalName(id)]
		switch {
		case !ok:
			v.waits = append(v.waits, id+" ("+conf.unheard(id)+")")
			continue
		case now.Sub(st.heard) > timeout:
			v.waits = append(v.waits, id+" (not heard since "+st.heard.Format(time.TimeOnly)+")")
			continue
		}
		if st.Thaw != nil {
			thaws = append(thaws, *st.Thaw)
		}
		if st.Known && st.ActiveDigest != "" {
			sd := SerialDigest{Serial: st.Active, Digest: st.ActiveDigest}
			records[sd] = append(records[sd], id)
		}
	}
	if len(v.waits) > 0 {
		return v, true
	}
	if len(records) == 0 {
		commonNewest(&v, newest.SerialDigest, ownerError, voters, local, told, t.encrypts())
		return v, true
	}
	take, ok := agreedRecord(records, thaws)
	if !ok {
		for _, sd := range slices.SortedFunc(maps.Keys(records), func(a, b SerialDigest) int { return CompareSerial(a.Serial, b.Serial) }) {
			for _, id := range records[sd] {
				v.differ = append(v.differ, fmt.Sprintf("%s tells %d", id, sd.Serial))
			}
		}
		return v, true
	}
	if s.readingAt(name, take) == nil {
		v.fetch = append(v.fetch, restartFetch{sd: take, member: records[take][0], why: "the voting members with a record tell it active"})
		return v, true
	}
	v.take, v.by, v.from = &take, records[take][0], knownFromRecords
	for _, id := range records[take] {
		v.reconciling = v.reconciling || told[canonicalName(id)].Reconciling
	}
	for i := range thaws {
		if thaws[i].To == take {
			v.thaw = &thaws[i]
			break
		}
	}
	return v, true
}

// noVoterWord is the restart rule for a newest serial with no voting member
// (the project owner, 2026-11-06): nobody leads it. The leader's word of a
// serial it leads under is taken as ever, from stamps heard within the
// leaving timeout, and a serial a member tells that this agent does not hold
// is fetched from that member (leadersWord). Then the other voting members'
// word counts like the leader's (votersWord, the project owner, 2026-12-08):
// a serial held that every other voting member under it tells is taken, by
// the stamps as heard, so a telling not heard lately still stops an older
// serial. A member that neither leads nor votes under the serial it tells
// vetoes nothing. Otherwise the newest is taken: when a member heard within
// the leaving timeout tells it active; when no serial held gives a role, so
// there was no fleet with roles to hear; or once the leaving timeout has
// passed since the rule first waited for that fleet's word. A member is one
// listed in the HSYNC3 records of a serial this agent holds (listedHeld, the
// project owner, 2026-12-09): the telling of a peer listed in none takes
// nothing. gen is restartGen, read before the rule read the store.
func (conf *Config) noVoterWord(v *restartView, newest *heldSerial, told map[string]toldStamp, gen uint64, now time.Time) {
	s := conf.InternalMp.Instructions
	timeout := leavingTimeoutFor(conf.MpConfig())
	fresh := map[string]toldStamp{}
	for k, st := range told {
		if now.Sub(st.heard) <= timeout {
			fresh[k] = st
		}
	}
	conf.leadersWord(v, newest, fresh)
	if v.take != nil || len(v.fetch) > 0 {
		return
	}
	conf.votersWord(v, told, now)
	if v.take != nil {
		return
	}
	take := !s.rolesHeld(v.zone)
	for _, st := range fresh {
		if st.Known && (SerialDigest{Serial: st.Active, Digest: st.ActiveDigest}) == newest.SerialDigest && s.listedHeld(v.zone, st.identity) {
			take = true
		}
	}
	if !take {
		if restartWaitHook != nil {
			restartWaitHook(v.zone)
		}
		until := conf.InternalMp.thaws.restartWaitSince(v.zone, gen, now).Add(timeout)
		if now.Before(until) {
			v.waits = append(v.waits, "the word of a member, as a serial held gives roles, until "+until.Format(time.TimeOnly))
			return
		}
	}
	sd := newest.SerialDigest
	v.take, v.by, v.from = &sd, dns.Fqdn(conf.MpConfig().Identity), knownFromNoVoter
}

// rolesHeld: a serial held of zone gives a voting role.
func (s *InstructionStore) rolesHeld(zone string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, z := s.zoneLocked(zone)
	if z == nil {
		return false
	}
	return slices.ContainsFunc(z.Held, func(h heldSerial) bool {
		return h.Reading != nil && len(identities(h.Reading.providers(slices.Concat(h.Reading.Servers, h.Reading.Signers)))) > 0
	})
}

// listedHeld: id has an ON HSYNC3 record, with a role or without, in a
// serial held of zone, active or not. It is what makes a peer a member for
// the restart rule while no voting member is under the newest serial (the
// project owner, 2026-12-09, on cubic's finding on #381): a peer that no
// serial held lists has its telling neither fetched nor taken.
func (s *InstructionStore) listedHeld(zone, id string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, z := s.zoneLocked(zone)
	if z == nil {
		return false
	}
	if z.Active != nil && listsAgent(z.Active.Reading, AgentId(id)) {
		return true
	}
	return slices.ContainsFunc(z.Held, func(h heldSerial) bool { return listsAgent(h.Reading, AgentId(id)) })
}

// restartReadHook, when set, runs in restartView right after newestReading,
// its first read of the store (a seam for tests).
var restartReadHook func(zone string)

// restartWaitHook, when set, runs in noVoterWord between rolesHeld and
// restartWaitSince (a seam for tests).
var restartWaitHook func(zone string)

// restartGen is how many times zone's serials were pruned in this run
// (restartWaitPruned), or its wait ended by know (restartWaitDone), as
// restartWaitSince checks it.
func (b *thawBook) restartGen(zone string) uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.restartGens[canonicalName(zone)]
}

// restartWaitSince is when the restart rule first waited for zone's fleet,
// now if it has not. gen is restartGen, read before the rule read the store:
// a zone pruned since then gets no wait, so a status request whose rule
// read the zone before the prune does not put back a wait with a time from
// before it, for the zone added again to take (CodeRabbit on #381); nor
// does a zone whose active serial became known since then, for the rule to
// take after a forget (cubic on #381).
func (b *thawBook) restartWaitSince(zone string, gen uint64, now time.Time) time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := canonicalName(zone)
	if since, ok := b.restartWaits[key]; ok {
		return since
	}
	if b.restartGens[key] != gen {
		return now
	}
	if b.restartWaits == nil {
		b.restartWaits = map[string]time.Time{}
	}
	b.restartWaits[key] = now
	return now
}

// restartWaitDone forgets that wait: the active serial is known (know), by
// whatever word. The rule runs only while it is not, and Forget is refused
// then, so the next time it runs it waits afresh. It counts the end
// (restartGen), so that a rule that read the store before the serial was
// known, a status request's, puts no wait back.
func (b *thawBook) restartWaitDone(zone string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := canonicalName(zone)
	delete(b.restartWaits, key)
	if b.restartGens == nil {
		b.restartGens = map[string]uint64{}
	}
	b.restartGens[key]++
}

// restartWaitPruned forgets that wait as the zone's serials go with it
// (pruneInstructions), and counts the prune (restartGen), so that a rule
// that read the store before it puts no wait back.
func (b *thawBook) restartWaitPruned(zone string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := canonicalName(zone)
	delete(b.restartWaits, key)
	if b.restartGens == nil {
		b.restartGens = map[string]uint64{}
	}
	b.restartGens[key]++
}

// leadersWord is the rule of a member with no record, and of the auditor:
// the leader's word, first hand: a stamp that tells a known active serial
// from the agent that leads the zone's group under that serial, by the
// election records heard first hand (plan 7.2). A serial told that this agent
// does not hold is fetched from the zone's leader or a voting member under
// its newest serial; or, with no voting member under the newest, from the
// member that tells it: one listed in the HSYNC3 records of a serial this
// agent holds (listedHeld, the project owner, 2026-12-09). A peer listed in
// none is asked nothing, whatever it tells.
func (conf *Config) leadersWord(v *restartView, newest *heldSerial, told map[string]toldStamp) {
	s := conf.InternalMp.Instructions
	var leader string
	if lem := conf.InternalMp.LeaderElectionManager; lem != nil {
		l, _ := lem.ZoneLeader(ZoneName(v.zone))
		leader = string(l)
	}
	// the voting members under the newest, as the records give them: not
	// votesIn, by which every peer votes in a reading with no HSYNC3 record
	_, voters, _ := participantsOf(newest.Reading)
	anyone := len(voters) == 0
	for _, key := range slices.Sorted(maps.Keys(told)) {
		st := told[key]
		id := st.identity
		if !st.Known || st.ActiveDigest == "" {
			continue
		}
		sd := SerialDigest{Serial: st.Active, Digest: st.ActiveDigest}
		reading := s.readingAt(v.zone, sd)
		if reading == nil {
			if core.EqualNames(id, leader) || isAmong(voters, AgentId(id)) || (anyone && s.listedHeld(v.zone, id)) {
				v.fetch = append(v.fetch, restartFetch{sd: sd, member: id, why: "a member tells it active"})
			}
			continue
		}
		if !conf.leadsUnder(v.zone, reading, id) {
			continue
		}
		v.take, v.by, v.from, v.reconciling = &sd, id, knownFromLeader, st.Reconciling
		if st.Thaw != nil && st.Thaw.To == sd {
			v.thaw = st.Thaw // the thaw to the serial taken, as the leader's own rule keeps it
		}
		v.fetch = nil
		return
	}
}

// votersWord is the other way a member with no record, or the auditor, knows
// the active serial (design 3.4, amended 2026-11-02; tdns-mp #353), with no
// serial told left to fetch. It is placed by its newest serial, and when that
// has another make-up it holds no group of the serial active: no election
// record can name that group's leader, so leadersWord cannot take the word. It
// takes a serial it holds when every other voting member under it is heard
// first hand and fresh and tells it active, or tells none: at least one tells
// it, and a member with no record is no objection, as for a leader with no
// record. A voting member that tells another serial it votes under differs
// too, whoever votes under the first, so with two such serials it takes
// neither: the older may be one a leaving member has not moved on from. A
// telling not heard lately stops only an older serial: a serial told stays told
// (design 3.7), and a member gone on an older one says nothing against this
// one. A serial told that this agent does not hold, by one that neither leads
// the zone nor votes under its newest serial, stops nothing: it is not asked
// of such a member, and its vote cannot be checked.
func (conf *Config) votersWord(v *restartView, told map[string]toldStamp, now time.Time) {
	s := conf.InternalMp.Instructions
	mp := conf.MpConfig()
	local, timeout := dns.Fqdn(mp.Identity), leavingTimeoutFor(mp)
	var silent []uint32 // the serials told by those not heard lately
	for _, f := range v.fetch {
		if now.Sub(told[canonicalName(f.member)].heard) <= timeout {
			return
		}
		silent = append(silent, f.sd.Serial)
	}
	readings := map[SerialDigest]*Instructions{}
	for _, key := range slices.Sorted(maps.Keys(told)) {
		st := told[key]
		if !st.Known || st.ActiveDigest == "" {
			continue
		}
		sd := SerialDigest{Serial: st.Active, Digest: st.ActiveDigest}
		reading := s.readingAt(v.zone, sd)
		if reading == nil {
			continue
		}
		if _, voters, _ := participantsOf(reading); !isAmong(voters, AgentId(st.identity)) {
			continue
		}
		if now.Sub(st.heard) > timeout {
			silent = append(silent, sd.Serial)
			continue
		}
		readings[sd] = reading
	}
	if len(readings) != 1 {
		return
	}
	for sd, reading := range readings {
		if slices.ContainsFunc(silent, func(n uint32) bool { return CompareSerial(n, sd.Serial) > 0 }) {
			return
		}
		if w, ok := everyVoterTells(reading, sd, local, timeout, told, now); ok {
			v.take, v.by, v.from, v.reconciling, v.thaw = w.take, w.by, knownFromRecords, w.reconciling, w.thaw
			v.fetch = nil
		}
	}
}

// everyVoterTells is votersWord's test of one serial: the view that takes it
// when every voting member under reading but local passes.
func everyVoterTells(reading *Instructions, sd SerialDigest, local string, timeout time.Duration, told map[string]toldStamp, now time.Time) (restartView, bool) {
	w := restartView{take: &sd}
	_, voters, _ := participantsOf(reading)
	for _, id := range voters {
		if core.EqualNames(id, local) {
			continue
		}
		st, ok := told[canonicalName(id)]
		switch {
		case !ok || now.Sub(st.heard) > timeout:
			return restartView{}, false
		case !st.Known || st.ActiveDigest == "":
			continue // no record: no objection
		case st.Active != sd.Serial || st.ActiveDigest != sd.Digest:
			return restartView{}, false
		}
		if w.by == "" {
			w.by = id
		}
		w.reconciling = w.reconciling || st.Reconciling
		if w.thaw == nil && st.Thaw != nil && st.Thaw.To == sd {
			w.thaw = st.Thaw
		}
	}
	return w, w.by != ""
}

// leadsUnder: id leads the zone's group under the instructions in, by the
// election records this agent holds; a zone with one voting member is led
// by it.
func (conf *Config) leadsUnder(zone string, in *Instructions, id string) bool {
	_, voters, _ := participantsOf(in)
	if !isAmong(voters, AgentId(id)) {
		return false
	}
	if len(voters) == 1 {
		return true
	}
	m := zoneMakeUp(zone, in)
	leader, ok := conf.groupLeader(ComputeGroupHash(m.voting, m.auditors, m.noRole))
	return ok && core.EqualNames(leader, id)
}

// groupLeader is the group's leader by the election records this daemon
// holds: the agent's election manager, or on the auditor, which has none,
// the gossip table's records, while the lease runs.
func (conf *Config) groupLeader(groupHash string) (string, bool) {
	if lem := conf.InternalMp.LeaderElectionManager; lem != nil {
		leader, ok := lem.GetGroupLeader(groupHash)
		return string(leader), ok
	}
	if ar := conf.InternalMp.AgentRegistry; ar != nil && ar.GossipStateTable != nil {
		if _, el, _ := ar.GossipStateTable.GetGroupState(groupHash); el != nil && el.Leader != "" && time.Now().Before(el.LeaderExpiry) {
			return el.Leader, true
		}
	}
	return "", false
}

// commonNewest is the first start after the upgrade, or a fleet that lost
// every record: no voting member has a record, and the leader takes the
// newest serial every voting member tells, by the thaw's check with no
// rollover and no parent condition (plan S9): each tells it first hand and
// fresh, with no owner error and with payload encryption on, and so does
// this agent.
func commonNewest(v *restartView, newest SerialDigest, ownerError string, voters []string, local string, told map[string]toldStamp, encrypts bool) {
	if ownerError != "" {
		v.waits = append(v.waits, local+" (owner error)")
	}
	if !encrypts {
		v.waits = append(v.waits, local+" (payload encryption off)")
	}
	for _, id := range voters {
		if core.EqualNames(id, local) {
			continue
		}
		st := told[canonicalName(id)]
		switch {
		case st.Newest != newest.Serial || st.NewestDigest != newest.Digest:
			v.waits = append(v.waits, fmt.Sprintf("%s (newest %d)", id, st.Newest))
		case st.Error != "":
			v.waits = append(v.waits, id+" (owner error)")
		case !st.encrypted:
			v.waits = append(v.waits, id+" (payload encryption off)")
		}
	}
	if len(v.waits) == 0 {
		v.take, v.by, v.from = &newest, local, knownFromNewest
	}
}

// agreedRecord is the active serial every voting member with a record
// tells; of two, the last thaw told breaks the tie between a from-serial and
// its target. False when they differ otherwise.
func agreedRecord(records map[SerialDigest][]string, thaws []Thaw) (SerialDigest, bool) {
	sds := slices.Collect(maps.Keys(records))
	switch len(sds) {
	case 1:
		return sds[0], true
	case 2:
		for _, th := range thaws {
			if th.From == sds[0] && th.To == sds[1] {
				return sds[1], true
			}
			if th.From == sds[1] && th.To == sds[0] {
				return sds[0], true
			}
		}
	}
	return SerialDigest{}, false
}

// knowActive is the zone's turn while this agent does not know its active
// serial: it fetches what the rule needs, and makes known what it takes.
func (conf *Config) knowActive(zone string) {
	v, ok := conf.restartView(zone, time.Now())
	if !ok {
		return
	}
	for _, f := range v.fetch {
		conf.fetchInstructions(v.zone, f.sd, f.member, f.why)
	}
	if v.take != nil {
		conf.know(v.zone, *v.take, v.thaw, v.reconciling, v.by, v.from)
	}
}

// know makes sd the zone's active serial (Know), and runs what follows: the
// restart rule's wait ends (restartWaitDone); the catch-up's answer time runs
// again (activeChanged); the readers moved from the newest serial to the
// active one (onActiveChanged), the sets handed to the parts
// (onSetsChanged), a provider put in a list it was not in asked for its
// state (enteredLists), every voting member this agent never asked is asked
// (askUnasked), and the zone's turn asked again, for a newer serial it may
// agree on now. The end of the freeze
// releases what was owed (onFreeze), and S8 what was kept.
func (conf *Config) know(zone string, sd SerialDigest, th *Thaw, reconciling bool, by, from string) {
	s := conf.InternalMp.Instructions
	before := s.reading(zone)
	if err := s.Know(zone, sd, th, reconciling); err != nil {
		lg.Warn("the zone's active serial could not be made known", "zone", zone, "serial", sd.Serial, "from", from, "err", err)
		return
	}
	lg.Info("the zone's active instructions are known", "zone", zone, "serial", sd.Serial, "from", from, "by", by)
	conf.InternalMp.thaws.restartWaitDone(zone)
	conf.InternalMp.CatchUp.activeChanged(ZoneName(zone))
	if mpzd, ok := Zones.Get(zone); ok && mpzd != nil && mpzd.Ready {
		after := s.activeReading(zone)
		if !sameInstructions(before, after) {
			mpzd.onActiveChanged(conf.InternalMp.MPTransport, before, after)
		}
		conf.onSetsChanged(mpzd, true)
		// a provider put in a list it was not in (plan S18a)
		conf.enteredLists(zone, before, after)
		// with the provider data the known serial gives: a member never
		// asked is asked now (plan S15)
		conf.InternalMp.CatchUp.askUnasked(ZoneName(zone))
	}
	conf.askThaw(zone)
}

// startOverIfNamedAgain is the zone's turn for an agent the owner names again
// after its removal (startOver). No member tells it anything, as it shares
// nothing with them under its active serial. It starts over as a newcomer does:
// the readers read the newest serial, so its peers are named again and discovery
// and comms run, every record entering as at a first load, and it takes the
// leader's word for the active serial (knowActive). False when its active
// serial could not be dropped: the turn ends there, as it would go on under that
// serial and could make the one that names it active, with no start-over
// (CodeRabbit 4883293416 on #373). The next turn tries again.
func (conf *Config) startOverIfNamedAgain(zone string) bool {
	mp := conf.MpConfig()
	if mp == nil || mp.Identity == "" {
		return true
	}
	s := conf.InternalMp.Instructions
	started, err := s.startOver(zone, dns.Fqdn(mp.Identity))
	if err != nil {
		lg.Warn("the zone names this provider again, and its active serial could not be dropped", "zone", zone, "err", err)
		return false
	}
	if started == nil {
		return true
	}
	name := started.name
	lg.Info("the zone names this provider again: its active serial has no record of it, so it starts over as a newcomer", "zone", name, "active_was", started.was.Serial, "named_by", started.named.Serial)
	conf.InternalMp.CatchUp.activeChanged(ZoneName(name))
	if mpzd, ok := Zones.Get(name); ok && mpzd != nil && mpzd.Ready {
		mpzd.onActiveChanged(conf.InternalMp.MPTransport, nil, s.reading(name))
		conf.onSetsChanged(mpzd, true)
		conf.InternalMp.CatchUp.askUnasked(ZoneName(name))
	}
	return true
}

// placeGroupsAtStart places the zones in their groups before their first
// load (design 3.4): by the stored active readings, and for a zone with
// none known by its newest serial held, so that the zone talks, and its
// first activation after the upgrade has its group's leader.
func (conf *Config) placeGroupsAtStart() {
	ar := conf.InternalMp.AgentRegistry
	if ar == nil || ar.ProviderGroupManager == nil || conf.InternalMp.Instructions == nil {
		return
	}
	ar.ProviderGroupManager.RecomputeGroups()
	lg.Info("the zones are placed in their groups by their stored serials", "groups", len(ar.ProviderGroupManager.GetGroups()))
}
