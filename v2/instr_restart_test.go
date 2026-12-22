package tdnsmp

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/johanix/tdns-transport/v2/transport"
	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
)

// The restart rule (plan S9), on the thaw rig: agent a, in a zone that a and
// b serve and n has a record in, active at 41 (n) until the test takes its
// record away.

// noRecord has the agent start over with no record of the zone, as one
// whose record was lost: the copies given are held, and no active serial is
// known.
func (r *thawRig) noRecord(copies ...*Instructions) {
	r.t.Helper()
	if err := r.store.Forget(r.zone); err != nil {
		r.t.Fatal(err)
	}
	for _, in := range copies {
		r.store.Note(r.zone, in, nil)
	}
	if !r.store.activeUnknown(r.zone) {
		r.t.Fatal("an active serial is known with no record")
	}
}

// loseRecord is noRecord for a zone in any phase: the record lost, as on a
// disk that lost it, is not the operator's Forget (design rule 3), which a
// zone that agrees refuses. A zone active at 41 that holds a newer serial
// taking every role away agrees on it once S17b (#352) builds the taking of
// a role, and is steady, its newest refused, while that is not built: the
// record goes either way.
func (r *thawRig) loseRecord(copies ...*Instructions) {
	r.t.Helper()
	s := r.store
	s.mu.Lock()
	z := s.zones[r.zone]
	if z == nil {
		s.mu.Unlock()
		r.t.Fatalf("zone %s: no serials kept", r.zone)
	}
	hadActive := z.Active != nil
	err := s.forgetLocked(r.zone)
	s.mu.Unlock()
	if err != nil {
		r.t.Fatal(err)
	}
	// the active serial goes: told once the lock is let go, as Forget does
	if hadActive && s.onActive != nil {
		s.onActive(r.zone)
	}
	for _, in := range copies {
		r.store.Note(r.zone, in, nil)
	}
	if !r.store.activeUnknown(r.zone) {
		r.t.Fatal("an active serial is known with no record")
	}
}

// restart is the agent's start: its store and its lists read from disk, a
// new epoch, and nothing heard or thawed yet.
func (r *thawRig) restart() {
	r.t.Helper()
	r.load()
	r.stamps = newStampTable(roleA, r.store, 2, true, nil)
	r.stamps.rollover = r.conf.InternalMp.MPTransport.rolloverAt
	r.conf.InternalMp.MPTransport.stamps = r.stamps
	r.conf.InternalMp.thaws = thawBook{}
	r.conf.InternalMp.transfers = transferBook{start: r.conf.InternalMp.transfers.start}
}

// leadGroup has the election records name leader as the leader of the
// zone's group under in.
func (r *thawRig) leadGroup(in *Instructions, leader string) {
	m := zoneMakeUp(r.zone, in)
	r.lem.mu.Lock()
	defer r.lem.mu.Unlock()
	r.lem.groupElections[ComputeGroupHash(m.voting, m.auditors, m.noRole)] = &LeaderElection{Leader: AgentId(leader), LeaderExpiry: time.Now().Add(time.Hour)}
}

// hearAt is hear for a member's start numbered epoch.
func (r *thawRig) hearAt(id string, epoch uint64, st InstrStamp) {
	r.seq++
	r.stamps.note(&GossipMessage{GroupHash: stampGroupHash, Members: map[string]*MemberState{
		id: {Identity: id, Timestamp: time.Now(), Epoch: epoch, Seq: r.seq, Crypto: true, Instr: map[string]InstrStamp{r.zone: st}}}}, id, transport.MechanismDNS)
}

// unknownStamp is a member's telling with no active serial known, newest
// at in.
func unknownStamp(in *Instructions) InstrStamp {
	return InstrStamp{Newest: in.Serial, NewestDigest: in.Digest()}
}

// known is the active serial the agent knows, or 0 with none.
func (r *thawRig) known() uint32 {
	r.t.Helper()
	if st := status(r.t, r.store, r.zone); st.Active != nil {
		return st.Active.Serial
	}
	return 0
}

// voters3 is the zone with n a server too: three voting members.
func voters3(t *testing.T, serial uint32, suffix string) *Instructions {
	return freezeAt(t, serial, suffix, "a,b,n", "")
}

// An agent that restarts with its own enforced record knows the zone's
// active serial from it, before any telling, and the zone is not frozen.
func TestARestartedAgentTakesItsOwnRecord(t *testing.T) {
	r := newThawRig(t, "ownrecord.restart.example.", roleB)
	r.restart()
	if r.store.activeUnknown(r.zone) || r.known() != 41 {
		t.Fatalf("after the restart: %+v", status(t, r.store, r.zone))
	}
	if why := r.conf.zoneFrozen(r.zone); len(why) > 0 {
		t.Errorf("frozen after a restart with its record: %v", why)
	}
	if _, ok := r.conf.restartView(r.zone, time.Now()); ok {
		t.Error("the restart rule runs for a zone with its own record")
	}
}

// The leader that restarts with its record keeps it, whatever a member
// tells.
func TestARestartedLeaderTakesItsOwnRecord(t *testing.T) {
	r := newThawRig(t, "leaderrecord.restart.example.", roleA)
	r.restart()
	r.store.Note(r.zone, r.v, nil)
	r.hear(roleB, tells(r.v, r.v), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 41 {
		t.Fatalf("the leader's active serial moved to %d on a member's telling", r.known())
	}
}

// A member with no record takes the leader's first-hand word, and with it
// the thaw it tells.
func TestAMemberWithNoRecordTakesOnlyTheLeadersWord(t *testing.T) {
	r := newThawRig(t, "leadersword.restart.example.", roleB)
	r.noRecord(r.n)
	r.leadGroup(r.n, roleB)
	st := tells(r.n, r.n)
	st.Thaw = &Thaw{From: SerialDigest{Serial: 40, Digest: "x"}, To: sd(r.n)}
	r.hear(roleB, st, true)
	r.conf.thawTurn(r.zone)
	got := status(t, r.store, r.zone)
	if r.known() != 41 || got.LastThaw == nil || got.LastThaw.To != sd(r.n) {
		t.Fatalf("after the leader's word: %+v", got)
	}
	if why := r.conf.zoneFrozen(r.zone); len(why) > 0 {
		t.Errorf("still frozen: %v", why)
	}
}

// An HSYNCPARAM that gives no role, the way in's step 1: no voting member
// under the newest serial, so nobody leads it or tells it, and its active
// serial was never known. It is taken at once, with nothing frozen (the
// project owner, 2026-11-06). A member that tells another active serial with a
// voting member still has the rule's word: an agent that lost its record does
// not leave a fleet whose active serial gives roles.
func TestASerialWithNoVotingMemberIsKnownAtOnce(t *testing.T) {
	r := newThawRig(t, "novoter.restart.example.", "")
	none := freezeAt(t, 91, "none", "", "")
	r.noRecord(none)
	r.conf.thawTurn(r.zone)
	if r.known() != 91 {
		t.Fatalf("a serial with no voting member is not known: %q", r.conf.thawLine(r.zone))
	}
	if why := r.conf.zoneFrozen(r.zone); len(why) > 0 {
		t.Errorf("frozen: %v", why)
	}

	f := newThawRig(t, "fleet.restart.example.", roleB)
	f.noRecord(f.n, freezeAt(t, 92, "none", "", ""))
	f.leadGroup(f.n, roleB)
	f.hear(roleB, tells(f.n, f.n), true)
	f.conf.thawTurn(f.zone)
	if f.known() != 41 {
		t.Fatalf("b leads 41, which gives roles, and tells it: known %d", f.known())
	}

	// a start with nothing heard yet, 41, which gives roles, held below:
	// the fleet's word is waited for, the leaving timeout at the most, and
	// not taken from the newest before it speaks
	c := newThawRig(t, "cold.restart.example.", "")
	c.noRecord(c.n, freezeAt(t, 92, "none", "", ""))
	c.conf.thawTurn(c.zone)
	if c.known() != 0 {
		t.Fatalf("nothing heard, a serial that gives roles held: known %d", c.known())
	}
	if line := c.conf.thawLine(c.zone); !strings.Contains(line, "waiting for the word of a member, as a serial held gives roles") {
		t.Errorf("the status while it waits: %q", line)
	}
	// the fleet's leader speaks after the first turn: its word is taken
	c.leadGroup(c.n, roleB)
	c.hear(roleB, tells(c.n, c.n), true)
	c.conf.thawTurn(c.zone)
	if c.known() != 41 {
		t.Errorf("the leader of 41 tells it after the first turn: known %d", c.known())
	}
	cb := &c.conf.InternalMp.thaws
	cb.mu.Lock()
	_, kept := cb.restartWaits[canonicalName(c.zone)]
	cb.mu.Unlock()
	if kept {
		t.Error("the wait is kept once the leader's word is known")
	}
	// the serials forgotten, then a newer one with no voting member, at a
	// turn a leaving timeout after the first wait: the rule waits afresh, and
	// does not take the newest on the first wait's time. 41 known with 92
	// held agrees on 92 once S17b (#352) is built: the record is lost, not
	// forgotten by the operator, whom an agreeing zone refuses (loseRecord)
	c.loseRecord(c.n, freezeAt(t, 93, "none", "", ""))
	later := time.Now().Add(leavingTimeoutFor(c.conf.MpConfig()) + time.Second)
	if v, _ := c.conf.restartView(c.zone, later); v.take != nil || len(v.waits) == 0 {
		t.Errorf("after a forget, the first wait's time counts: take %v, waits %q", v.take, v.waits)
	}
	// nobody speaks: the leaving timeout bounds the wait
	q := newThawRig(t, "quiet.restart.example.", "")
	q.noRecord(q.n, freezeAt(t, 92, "none", "", ""))
	q.conf.thawTurn(q.zone)
	b := &q.conf.InternalMp.thaws
	b.mu.Lock()
	b.restartWaits[canonicalName(q.zone)] = time.Now().Add(-leavingTimeoutFor(q.conf.MpConfig()))
	b.mu.Unlock()
	q.conf.thawTurn(q.zone)
	if q.known() != 92 {
		t.Errorf("the leaving timeout passed with no word: known %d", q.known())
	}

	// the leader's stamp of 41, heard longer ago than the leaving timeout,
	// counts for nothing: a member that tells the newest now is taken
	s := newThawRig(t, "stale.restart.example.", "")
	stale := freezeAt(t, 92, "none", "", "")
	s.noRecord(s.n, stale)
	s.leadGroup(s.n, roleB)
	s.hear(roleB, tells(s.n, s.n), true)
	s.stamps.mu.Lock()
	m := s.stamps.kept[canonicalName(roleB)]
	m.Heard = time.Now().Add(-2 * leavingTimeoutFor(s.conf.MpConfig()))
	for z := range m.ZoneHeard {
		m.ZoneHeard[z] = m.Heard
	}
	s.stamps.mu.Unlock()
	s.hear(roleN, tells(stale, stale), true)
	s.conf.thawTurn(s.zone)
	if s.known() != 92 {
		t.Errorf("the leader's stamp of 41 is stale, a member tells 92: known %d", s.known())
	}

	// the leader tells the newest active while another member, not the
	// leader, still tells 41: nobody leads the newest, and the member behind
	// vetoes nothing
	l := newThawRig(t, "lagging.restart.example.", "")
	newest := freezeAt(t, 92, "none", "", "")
	l.noRecord(l.n, newest)
	l.leadGroup(l.n, roleB)
	l.hear(roleB, tells(newest, newest), true)
	l.hear(roleN, tells(l.n, l.n), true)
	l.conf.thawTurn(l.zone)
	if l.known() != 92 {
		t.Errorf("the leader tells the newest, a member still 41: known %d", l.known())
	}

	// a member tells a serial this agent does not hold: nobody votes in the
	// newest, so it is fetched from that member
	u := newThawRig(t, "unheld.restart.example.", "")
	u.noRecord(freezeAt(t, 91, "none", "", ""))
	other := freezeAt(t, 93, "other", "", "")
	u.hear(roleB, tells(other, other), true)
	view, _ := u.conf.restartView(u.zone, time.Now())
	if len(view.fetch) != 1 || view.fetch[0].member != roleB || view.fetch[0].sd.Serial != 93 {
		t.Errorf("a serial told that is not held: fetch %+v", view.fetch)
	}
}

// A zone that leaves the configuration and comes back in the same run
// (pruneInstructions): the restart rule's wait it had ends with its serials,
// and the rule waits afresh, not on the time of the wait from before.
func TestAZoneAddedAgainWaitsAfresh(t *testing.T) {
	p := newThawRig(t, "pruned.restart.example.", "")
	p.noRecord(p.n, freezeAt(t, 92, "none", "", ""))
	p.conf.thawTurn(p.zone)
	if p.known() != 0 {
		t.Fatalf("precondition: a serial that gives roles held, nothing heard: known %d", p.known())
	}
	zd, ok := tdns.Zones.Get(p.zone)
	if !ok {
		t.Fatal("the zone is not among tdns's zones")
	}
	was := zd.Options[tdns.OptMultiProvider]
	zd.Options[tdns.OptMultiProvider] = false // the zone left the configuration
	p.conf.pruneInstructions()
	zd.Options[tdns.OptMultiProvider] = was
	if p.store.keeps(p.zone) {
		t.Fatal("the serials of a zone that left the configuration are kept")
	}
	p.store.Note(p.zone, p.n, nil)
	p.store.Note(p.zone, freezeAt(t, 92, "none", "", ""), nil)
	later := time.Now().Add(leavingTimeoutFor(p.conf.MpConfig()) + time.Second)
	if v, _ := p.conf.restartView(p.zone, later); v.take != nil || len(v.waits) == 0 {
		t.Errorf("added again, a leaving timeout after the first wait: take %v, waits %q", v.take, v.waits)
	}
}

// A zone pruned while the restart rule looks at it, between rolesHeld and
// restartWaitSince, as a status request can be (CodeRabbit on #381): the
// rule puts no wait back with the time it was asked at, so the zone added
// again waits afresh, and does not take the newest a leaving timeout after
// that time.
func TestAPruneWhileTheRuleLooksPutsNoWaitBack(t *testing.T) {
	p := newThawRig(t, "racing.restart.example.", "")
	p.noRecord(p.n, freezeAt(t, 92, "none", "", ""))
	zd, ok := tdns.Zones.Get(p.zone)
	if !ok {
		t.Fatal("the zone is not among tdns's zones")
	}
	pruned := false
	restartWaitHook = func(zone string) {
		if pruned || !core.EqualNames(zone, p.zone) {
			return
		}
		pruned = true
		was := zd.Options[tdns.OptMultiProvider]
		zd.Options[tdns.OptMultiProvider] = false // the zone left the configuration
		p.conf.pruneInstructions()
		zd.Options[tdns.OptMultiProvider] = was
	}
	t.Cleanup(func() { restartWaitHook = nil })
	asked := time.Now()
	p.conf.restartView(p.zone, asked)
	if !pruned {
		t.Fatal("precondition: the rule did not reach the wait")
	}
	if p.store.keeps(p.zone) {
		t.Fatal("the serials of a zone that left the configuration are kept")
	}
	b := &p.conf.InternalMp.thaws
	b.mu.Lock()
	since, kept := b.restartWaits[canonicalName(p.zone)]
	b.mu.Unlock()
	if kept {
		t.Errorf("a wait put back for a pruned zone, since %s", since.Format(time.TimeOnly))
	}
	p.store.Note(p.zone, p.n, nil)
	p.store.Note(p.zone, freezeAt(t, 92, "none", "", ""), nil)
	later := asked.Add(leavingTimeoutFor(p.conf.MpConfig()) + time.Second)
	if v, _ := p.conf.restartView(p.zone, later); v.take != nil || len(v.waits) == 0 {
		t.Errorf("added again, a leaving timeout after the status request: take %v, waits %q", v.take, v.waits)
	}
}

// The active serial made known while the restart rule looks at the zone,
// between rolesHeld and restartWaitSince, as a status request can be beside
// the zone's turn (cubic on #381): the rule puts no wait back once know has
// ended it, so after a forget the rule waits afresh, and does not take the
// newest a leaving timeout after the status request.
func TestAKnowWhileTheRuleLooksPutsNoWaitBack(t *testing.T) {
	k := newThawRig(t, "knowing.restart.example.", "")
	k.noRecord(k.n, freezeAt(t, 92, "none", "", ""))
	known := false
	restartWaitHook = func(zone string) {
		if known || !core.EqualNames(zone, k.zone) {
			return
		}
		known = true
		k.conf.know(k.zone, SerialDigest{Serial: k.n.Serial, Digest: k.n.Digest()}, nil, false, roleB, knownFromLeader)
	}
	t.Cleanup(func() { restartWaitHook = nil })
	asked := time.Now()
	k.conf.restartView(k.zone, asked)
	if !known {
		t.Fatal("precondition: the rule did not reach the wait")
	}
	if k.known() != 41 {
		t.Fatalf("precondition: 41 made known while the rule looked: known %d", k.known())
	}
	b := &k.conf.InternalMp.thaws
	b.mu.Lock()
	since, kept := b.restartWaits[canonicalName(k.zone)]
	b.mu.Unlock()
	if kept {
		t.Errorf("a wait put back after the active serial was known, since %s", since.Format(time.TimeOnly))
	}
	// 41 known with 92 held agrees on 92 once S17b (#352) is built: the
	// record is lost, not forgotten by the operator (loseRecord)
	k.loseRecord(k.n, freezeAt(t, 92, "none", "", ""))
	later := asked.Add(leavingTimeoutFor(k.conf.MpConfig()) + time.Second)
	if v, _ := k.conf.restartView(k.zone, later); v.take != nil || len(v.waits) == 0 {
		t.Errorf("after a forget, a leaving timeout after the status request: take %v, waits %q", v.take, v.waits)
	}
}

// With no voting member under the newest serial, the other voting members'
// word counts like the leader's before the newest is taken (the project
// owner, 2026-12-08, on merging #360 into #381). Held: 41, under which a and
// b vote, and 92, with no voting member; b leads nothing by the election
// records. X: b tells 41 and nobody tells 92: 41 is taken at once, not after
// the wait for the fleet. Y: b tells 41 and n, with no role under either,
// tells 92: 41 is taken, not 92. S: 42, under which a and n vote, is held
// too, and n's telling of 42 was not heard lately: it stops 41 as #360's
// rule has it, so nothing is taken while the rule waits; the stamps as heard
// count, not only those heard within the leaving timeout.
func TestTheVotersWordComesBeforeANewestWithNoVotingMember(t *testing.T) {
	for _, c := range []struct {
		name string
		take uint32
	}{
		{name: "X", take: 41},
		{name: "Y", take: 41},
		{name: "S"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newThawRig(t, strings.ToLower(c.name)+".voters.novoter.restart.example.", "")
			none := freezeAt(t, 92, "none", "", "")
			switch c.name {
			case "S":
				older := freezeAt(t, 42, "y", "a,n", "")
				r.noRecord(r.n, older, none)
				r.hear(roleB, tells(r.n, none), true)
				r.hear(roleN, tells(older, none), true)
				r.stamps.mu.Lock()
				r.stamps.kept[canonicalName(roleN)].ZoneHeard[r.zone] = time.Now().Add(-2 * leavingTimeoutFor(r.conf.MpConfig()))
				r.stamps.mu.Unlock()
			default:
				r.noRecord(r.n, none)
				r.hear(roleB, tells(r.n, none), true)
				if c.name == "Y" {
					r.hear(roleN, tells(none, none), true)
				}
			}
			v, ok := r.conf.restartView(r.zone, time.Now())
			if !ok {
				t.Fatal("no view")
			}
			switch {
			case c.take == 0 && v.take != nil:
				t.Errorf("%d taken (%s)", v.take.Serial, v.from)
			case c.take == 0 && len(v.waits) == 0:
				t.Errorf("nothing taken and nothing waited for: %s", v.line())
			case c.take != 0 && (v.take == nil || v.take.Serial != c.take):
				t.Errorf("want %d taken, the view takes %+v: %s", c.take, v.take, v.line())
			case c.take != 0 && v.from != knownFromRecords:
				t.Errorf("%d taken from %q, want %q", c.take, v.from, knownFromRecords)
			}
			if c.take == 0 {
				return
			}
			r.conf.thawTurn(r.zone)
			if r.known() != c.take {
				t.Errorf("after the turn: known %d, want %d", r.known(), c.take)
			}
		})
	}
}

// roleU is a peer with an HSYNC3 record only where a test gives it one.
const roleU = "u.role.example."

// recordsWithU are freezeRecords with an ON record for roleU too.
var recordsWithU = append(slices.Clone(freezeRecords), `3600 IN HSYNC3 ON u u.role.example. .`)

// With no voting member under the newest serial, a member is one that a
// serial held lists in its HSYNC3 records (the project owner, 2026-12-09, on
// cubic's finding on #381). u, listed in no serial held, tells 93, which has
// no voting member, while 41, under which a and b vote, is held: 93 is not
// fetched from it. With 93 held too, u's telling of it takes nothing either:
// the rule waits for the fleet's word. The same with a newest that has an
// HSYNCPARAM and no HSYNC3 record, by which every peer would vote.
func TestAPeerNoSerialHeldListsNeitherFetchesNorTakesTheNewest(t *testing.T) {
	for _, c := range []struct {
		name   string
		newest func(t *testing.T) *Instructions
	}{
		{name: "records", newest: func(t *testing.T) *Instructions { return freezeAt(t, 91, "none", "", "") }},
		{name: "bare", newest: func(t *testing.T) *Instructions { return jAt(t, 91, `nsmgmt="agent" suffix="bare"`) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newThawRig(t, c.name+".unlisted.novoter.restart.example.", "")
			told := freezeAt(t, 93, "other", "", "")
			r.noRecord(r.n, c.newest(t))
			r.hear(roleU, tells(told, told), true)
			v, _ := r.conf.restartView(r.zone, time.Now())
			if len(v.fetch) != 0 || v.take != nil {
				t.Fatalf("a peer no serial held lists tells 93: fetch %+v, take %+v", v.fetch, v.take)
			}
			if len(v.waits) == 0 {
				t.Errorf("nothing waited for: %s", v.line())
			}

			if err := r.store.Hold(r.zone, told); err != nil {
				t.Fatal(err)
			}
			r.conf.thawTurn(r.zone)
			if r.known() != 0 {
				t.Fatalf("93 held, a peer no serial held lists tells it: known %d", r.known())
			}
			if line := r.conf.thawLine(r.zone); !strings.Contains(line, "waiting for the word of a member, as a serial held gives roles") {
				t.Errorf("the status while it waits: %q", line)
			}
		})
	}
}

// u, listed in the HSYNC3 records of 41 alone, is a member by a serial held:
// its telling of 93, which has no voting member, is fetched from it, and once
// held, taken on its word.
func TestAPeerASerialHeldListsIsAMemberForTheNewest(t *testing.T) {
	r := newThawRig(t, "listed.novoter.restart.example.", "")
	held := jAt(t, 41, `servers="a,b" nsmgmt="agent" suffix="u"`, recordsWithU...)
	told := freezeAt(t, 93, "other", "", "")
	r.noRecord(held, freezeAt(t, 91, "none", "", ""))
	r.hear(roleU, tells(told, told), true)
	v, _ := r.conf.restartView(r.zone, time.Now())
	if len(v.fetch) != 1 || v.fetch[0].member != roleU || v.fetch[0].sd != sd(told) {
		t.Fatalf("41 lists u, u tells 93: fetch %+v", v.fetch)
	}
	if err := r.store.Hold(r.zone, told); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.conf.restartView(r.zone, time.Now()); v.take == nil || *v.take != sd(told) || v.from != knownFromNoVoter {
		t.Fatalf("93 held, u tells it: take %+v from %q: %s", v.take, v.from, v.line())
	}
	r.conf.thawTurn(r.zone)
	if r.known() != 93 {
		t.Errorf("after the turn: known %d", r.known())
	}
}

// The leaving timeout still bounds the wait when only a peer no serial held
// lists tells the newest: nothing is taken on its word, and once the timeout
// has passed the newest is taken all the same.
func TestTheLeavingTimeoutTakesTheNewestThatOnlyAnUnlistedPeerTells(t *testing.T) {
	r := newThawRig(t, "timeout.unlisted.novoter.restart.example.", "")
	newest := freezeAt(t, 93, "none", "", "")
	r.noRecord(r.n, newest)
	r.hear(roleU, tells(newest, newest), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 0 {
		t.Fatalf("taken on the word of a peer no serial held lists: known %d", r.known())
	}
	b := &r.conf.InternalMp.thaws
	b.mu.Lock()
	if _, ok := b.restartWaits[canonicalName(r.zone)]; !ok {
		b.mu.Unlock()
		t.Fatal("the rule does not wait")
	}
	b.restartWaits[canonicalName(r.zone)] = time.Now().Add(-leavingTimeoutFor(r.conf.MpConfig()))
	b.mu.Unlock()
	r.conf.thawTurn(r.zone)
	if r.known() != 93 {
		t.Errorf("the leaving timeout passed: known %d: %s", r.known(), r.conf.thawLine(r.zone))
	}
}

// restartView reads the restart count before newestReading, its first read
// of the store: the zone pruned and added again right after that read gets no
// wait put back with the time the rule was asked at.
func TestTheRuleReadsTheRestartCountBeforeTheStore(t *testing.T) {
	p := newThawRig(t, "countfirst.restart.example.", "")
	p.noRecord(p.n, freezeAt(t, 92, "none", "", ""))
	zd, ok := tdns.Zones.Get(p.zone)
	if !ok {
		t.Fatal("the zone is not among tdns's zones")
	}
	pruned := false
	restartReadHook = func(zone string) {
		if pruned || !core.EqualNames(zone, p.zone) {
			return
		}
		pruned = true
		was := zd.Options[tdns.OptMultiProvider]
		zd.Options[tdns.OptMultiProvider] = false // the zone left the configuration
		p.conf.pruneInstructions()
		zd.Options[tdns.OptMultiProvider] = was
		p.store.Note(p.zone, p.n, nil)
		p.store.Note(p.zone, freezeAt(t, 92, "none", "", ""), nil)
	}
	t.Cleanup(func() { restartReadHook = nil })
	p.conf.restartView(p.zone, time.Now())
	if !pruned {
		t.Fatal("precondition: the hook did not run")
	}
	if !p.store.keeps(p.zone) {
		t.Fatal("precondition: the zone was not added again")
	}
	b := &p.conf.InternalMp.thaws
	b.mu.Lock()
	since, kept := b.restartWaits[canonicalName(p.zone)]
	b.mu.Unlock()
	if kept {
		t.Errorf("a wait put back by a rule that read the store before the prune, since %s", since.Format(time.TimeOnly))
	}
}

// A member with no record does not take the active serial of a member that
// neither leads nor votes under it.
func TestAMemberWithNoRecordIgnoresAnotherMembersActive(t *testing.T) {
	r := newThawRig(t, "notleader.restart.example.", roleB)
	r.noRecord(r.n)
	r.leadGroup(r.n, roleB)
	r.hear(roleN, tells(r.n, r.n), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 0 {
		t.Fatal("a member's active serial was taken that is not the leader's")
	}
	if line := r.conf.thawLine(r.zone); line != "active not known since the start; waiting for the leader's word" {
		t.Errorf("the status: %q", line)
	}
}

// groupHashOf is the hash of zone's group under in.
func groupHashOf(zone string, in *Instructions) string {
	m := zoneMakeUp(zone, in)
	return ComputeGroupHash(m.voting, m.auditors, m.noRole)
}

// A member with no record is placed by its newest serial. When that has
// another make-up than the serial active, it does not hold the group of the
// serial active, so no election record names its leader (tdns-mp #353). It
// takes the serial once every other voting member under it tells it, and is
// then placed by it.
func TestAMemberInAnotherGroupTakesWhatEveryOtherVoterTells(t *testing.T) {
	r := newThawRig(t, "othergroup.restart.example.", "")
	active, newest := voters3(t, 41, "x"), freezeAt(t, 43, "y", "a,b", "")
	r.noRecord(active, newest)
	withStore(t, r.store)
	pgm := NewProviderGroupManager(roleA)
	pgm.RecomputeGroups()
	if pg := pgm.GetGroupForZone(ZoneName(r.zone)); pg == nil || pg.GroupHash != groupHashOf(r.zone, newest) {
		t.Fatalf("not placed by its newest serial: %+v", pg)
	}

	r.hear(roleB, tells(active, newest), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 0 {
		t.Fatalf("taken with another voting member unheard: %d", r.known())
	}
	st := tells(active, newest)
	st.Thaw = &Thaw{From: SerialDigest{Serial: 40, Digest: "x"}, To: sd(active)}
	r.hear(roleN, st, true)
	r.conf.thawTurn(r.zone)
	if r.known() != 41 {
		t.Fatalf("not taken once every other voting member tells it: %s", r.conf.thawLine(r.zone))
	}
	if got := status(t, r.store, r.zone); got.LastThaw == nil || got.LastThaw.To != sd(active) {
		t.Errorf("the thaw told with it was not kept: %+v", got)
	}
	pgm.RecomputeGroups()
	if pg := pgm.GetGroupForZone(ZoneName(r.zone)); pg == nil || pg.GroupHash != groupHashOf(r.zone, active) {
		t.Errorf("not placed by the serial taken: %+v", pg)
	}
}

// One member's telling is not enough while another voting member under that
// serial is unheard, not heard lately, differs, or none of them tells it.
func TestAMemberInAnotherGroupWaitsForEveryOtherVoter(t *testing.T) {
	active, newest := voters3(t, 41, "x"), freezeAt(t, 43, "y", "a,b", "")
	stamp := func(st InstrStamp) *InstrStamp { return &st }
	otherDigest := tells(active, newest)
	otherDigest.ActiveDigest = "x"
	for _, c := range []struct {
		name  string
		bob   InstrStamp
		nina  *InstrStamp
		later time.Duration
	}{
		{name: "unheard", bob: tells(active, newest)},
		{name: "another serial", bob: tells(active, newest), nina: stamp(tells(voters3(t, 42, "z"), newest))},
		{name: "another digest", bob: tells(active, newest), nina: &otherDigest},
		{name: "none tells it", bob: unknownStamp(newest), nina: stamp(unknownStamp(newest))},
		{name: "not heard lately", bob: tells(active, newest), nina: stamp(tells(active, newest)), later: 2 * time.Hour},
	} {
		r := newThawRig(t, strings.ReplaceAll(c.name, " ", "-")+".waits.othergroup.restart.example.", "")
		r.noRecord(active, newest)
		r.hear(roleB, c.bob, true)
		if c.nina != nil {
			r.hear(roleN, *c.nina, true)
		}
		if v, ok := r.conf.restartView(r.zone, time.Now().Add(c.later)); !ok || v.take != nil {
			t.Errorf("%s: the view takes %+v", c.name, v.take)
		}
	}
}

// A voting member with no record is no objection, as for a leader with no
// record, as long as another tells the serial.
func TestAMemberWithNoRecordCountsAsNoObjectionToAMember(t *testing.T) {
	r := newThawRig(t, "noobjection.othergroup.restart.example.", "")
	active, newest := voters3(t, 41, "x"), freezeAt(t, 43, "y", "a,b", "")
	r.noRecord(active, newest)
	r.hear(roleB, tells(active, newest), true)
	r.hear(roleN, unknownStamp(newest), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 41 {
		t.Fatalf("not taken: %s", r.conf.thawLine(r.zone))
	}
}

// One with no vote under the serial, a newcomer or the auditor, takes it the
// same way: from every voting member under it, with no election record.
func TestOneWithNoVoteUnderTheSerialTakesWhatEveryVoterTells(t *testing.T) {
	for _, app := range []tdns.AppType{AppTypeMPAgent, AppTypeMPAuditor} {
		r := newThawRig(t, tdns.AppTypeToString[app]+".novote.othergroup.restart.example.", "")
		old := tdns.Globals.App.Type
		tdns.Globals.App.Type = app
		t.Cleanup(func() { tdns.Globals.App.Type = old })
		if app == AppTypeMPAuditor {
			r.conf.InternalMp.LeaderElectionManager = nil
		}
		active, newest := freezeAt(t, 41, "x", "b,n", ""), voters3(t, 43, "y")
		r.noRecord(active, newest)
		r.hear(roleB, tells(active, newest), true)
		r.conf.thawTurn(r.zone)
		if r.known() != 0 {
			t.Fatalf("%v: taken with one voting member unheard: %d", app, r.known())
		}
		r.hear(roleN, tells(active, newest), true)
		r.conf.thawTurn(r.zone)
		if r.known() != 41 {
			t.Fatalf("%v: not taken: %s", app, r.conf.thawLine(r.zone))
		}
	}
}

// A serial told that it must fetch comes first: another it holds that would
// pass is not taken in its place (cubic's review of #360).
func TestAMemberFetchesASerialToldBeforeItTakesAnother(t *testing.T) {
	r := newThawRig(t, "fetchfirst.othergroup.restart.example.", "")
	held, notHeld, newest := freezeAt(t, 41, "x", "a,b", ""), freezeAt(t, 42, "y", "a,n", ""), voters3(t, 43, "z")
	r.noRecord(held, newest)
	r.hear(roleB, tells(held, newest), true)
	r.hear(roleN, tells(notHeld, newest), true)
	v, ok := r.conf.restartView(r.zone, time.Now())
	if !ok || v.take != nil {
		t.Fatalf("taken with a serial told left to fetch: %+v", v.take)
	}
	if len(v.fetch) != 1 || v.fetch[0].sd != sd(notHeld) {
		t.Errorf("the serial told is not fetched: %+v", v.fetch)
	}
}

// A serial that passes by itself is not taken while a voting member tells
// another it votes under: the one that passes may be one a leaving member has
// not moved on from. Once that member tells the other too, it is the one taken.
func TestAMemberTakesNoSerialWhileAVoterTellsAnother(t *testing.T) {
	r := newThawRig(t, "another.othergroup.restart.example.", "")
	stale, active, newest := freezeAt(t, 41, "x", "a,b", ""), voters3(t, 42, "y"), freezeAt(t, 43, "z", "a,n", "")
	r.noRecord(stale, active, newest)
	r.hear(roleB, tells(stale, newest), true)
	r.hear(roleN, tells(active, newest), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 0 {
		t.Fatalf("taken while a voting member tells another: %d", r.known())
	}
	r.hear(roleB, tells(active, newest), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 42 {
		t.Fatalf("not taken once they agree: %s", r.conf.thawLine(r.zone))
	}
}

// Two serials that each pass, which takes voting members with nobody in
// common but this agent, are neither taken.
func TestAMemberTakesNeitherOfTwoSerialsThatPass(t *testing.T) {
	r := newThawRig(t, "twopass.othergroup.restart.example.", "")
	first, second, newest := freezeAt(t, 41, "x", "a,b", ""), freezeAt(t, 42, "y", "a,n", ""), voters3(t, 43, "z")
	r.noRecord(first, second, newest)
	r.hear(roleB, tells(first, newest), true)
	r.hear(roleN, tells(second, newest), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 0 {
		t.Fatalf("one of two serials was taken: %d", r.known())
	}
}

// A telling not heard lately stops only an older serial. A serial told stays
// told (design 3.7), so the one that passes is not taken below it, held or not.
// A member gone on an older serial says nothing against the one every other
// voting member tells, and a fetch it will not answer holds no zone (external
// review of #360, N1). Heard lately, an older serial told is fetched first as
// any other.
func TestATellingNotHeardLatelyStopsOnlyAnOlderSerial(t *testing.T) {
	for _, c := range []struct {
		name         string
		passes, told uint32
		held, lately bool
		take         uint32
		fetch        uint32
	}{
		{name: "newer held", passes: 41, told: 42, held: true},
		{name: "newer not held", passes: 41, told: 42, fetch: 42},
		{name: "older held", passes: 42, told: 41, held: true, take: 42},
		{name: "older not held", passes: 42, told: 41, take: 42},
		{name: "older not held heard lately", passes: 42, told: 41, lately: true, fetch: 41},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newThawRig(t, strings.ReplaceAll(c.name, " ", "-")+".silent.othergroup.restart.example.", "")
			passes, told, newest := freezeAt(t, c.passes, "x", "a,b", ""), freezeAt(t, c.told, "y", "a,n", ""), voters3(t, 43, "z")
			copies := []*Instructions{passes, newest}
			if c.held {
				copies = append(copies, told)
			}
			slices.SortFunc(copies, func(a, b *Instructions) int { return CompareSerial(a.Serial, b.Serial) })
			r.noRecord(copies...)
			r.hear(roleB, tells(passes, newest), true)
			r.hear(roleN, tells(told, newest), true)
			if !c.lately {
				r.stamps.mu.Lock()
				r.stamps.kept[canonicalName(roleN)].ZoneHeard[r.zone] = time.Now().Add(-2 * time.Hour)
				r.stamps.mu.Unlock()
			}
			v, ok := r.conf.restartView(r.zone, time.Now())
			if !ok {
				t.Fatal("no view")
			}
			switch {
			case c.take == 0 && v.take != nil:
				t.Errorf("%d taken", v.take.Serial)
			case c.take != 0 && (v.take == nil || v.take.Serial != c.take):
				t.Errorf("want %d taken, the view takes %+v: %s", c.take, v.take, v.line())
			}
			switch {
			case c.fetch == 0 && len(v.fetch) != 0:
				t.Errorf("a fetch left in the view: %+v", v.fetch)
			case c.fetch != 0 && (len(v.fetch) != 1 || v.fetch[0].sd.Serial != c.fetch):
				t.Errorf("want serial %d fetched, the view fetches %+v", c.fetch, v.fetch)
			}
		})
	}
}

// An agent that lost its store, and whose copy gives it no role, hears the
// voting members tell the zone's active serial and asks one of them for it.
// Its admission read that copy, so it refused the answer to its own request,
// never held the serial and never took it, and the others waited for it with
// no end. The answer is let in while the request is out, and nothing else of
// the sender's about the zone. Once the serial is taken, the agent talks by
// it.
func TestAMemberWhoseCopyGivesItNoRoleTakesTheSerialItFetches(t *testing.T) {
	for _, c := range []struct {
		zone    string
		records []string
		listed  bool
	}{
		{"norecord.restart.example.", freezeRecords[1:], false},
		{"norole.restart.example.", freezeRecords, true},
	} {
		t.Run(c.zone, func(t *testing.T) {
			r := newThawRig(t, c.zone, "")
			// a zone they both hold a role in, so that b and n are no LEGACY peers
			seedRoles(t, "shared."+c.zone, []string{roleA, roleB, roleN}, nil, nil)
			active, newest := voters3(t, 41, "x"), jAt(t, 43, `servers="b,n" nsmgmt="agent" suffix="y"`, c.records...)
			r.noRecord(newest)
			withStore(t, r.store)
			ar, msgQs, tm := r.conf.InternalMp.AgentRegistry, r.conf.InternalMp.MsgQs, r.conf.InternalMp.MPTransport
			ar.MPTransport, tm.LocalID = tm, roleA
			tm.getZone = func(name string) (*tdns.ZoneData, bool) { return tdns.Zones.Get(name) }
			ar.S.Set(AgentId(roleB), NewAgent(AgentId(roleB)))
			ar.S.Set(AgentId(roleN), NewAgent(AgentId(roleN)))
			if ok, _ := tm.IsPeerAuthorized(roleB, r.zone); ok && !c.listed {
				t.Fatal("a member is let in with no request out, and its copy has no record for this agent: the test shows nothing")
			}

			// The member answers, and its answer meets what admits a message
			// at this agent, in the transport's order. Another answer is
			// refused only from a sender let in for this answer alone.
			refused := make(chan string, 2)
			prev := sendConfigRfi
			t.Cleanup(func() { sendConfigRfi = prev })
			sendConfigRfi = func(_ *AgentRegistry, agent *Agent, msg *AgentMsgPost) (*AgentMsgResponse, error) {
				sender := string(agent.ID)
				ok, why := tm.IsPeerAuthorized(sender, r.zone)
				switch {
				case !ok:
					refused <- why
				case !tm.keyHandOverOnly(configMessage(t, sender, ZoneName(r.zone), "instructions")):
					refused <- "let in, and not let through"
				case tm.admittedForKeyOnly(sender, r.zone) && tm.keyHandOverOnly(configMessage(t, sender, ZoneName(r.zone), "upstream")):
					refused <- "another answer of the sender's is let through"
				case !tm.keyAsks.confirmExpected(sender, msg.DistributionID):
					refused <- "the request's delivery confirmation is not let in"
				default:
					msgQs.configWaiters.deliver(rfiWaitKey(sender, r.zone, "instructions", msg.Nonce),
						&ConfigResponseMsg{SenderID: sender, Zone: r.zone, Subtype: "instructions", ConfigData: instructionsAnswer(r.zone, active)})
				}
				return &AgentMsgResponse{}, nil
			}

			r.hear(roleB, tells(active, newest), true)
			r.hear(roleN, tells(active, newest), true)
			r.conf.thawTurn(r.zone)
			waitUntil(t, "the serial asked for is not held", func() bool {
				select {
				case why := <-refused:
					t.Fatalf("the answer to its own request: %s", why)
				default:
				}
				return r.store.readingAt(r.zone, sd(active)) != nil
			})
			r.conf.thawTurn(r.zone)
			if r.known() != 41 {
				t.Fatalf("the serial fetched was not taken: %s", r.conf.thawLine(r.zone))
			}
			if ok, why := tm.IsPeerAuthorized(roleB, r.zone); !ok || tm.admittedForKeyOnly(roleB, r.zone) {
				t.Errorf("not a member in full by the serial taken: %v, %s", ok, why)
			}
		})
	}
}

// A leader with no record takes the active serial that every voting member
// with a record tells.
func TestALeaderWithNoRecordTakesWhatEveryVotingMemberWithARecordTells(t *testing.T) {
	r := newThawRig(t, "records.restart.example.", roleA)
	n := voters3(t, 41, "n")
	r.noRecord(n)
	r.hear(roleB, tells(n, n), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 0 {
		t.Fatal("known before every voting member was heard")
	}
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, roleN+" (not heard)") {
		t.Errorf("the status does not name the member not heard: %q", line)
	}
	// heard, but telling nothing of the zone (plan S22)
	r.operational(roleN)
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, roleN+" (tells nothing of the zone)") {
		t.Errorf("the status of a member heard that tells nothing of the zone: %q", line)
	}
	r.hear(roleN, tells(n, n), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 41 {
		t.Fatalf("not known from the members' records: %+v", status(t, r.store, r.zone))
	}
}

// A voting member that tells no active serial is no objection.
func TestAMemberWithNoRecordCountsAsNoObjection(t *testing.T) {
	r := newThawRig(t, "noobjection.restart.example.", roleA)
	n := voters3(t, 41, "n")
	r.noRecord(n)
	r.hear(roleB, tells(n, n), true)
	r.hear(roleN, unknownStamp(n), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 41 {
		t.Fatalf("a member with no record held the leader: %+v", status(t, r.store, r.zone))
	}
}

// Of a from-serial and its target, the last thaw told decides.
func TestTheLastThawToldBreaksATie(t *testing.T) {
	r := newThawRig(t, "tie.restart.example.", roleA)
	n, v := voters3(t, 41, "n"), voters3(t, 42, "v")
	r.noRecord(n, v)
	r.hear(roleB, tells(n, v), true)
	st := tells(v, v)
	st.Thaw = &Thaw{From: sd(n), To: sd(v)}
	r.hear(roleN, st, true)
	r.conf.thawTurn(r.zone)
	got := status(t, r.store, r.zone)
	if r.known() != 42 || got.LastThaw == nil || got.LastThaw.To != sd(v) {
		t.Fatalf("the thaw's target was not taken: %+v", got)
	}
}

// A leader and a member that both lack a record do not wait for each
// other: the member waits for the leader's word, and the leader counts the
// member as no objection (TestAMemberWithNoRecordCountsAsNoObjection).
func TestALeaderAndAMemberWithNoRecordDoNotWaitForEachOther(t *testing.T) {
	r := newThawRig(t, "nowait.restart.example.", roleB)
	r.noRecord(r.n)
	r.leadGroup(r.n, roleB)
	r.hear(roleB, unknownStamp(r.n), true) // the leader knows nothing yet either
	r.conf.thawTurn(r.zone)
	if r.known() != 0 {
		t.Fatal("known with no word")
	}
	r.hear(roleB, tells(r.n, r.n), true) // the leader knows it now
	r.conf.thawTurn(r.zone)
	if r.known() != 41 {
		t.Fatal("the leader's word was not taken")
	}
}

// Records that differ hold the leader, and its status names who tells what
// and the forget command.
func TestRecordsThatDifferNameTheForgetRemedy(t *testing.T) {
	r := newThawRig(t, "differ.restart.example.", roleA)
	n, x := voters3(t, 41, "n"), voters3(t, 43, "x")
	r.noRecord(n, x)
	r.hear(roleB, tells(n, x), true)
	r.hear(roleN, tells(x, x), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 0 {
		t.Fatal("known from records that differ")
	}
	want := "no record; the voting members with a record differ (" + roleB + " tells 41, " + roleN + " tells 43); to start over, run `agent zone instructions forget` at the agents that hold a record"
	if line := r.conf.thawLine(r.zone); line != want {
		t.Errorf("the status:\n got %q\nwant %q", line, want)
	}
}

// The auditor runs the rule of a member: its own record, or the leader's
// word, never the word of one that neither leads nor votes under the serial.
// It has no election manager: the leader is the one the gossip table's
// election records name.
func TestTheAuditorTakesItsRecordOrTheLeadersWord(t *testing.T) {
	r := newThawRig(t, "auditor.restart.example.", roleA)
	old := tdns.Globals.App.Type
	tdns.Globals.App.Type = AppTypeMPAuditor
	t.Cleanup(func() { tdns.Globals.App.Type = old })
	r.conf.InternalMp.LeaderElectionManager = nil
	r.restart()
	if r.known() != 41 {
		t.Fatal("the auditor did not take its own record")
	}
	r.noRecord(r.n)
	gst := NewGossipStateTable(roleN)
	m := zoneMakeUp(r.zone, r.n)
	gst.Elections[ComputeGroupHash(m.voting, m.auditors, m.noRole)] = &GroupElectionState{Leader: roleB, Term: 1, LeaderExpiry: time.Now().Add(time.Hour)}
	r.conf.InternalMp.AgentRegistry.GossipStateTable = gst
	r.hear(roleN, tells(r.n, r.n), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 0 {
		t.Fatal("the auditor took a member's word")
	}
	r.hear(roleB, tells(r.n, r.n), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 41 {
		t.Fatal("the auditor did not take the leader's word")
	}
}

// Until the active serial is known nothing starts: the zone is frozen, the
// leader's work at the parent is held, and the parts are handed nothing.
func TestAnAgentWithNoRecordStartsNothingUntilItKnowsTheActiveSerial(t *testing.T) {
	r := newThawRig(t, "startsnothing.restart.example.", roleA)
	mpzd, _ := Zones.Get(r.zone)
	mpzd.Options[tdns.OptMultiProvider] = true
	r.noRecord(r.n)
	if why := r.conf.zoneFrozen(r.zone); len(why) != 1 || why[0] != "the active serial is not known" {
		t.Errorf("frozen: %v", why)
	}
	if held, _ := r.conf.syncHeld(r.zone, syncOther); !held {
		t.Error("the leader's sync is not held")
	}
	if h := r.conf.wantedHandover(r.zone); h != nil {
		t.Errorf("a hand-over is wanted: %+v", h)
	}
	r.hear(roleB, unknownStamp(r.n), true)
	r.conf.thawTurn(r.zone) // the common newest
	if r.known() != 41 {
		t.Fatal("not known")
	}
	if why := r.conf.zoneFrozen(r.zone); len(why) > 0 {
		t.Errorf("frozen once known: %v", why)
	}
	if h := r.conf.wantedHandover(r.zone); h == nil || h.Serial != 41 {
		t.Errorf("the hand-over once known: %+v", h)
	}
}

// With no active serial known the agent still talks: it votes, tells its
// stamp, and asks its voting peers for the zone's state, by its newest
// serial.
func TestARestartedAgentStillVotesBeatsAndAsksForCatchUp(t *testing.T) {
	r := newThawRig(t, "talks.restart.example.", roleB)
	r.noRecord(r.n)
	if !votesInZone(ZoneName(r.zone), roleA) {
		t.Error("it does not vote")
	}
	entry := r.stamps.entryFor(roleB)
	if entry == nil {
		t.Fatal("no stamp in its beats")
	}
	st := entry.Members[roleA].Instr[r.zone]
	if st.Known || st.Newest != 41 || st.NewestDigest != r.n.Digest() {
		t.Errorf("its stamp: %+v", st)
	}
	if peers := votingPeers(ZoneName(r.zone), roleA); len(peers) != 1 || peers[0] != roleB {
		t.Errorf("the voting peers it asks: %v", peers)
	}
}

// Before the first load the zones are placed in their groups by the
// stored serials: the active reading, or with none known the newest.
func TestStartUpPlacesZonesInGroupsFromTheStoredReadings(t *testing.T) {
	r := newThawRig(t, "groups.restart.example.", roleA)
	pgm := NewProviderGroupManager(roleA)
	r.conf.InternalMp.AgentRegistry.ProviderGroupManager = pgm
	mpzd, _ := Zones.Get(r.zone)
	mpzd.Ready = false
	t.Cleanup(func() { mpzd.Ready = true })
	r.conf.placeGroupsAtStart()
	pg := pgm.GetGroupForZone(ZoneName(r.zone))
	if pg == nil || !isAmong(pg.VotingMembers, roleA) || !isAmong(pg.VotingMembers, roleB) {
		t.Fatalf("by the active reading: %+v", pg)
	}
	r.noRecord(voters3(t, 41, "n"))
	r.conf.placeGroupsAtStart()
	if pg := pgm.GetGroupForZone(ZoneName(r.zone)); pg == nil || !isAmong(pg.VotingMembers, roleN) {
		t.Fatalf("by the newest serial: %+v", pg)
	}
}

// writeUnenforced writes the zone's record as S2 to S6 kept it: its active
// serial followed the copy, not enforced.
func (r *thawRig) writeUnenforced(in *Instructions) {
	r.t.Helper()
	if err := r.store.update(r.zone, func(z *zoneSerials) error {
		z.Active, z.Held, z.Enforced = &heldSerial{SerialDigest: sd(in), Reading: in, Since: time.Now()}, nil, false
		return nil
	}); err != nil {
		r.t.Fatal(err)
	}
}

// A record kept before S7 counts as none at the start: its serial is held,
// none active.
func TestRecordsWrittenBeforeEnforcementCountAsNone(t *testing.T) {
	r := newThawRig(t, "unenforced.restart.example.", roleA)
	r.writeUnenforced(r.n)
	r.restart()
	st := status(t, r.store, r.zone)
	if st.Active != nil || st.Newest == nil || *st.Newest != sd(r.n) || st.Phase != PhaseNotKnown {
		t.Fatalf("after the start: %+v", st)
	}
}

// The first start after the upgrade: nobody has a record, and the leader
// makes the newest serial every voting member tells active.
func TestTheFirstStartAfterTheUpgradeMakesTheCommonNewestActive(t *testing.T) {
	r := newThawRig(t, "upgrade.restart.example.", roleA)
	r.writeUnenforced(r.n)
	r.restart()
	r.store.Note(r.zone, r.v, nil)
	r.hear(roleB, unknownStamp(r.n), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 0 {
		t.Fatal("known while b's newest differs")
	}
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, roleB+" (newest 41)") {
		t.Errorf("the status: %q", line)
	}
	r.hear(roleB, unknownStamp(r.v), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 42 {
		t.Fatalf("the common newest is not active: %+v", status(t, r.store, r.zone))
	}
}

// The first activation after the upgrade does not wait for a rollover: no
// serial is active to protect.
func TestTheFirstActivationAfterTheUpgradeIgnoresARolloverUnderWay(t *testing.T) {
	r := newThawRig(t, "rollover.restart.example.", roleA)
	r.noRecord(r.n)
	r.conf.InternalMp.MPTransport.pendingDnskeyPropagations["k"] = &PendingDnskeyPropagation{Zone: ZoneName(r.zone)}
	st := unknownStamp(r.n)
	st.Rollover = true
	r.hear(roleB, st, true)
	r.conf.thawTurn(r.zone)
	if r.known() != 41 {
		t.Fatal("a rollover held the first activation")
	}
}

// A copy below the highest serial held is not adopted after a restart
// either, active serial known or not.
func TestACopyBelowTheHighestHeldIsRefusedAfterARestart(t *testing.T) {
	r := newThawRig(t, "below.restart.example.", roleA)
	r.noRecord(r.v)
	r.restart()
	r.store.Note(r.zone, r.n, nil)
	st := status(t, r.store, r.zone)
	if st.Newest == nil || st.Newest.Serial != 42 || r.store.readingAt(r.zone, sd(r.n)) != nil {
		t.Fatalf("after an older copy: %+v", st)
	}
}

// A member whose copy is older than the active serial the leader tells
// fetches it, and starts nothing until it holds it.
func TestAMemberWhoseCopyIsOlderFetchesAndStartsNothing(t *testing.T) {
	r := newThawRig(t, "older.restart.example.", roleB)
	var fetched []string
	r.stamps.fetch = func(zone string) (string, bool) { fetched = append(fetched, zone); return zone, true }
	r.noRecord(r.n)
	r.leadGroup(r.v, roleB)
	r.hear(roleB, tells(r.v, r.v), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 0 {
		t.Fatal("known without holding the serial")
	}
	if len(fetched) != 1 || !r.fetchAsked(42, roleB) {
		t.Errorf("not fetched: the copy %v, the instructions asked %v", fetched, r.fetchAsked(42, roleB))
	}
	if line := r.conf.thawLine(r.zone); line != "active not known since the start; fetching serial 42 from "+roleB {
		t.Errorf("the status: %q", line)
	}
	if err := r.store.Hold(r.zone, r.v); err != nil {
		t.Fatal(err)
	}
	r.conf.thawTurn(r.zone)
	if r.known() != 42 {
		t.Fatal("not known once held")
	}
}

// A provider new under a serial, with no role in it, talks and starts
// nothing until it hears the active serial from the leader.
func TestANewcomerStartsNothingUntilItHearsTheActiveSerial(t *testing.T) {
	r := newThawRig(t, "newcomer.restart.example.", roleB)
	in := freezeAt(t, 41, "n", "b,n", "")
	r.noRecord(in)
	if votesInZone(ZoneName(r.zone), roleA) {
		t.Fatal("the newcomer votes")
	}
	r.leadGroup(in, roleB)
	r.conf.thawTurn(r.zone)
	if r.known() != 0 || len(r.conf.zoneFrozen(r.zone)) == 0 {
		t.Fatal("the newcomer started")
	}
	r.hear(roleB, tells(in, in), true)
	r.conf.thawTurn(r.zone)
	if r.known() != 41 {
		t.Fatal("the leader's word was not taken")
	}
}

// A member's tellings count only from its last start: a record it told
// before it restarted without one is no record.
func TestTellingsCountOnlyFromTheLastStart(t *testing.T) {
	r := newThawRig(t, "epoch.restart.example.", roleA)
	n, x := voters3(t, 41, "n"), voters3(t, 43, "x")
	r.noRecord(n)
	r.hearAt(roleB, 1, tells(x, x)) // from before b's restart
	r.hearAt(roleB, 2, unknownStamp(n))
	r.hearAt(roleN, 1, unknownStamp(n))
	r.conf.thawTurn(r.zone)
	if r.known() != 41 {
		t.Fatalf("b's earlier telling counted: %+v", status(t, r.store, r.zone))
	}
}

// An agent restarted with its record during agreeing, with a rollover
// under way at another signer, resumes: the thaw follows the rollover's
// end.
func TestARestartDuringAgreeingWithARolloverUnderWayDoesNotDeadlock(t *testing.T) {
	r := newThawRig(t, "agreeing.restart.example.", roleA)
	r.agree()
	r.restart()
	r.hold()
	st := r.agreeing()
	st.Rollover = true
	r.hear(roleB, st, true)
	r.conf.thawTurn(r.zone)
	if r.active() != 41 {
		t.Fatal("thawed during the rollover")
	}
	r.hear(roleB, r.agreeing(), true)
	r.conf.thawTurn(r.zone)
	if r.active() != 42 {
		t.Fatalf("no thaw after the rollover: %+v", r.view())
	}
}

// Every agent restarted at rest resumes from its records, at once.
func TestEveryAgentRestartedResumes(t *testing.T) {
	r := newThawRig(t, "resumes.restart.example.", roleA)
	r.restart()
	if r.known() != 41 || len(r.conf.zoneFrozen(r.zone)) > 0 {
		t.Fatalf("after the restart: %+v", status(t, r.store, r.zone))
	}
	r.agree()
	r.hold()
	r.hear(roleB, r.agreeing(), true)
	r.conf.thawTurn(r.zone)
	if r.active() != 42 {
		t.Fatal("no thaw after the restart")
	}
}

// While the zone's active serial is not known the answer time of its
// requests stands still; an answer that arrived and is kept stops it too.
// From when the active serial is known it runs again, for 30 s or two beat
// intervals, and a kept answer that is not handled in that time fails its
// request, which is asked again.
func TestArrivedStopsTheAnswerTime(t *testing.T) {
	const zone = "arrived.restart.example."
	catchUpZone(t, zone, []string{roleA, roleB}, nil, nil)
	r := newTrackerRig(t, roleA) // not run: the test drives the sender's steps
	r.setUp(roleB, true)
	unknown := true
	r.t.activeUnknown = func(ZoneName) bool { return unknown }
	r.t.beat = time.Minute
	r.t.Ask(zone, roleB, catchUpStart)
	now := time.Now()
	_, cu, _ := r.t.step(roleB, now)
	r.t.sent(zone, roleB, cu.Request, nil)
	if _, _, next := r.t.step(roleB, now.Add(time.Hour)); !next.IsZero() || r.entry(zone, roleB).State != catchUpSent {
		t.Fatalf("the answer time ran while the active serial was not known: %+v", r.entry(zone, roleB))
	}
	r.t.Arrived(zone, roleB, cu)
	unknown = false
	if r.t.step(roleB, now.Add(time.Hour)); r.entry(zone, roleB).State != catchUpSent {
		t.Fatal("the request of a kept answer failed")
	}
	r.t.activeChanged(zone)
	if e := r.entry(zone, roleB); e.arrived || time.Until(e.deadline) < 110*time.Second {
		t.Fatalf("the answer time from when the active serial is known: %+v", e)
	}
	r.t.step(roleB, time.Now().Add(3*time.Minute))
	if e := r.entry(zone, roleB); e.State != catchUpRetry {
		t.Errorf("a kept answer not handled in time did not fail its request: %+v", e)
	}
}

// A request whose answer came and is kept waits for nothing more from the
// peer: it leaves its place among the eight in flight, while the zone's
// active serial is not known as after.
func TestAKeptAnswerLeavesItsPlaceAmongTheRequestsInFlight(t *testing.T) {
	var zones []ZoneName
	for i := range catchUpInFlight + 1 {
		zone := "z" + string(rune('a'+i)) + ".inflight.restart.example."
		catchUpZone(t, zone, []string{roleA, roleB}, nil, nil)
		zones = append(zones, ZoneName(zone))
	}
	r := newTrackerRig(t, roleA) // not run: the test drives the sender's steps
	r.setUp(roleB, true)
	r.t.activeUnknown = func(ZoneName) bool { return true }
	for _, zone := range zones {
		r.t.Ask(zone, roleB, catchUpStart)
	}
	now := time.Now()
	asked := map[ZoneName]*CatchUp{}
	for range catchUpInFlight {
		zone, cu, _ := r.t.step(roleB, now)
		if cu == nil {
			t.Fatalf("%d requests in flight; want %d", len(asked), catchUpInFlight)
		}
		r.t.sent(zone, roleB, cu.Request, nil)
		asked[zone] = cu
	}
	if zone, cu, _ := r.t.step(roleB, now); cu != nil {
		t.Fatalf("a ninth request in flight, for %s", zone)
	}
	r.t.Arrived(zones[0], roleB, asked[zones[0]])
	if zone, cu, _ := r.t.step(roleB, now); cu == nil || zone != zones[catchUpInFlight] {
		t.Errorf("after a kept answer the next request is %q; want %s", zone, zones[catchUpInFlight])
	}
}

// An acknowledgement that comes after the answer, kept, and after the
// active serial became known leaves the answer time that activeChanged gave
// the request.
func TestALateAcknowledgementLeavesTheAnswerTime(t *testing.T) {
	const zone = "lateack.restart.example."
	catchUpZone(t, zone, []string{roleA, roleB}, nil, nil)
	r := newTrackerRig(t, roleA) // not run: the test drives the sender's steps
	r.setUp(roleB, true)
	unknown := true
	r.t.activeUnknown = func(ZoneName) bool { return unknown }
	r.t.beat = time.Minute
	r.t.Ask(zone, roleB, catchUpStart)
	_, cu, _ := r.t.step(roleB, time.Now())
	r.t.Arrived(zone, roleB, cu)
	unknown = false
	r.t.activeChanged(zone)
	r.t.sent(zone, roleB, cu.Request, nil)
	if e := r.entry(zone, roleB); time.Until(e.deadline) < 110*time.Second {
		t.Errorf("the acknowledgement cut the answer time to %s: %+v", time.Until(e.deadline).Round(time.Second), e)
	}
}

// While the active serial is not known a catch-up answer is kept, whatever
// its sender's stamp, and its request's answer time stands still
// (Arrived); once the serial is known the answer is released and handled,
// and the request is answered.
func TestACatchUpAnswerIsKeptWhileTheActiveSerialIsUnknown(t *testing.T) {
	r := newReceiveRig(t, "catchup.restart.example.")
	tr := newCatchUpTracker(roleA, nil, time.Hour)
	tr.operational = func(AgentId) bool { return true }
	tr.activeUnknown = func(zone ZoneName) bool { return r.store.activeUnknown(string(zone)) }
	r.conf.InternalMp.CatchUp = tr
	if err := r.store.Forget(r.zone); err != nil {
		t.Fatal(err)
	}
	r.store.Note(r.zone, r.n, nil)
	tr.Ask(ZoneName(r.zone), roleB, catchUpStart)
	_, cu, _ := tr.step(roleB, time.Now())
	if cu == nil {
		t.Fatal("no request to send")
	}
	tr.sent(ZoneName(r.zone), roleB, cu.Request, nil)
	answer := completeAnswer(cu.Request)
	resp := make(chan *AgentMsgResponse, 1)
	r.conf.applyRemoteUpdate(context.Background(), r.zdr, &SynchedDataUpdate{Zone: ZoneName(r.zone), AgentId: roleB, UpdateType: "remote",
		Update:            &ZoneUpdate{Zone: ZoneName(r.zone), AgentId: roleB, Operations: []core.RROperation{r.bNS("ns1.b.example.")}},
		OriginatingDistID: "a1", OriginatingInstr: &MsgStamp{Epoch: 1, Seq: stampSeq.Add(1), InstrStamp: unknownStamp(r.n)},
		Mechanism: "DNS", OriginatingTime: time.Now(), DeliveredBy: roleB, CatchUp: answer, Response: resp}, r.conf.InternalMp.MsgQs)
	if got := r.answered("a1"); len(got) != 1 || got[0].Status != "PENDING" || got[0].Message != "kept: this agent does not know its active serial yet, nor did the sender tell one" {
		t.Errorf("the answer to b: %+v", got)
	}
	if len(r.kept()) != 1 || len(r.nsOf(roleB)) != 0 {
		t.Fatalf("not kept: the kept list %+v, b's NS %v", r.kept(), r.nsOf(roleB))
	}
	if e := tr.peers[ZoneName(r.zone)][roleB]; e == nil || !e.arrived || e.Complete {
		t.Fatalf("the request: %+v, want its answer arrived and not handled", e)
	}
	r.cmds()
	r.conf.know(r.zone, sd(r.n), nil, false, roleB, knownFromLeader)
	if got := r.cmds(); !slices.Contains(got, "instr-activated") {
		t.Fatalf("knowing the serial asked the data engine for %v, want instr-activated", got)
	}
	r.activated()
	if got := r.nsOf(roleB); !slices.Equal(got, []string{"ns1.b.example."}) || len(r.kept()) != 0 {
		t.Errorf("after the release: b's NS %v, the kept list %+v", got, r.kept())
	}
	if e := tr.peers[ZoneName(r.zone)][roleB]; e == nil || !e.Complete || e.outstanding() {
		t.Errorf("the request after the release: %+v, want answered", e)
	}
}

// The leader's word keeps the thaw it tells only when the thaw ends at the
// serial taken, as the leader's own rule does: an older last thaw is not
// this serial's.
func TestALeadersOlderThawIsNotKeptWithTheSerialTaken(t *testing.T) {
	r := newThawRig(t, "olderthaw.restart.example.", roleB)
	r.noRecord(r.n)
	r.leadGroup(r.n, roleB)
	st := tells(r.n, r.n)
	st.Thaw = &Thaw{From: SerialDigest{Serial: 39, Digest: "x"}, To: SerialDigest{Serial: 40, Digest: "y"}}
	r.hear(roleB, st, true)
	r.conf.thawTurn(r.zone)
	if got := status(t, r.store, r.zone); r.known() != 41 || got.LastThaw != nil {
		t.Fatalf("after the leader's word with an older thaw: %+v", got)
	}
}

// A request whose kept answer fails it, when released and found not
// complete, waits for its next answer in that answer's own time: the mark
// of the kept answer goes with the failure.
func TestARequestWhoseKeptAnswerFailsWaitsForItsNextAnswer(t *testing.T) {
	const zone = "keptfail.restart.example."
	catchUpZone(t, zone, []string{roleA, roleB}, nil, nil)
	r := newTrackerRig(t, roleA) // not run: the test drives the sender's steps
	r.setUp(roleB, true)
	r.t.Ask(zone, roleB, catchUpStart)
	now := time.Now()
	_, cu, _ := r.t.step(roleB, now)
	r.t.sent(zone, roleB, cu.Request, nil)
	r.t.Arrived(zone, roleB, cu)
	r.t.Answered(zone, roleB, &CatchUp{Request: cu.Request, Why: "no-inventory"}) // released, not complete
	if e := r.entry(zone, roleB); e.State != catchUpRetry || e.arrived {
		t.Fatalf("after the kept answer failed the request: %+v", e)
	}
	_, again, _ := r.t.step(roleB, now.Add(time.Hour))
	if again == nil {
		t.Fatal("the request was not asked again")
	}
	r.t.sent(zone, roleB, again.Request, nil)
	r.t.step(roleB, now.Add(3*time.Hour))
	if e := r.entry(zone, roleB); e.State != catchUpRetry {
		t.Errorf("the request asked again never timed out: %+v", e)
	}
}

// A zone placed in its group before its first load names its members by
// the stored serials: a group election that calls through it before the
// zone is loaded reaches them, rather than failing on the zone's data.
func TestAGroupElectionReachesAZoneNotLoadedYet(t *testing.T) {
	r := newThawRig(t, "notloaded.restart.example.", roleA)
	mpzd, _ := Zones.Get(r.zone)
	mpzd.Ready = false
	t.Cleanup(func() { mpzd.Ready = true })
	zad, err := r.conf.InternalMp.AgentRegistry.GetZoneAgentData(ZoneName(r.zone))
	if err != nil {
		t.Fatalf("the zone's agents before its first load: %v", err)
	}
	// b votes, and n is a member with no role (plan S15)
	if len(zad.Agents) != 2 || zad.Agents[0].ID != AgentId(roleB) || zad.Agents[1].ID != AgentId(roleN) {
		t.Errorf("the zone's agents: %v", zad.Agents)
	}
	if zad.Standing[AgentId(roleN)] != standingNameNoRole {
		t.Errorf("the zone's standings: %v", zad.Standing)
	}
}

// While the active serial is not known the agent hands its signer nothing
// new, but what the signer holds again with the hold set, so that no new
// rollover starts there (the project owner, 2026-10-29; the signer's side is
// S6's TestNoRolloverStartsUnderAHold). Once the serial is known the hold
// goes with the freeze.
func TestTheSignerIsHeldOnWhatItHoldsWhileTheActiveSerialIsNotKnown(t *testing.T) {
	r := newThawRig(t, "signerhold.restart.example.", roleA)
	q := r.withSigner()
	var msgs []handedMsg
	newest := func() *ActingHandover {
		msgs = append(msgs, q.take()...)
		return newestHanded(msgs)
	}
	r.conf.handOverToParts(r.zone)
	waitUntil(t, "the hand-over at 41", func() bool { h := newest(); return h != nil && h.Serial == 41 && !h.Sets.Hold })
	held := newest()
	r.conf.InternalMp.SignerHandover.learned(r.zone, held) // the signer holds it
	sets := held.Sets

	r.noRecord(r.n) // the record lost: the zone is frozen, no active serial known
	waitUntil(t, "the hold on what the signer holds", func() bool { h := newest(); return h != nil && h.Sets.Hold })
	h := newest()
	r.conf.InternalMp.SignerHandover.learned(r.zone, h) // the signer holds it, with the hold
	c := *h
	h = &c
	h.Sets.Hold = false
	if h.Serial != 41 || !h.sameAs(&ActingHandover{Zone: h.Zone, Serial: 41, Digest: held.Digest, Newest: held.Newest, Phase: held.Phase, Step: held.Step, Records: held.Records, Sets: sets}) {
		t.Errorf("the hold carries other than what the signer held: %+v", h)
	}

	r.hear(roleB, unknownStamp(r.n), true)
	r.conf.thawTurn(r.zone) // the common newest
	if r.known() != 41 {
		t.Fatal("not known")
	}
	waitUntil(t, "the hold let go once the serial is known", func() bool { h := newest(); return h != nil && !h.Sets.Hold })
}

// A newcomer with no role knows its active serial by the leader's word:
// the provider data that serial gives is made, and the voting members it
// never asked are asked, with join (plan S15). Its refresh had found no
// provider data, and asked nothing.
func TestKnowingTheActiveSerialAsksTheVotingMembersNeverAsked(t *testing.T) {
	r := newReceiveRig(t, "newcomer.know.example.")
	tr := newCatchUpTracker(roleA, nil, time.Hour)
	tr.operational = func(AgentId) bool { return true }
	r.conf.InternalMp.CatchUp = tr
	if err := r.store.Forget(r.zone); err != nil {
		t.Fatal(err)
	}
	newcomer := freezeAt(t, 41, "n", "b", "") // a's record, and no role
	r.store.Note(r.zone, newcomer, nil)
	mpzd, _ := Zones.Get(r.zone)
	mpzd.Options[tdns.OptMultiProvider] = true
	mpzd.Lock()
	mpzd.MP.MPdata = nil // as the refresh left it
	mpzd.Unlock()
	if got := tr.AskZone(ZoneName(r.zone), catchUpJoin); got != nil {
		t.Fatalf("asked %v with no provider data", got)
	}
	r.conf.know(r.zone, sd(newcomer), nil, false, roleB, knownFromLeader)
	tr.mu.Lock()
	e := tr.peers[ZoneName(r.zone)][roleB]
	tr.mu.Unlock()
	if e == nil || e.Reason != catchUpJoin || !e.outstanding() {
		t.Errorf("b after the serial is known: %+v, want asked with join", e)
	}
}
