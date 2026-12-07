/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * #407: an agent that restarts inside its group's lease learns from a peer's
 * beat that it leads, and runs the leader's set-up for every zone of the
 * group. A zone whose first load has not run yet has no parentsync option:
 * the first load's post-refresh sets it from HSYNCPARAM. So the set-up
 * skipped the zone, and nothing ran it later: the first load found a group
 * covering the zone (zoneChanged), and the zone joined no group.
 */
package tdnsmp

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/johanix/tdns-transport/v2/transport"
	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// firstLoadRig is this agent and one other provider, both servers of the
// zone, which puts the zone in their provider group; the parent takes
// UPDATE, and this agent holds the zone's SIG(0) key, which the zone
// publishes. The zone's parentsync option is off, as it is before the
// zone's first load: its HSYNCPARAM says parentsync=agent, and the first
// load's post-refresh turns the option on (followParentSyncParam).
type firstLoadRig struct {
	*keyRoundRig
	group      string
	key        sig0Row
	toCombiner chan *core.PublishInstruction
	setUps     chan error // a lead's set-up has returned (onLeaderElected)
}

func newFirstLoadRig(t *testing.T, zone string) *firstLoadRig {
	t.Helper()
	kr := newKeyRoundRig(t, zone, "UPDATE")
	r := &firstLoadRig{keyRoundRig: kr, toCombiner: make(chan *core.PublishInstruction, 8), setUps: make(chan error, 8)}
	t.Cleanup(func() { stopElectionTimers(kr.lem) })
	// The poll runs until the test ends, as one that waits for the KEY to be
	// served and for the parent's word does. A second set-up in the lead
	// meanwhile keeps the key as it is (renewalPoll).
	kr.conf.InternalMp.keyPoll = func(ctx context.Context, _ ZoneName, _ string, keyid uint16, _ uint8) {
		kr.polls <- keyid
		<-ctx.Done()
	}

	// what this agent hands its combiner, a recipient the queue takes as ready
	self := kr.notifyRig.us
	self.Registry.S.Set(AgentId(rigCombiner), NewAgent(AgentId(rigCombiner)))
	self.Bridge.PeerRegistry.GetOrCreate(rigCombiner).SetMechanismState("DNS", transport.PeerStateOperational, "test")
	self.Bridge.TransportManager.StartReliableQueue(kr.ctx, func(_ context.Context, m *transport.OutgoingMessage) error {
		if u, ok := m.Payload.(*ZoneUpdate); ok && m.RecipientID == rigCombiner && u.Publish != nil {
			r.toCombiner <- u.Publish
		}
		return nil
	})

	// the owner's records: both providers serve, parentsync=agent
	zd := kr.mpzd.ZoneData
	apex, ok := zd.Data.Get(zd.ZoneName)
	if !ok {
		t.Fatal("the zone has no apex")
	}
	us, them := shortLabel(string(kr.us)), shortLabel(string(kr.them))
	param, err := dns.NewRR(fmt.Sprintf("%s 3600 IN HSYNCPARAM %s", zd.ZoneName, numberedText(`servers="`+us+`,`+them+`" parentsync="agent"`)))
	if err != nil {
		t.Fatal(err)
	}
	var h3s []dns.RR
	for _, p := range []struct{ label, id string }{{us, string(kr.us)}, {them, string(kr.them)}} {
		h3, err := dns.NewRR(fmt.Sprintf("%s 3600 IN HSYNC3 ON %s %s .", zd.ZoneName, p.label, p.id))
		if err != nil {
			t.Fatal(err)
		}
		h3s = append(h3s, h3)
	}
	apex.RRtypes.Set(core.TypeHSYNCPARAM, core.RRset{RRs: []dns.RR{param}})
	apex.RRtypes.Set(core.TypeHSYNC3, core.RRset{RRs: h3s})
	zd.Data.Set(zd.ZoneName, apex)

	// the zone's key: published, and held here
	r.key = testSig0Key(t, newMPTestKeyDB(t), string(kr.zone))
	kr.publish(t, r.key)
	if err := importSig0KeyFromPeer(NewHsyncDB(kr.mpzd.KeyDB), string(kr.zone), keyData(r.key)); err != nil {
		t.Fatal(err)
	}
	kr.caughtUp()
	zd.SetRuntimeOption(tdns.OptParentSync, false) // before the first load

	// the group of the two providers, led by nobody yet: the rig's own lead
	// of the zone is dropped, as zoneChanged drops it once a group covers it
	pgm := NewProviderGroupManager(string(kr.us))
	kr.lem.SetProviderGroupManager(pgm)
	pgm.RecomputeGroups()
	pg := pgm.GetGroupForZone(kr.zone)
	if pg == nil || !isAmong(pg.VotingMembers, kr.us) || !isAmong(pg.VotingMembers, kr.them) {
		t.Fatalf("precondition: the zone is in the group of both providers, each with a vote: %+v", pg)
	}
	r.group = pg.GroupHash
	kr.lem.dropZoneElection(kr.zone)
	if kr.lem.IsLeader(kr.zone) {
		t.Fatal("precondition: this agent leads the zone before its group has a leader")
	}

	// the leader's callbacks, as StartMPAgent wires them
	kr.lem.SetOnLeaderElected(func(z ZoneName) error {
		err := kr.conf.leaderKeySetup(kr.ctx, z, true)
		r.setUps <- err
		return err
	})
	kr.lem.SetOnSkippedKeySetup(func(z ZoneName) error { return kr.conf.runSkippedKeySetup(kr.ctx, z) })
	return r
}

// gossipLead is a peer's beat that names this agent the group's leader in
// term, with a lease that runs: an agent that restarted inside its lease
// learns so, and holds no election.
func (r *firstLoadRig) gossipLead(term uint32, leader AgentId) {
	r.lem.ApplyGossipElection(r.group, GroupElectionState{Leader: string(leader), Term: term, LeaderExpiry: time.Now().Add(time.Hour)})
}

// setUpReturned waits for a lead's set-up of the zone to return.
func (r *firstLoadRig) setUpReturned(t *testing.T, what string) error {
	t.Helper()
	err, ok := recvWithin(r.setUps, 5*time.Second)
	if !ok {
		t.Fatalf("%s: the lead's set-up did not run\n%s", what, r.alog)
	}
	return err
}

// firstLoad is the zone's first load, as tdns runs it for the agent: the
// post-refresh turns the option on from HSYNCPARAM, and the first-load
// callback checks the zone's election.
func (r *firstLoadRig) firstLoad() {
	r.mpzd.SetRuntimeOption(tdns.OptParentSync, true)
	r.lem.electAtFirstLoad(r.mpzd.ZoneData)
}

// skippedRuns is how many times the first load has run the set-up that
// the lead skipped.
func (r *firstLoadRig) skippedRuns() int {
	return strings.Count(r.alog.String(), "the key set-up that this agent's lead skipped runs now")
}

func (r *firstLoadRig) keySent(t *testing.T, what string) {
	t.Helper()
	got, ok := recvWithin(r.toCombiner, 5*time.Second)
	if !ok {
		t.Fatalf("%s: the zone's KEY was not handed to the combiner\n%s", what, r.alog)
	}
	if !slices.Equal(got.KEYRRs, []string{r.key.key.String()}) {
		t.Fatalf("%s: the combiner was handed %+v, want the zone's key %d", what, got, r.key.keyid)
	}
}

// keyNotSent waits longer than the reliable queue takes to hand a message
// on: it passes over its queue once a second.
func (r *firstLoadRig) keyNotSent(t *testing.T, what string) {
	t.Helper()
	if got, ok := recvWithin(r.toCombiner, 2500*time.Millisecond); ok {
		t.Fatalf("%s: the combiner was handed the KEY again: %+v\n%s", what, got, r.alog)
	}
}

// The leader named by gossip before the zone's first load skips the zone's
// key set-up: the zone has no parentsync option yet. Its first load runs
// the set-up: the KEY goes to the combiner, and its poll with the parent
// starts. Before #407 nothing ran it.
func TestAZoneLedBeforeItsFirstLoadGetsItsKeySetUpAtTheFirstLoad(t *testing.T) {
	r := newFirstLoadRig(t, "led.before.firstload.example.")

	r.gossipLead(7, r.us)
	if err := r.setUpReturned(t, "the lead taken from gossip"); err != nil {
		t.Fatalf("the lead's set-up of a zone with no parentsync option: %v", err)
	}
	if !r.lem.IsLeader(r.zone) {
		t.Fatal("this agent does not lead the zone after the gossip that names it")
	}
	if !strings.Contains(r.alog.String(), "zone does not have OptParentSync, skipping") {
		t.Fatalf("the lead's set-up did not skip the zone that has no parentsync option\n%s", r.alog)
	}
	r.keyNotSent(t, "before the first load")
	r.notPolled(t, "before the first load")

	r.firstLoad()
	r.keySent(t, "the zone's first load")
	if keyid := r.polled(t, "the zone's first load"); keyid != r.key.keyid {
		t.Errorf("the poll is of key %d, want the zone's key %d", keyid, r.key.keyid)
	}
	if !strings.Contains(r.alog.String(), "the key set-up that this agent's lead skipped runs now") {
		t.Errorf("the first load did not say that it runs the skipped set-up\n%s", r.alog)
	}
}

// The first load does not repeat a set-up that the same lead has run. The
// lead's set-up that ran once the option was on (a beat's set-up that ran
// late), a first load run twice (a reload's new zone data), and the same
// term heard again just after the first load each leave the KEY and its
// poll as they are: one publication, one poll. The first load runs no
// set-up then, and asks for no sync.
func TestTheFirstLoadDoesNotRepeatTheKeySetupOfTheSameLead(t *testing.T) {
	t.Run("lead set-up after the option", func(t *testing.T) {
		r := newFirstLoadRig(t, "late.setup.firstload.example.")
		r.gossipLead(7, r.us)
		r.setUpReturned(t, "the lead taken from gossip")
		r.mpzd.SetRuntimeOption(tdns.OptParentSync, true)
		if err := r.lem.onLeaderElected(r.zone); err != nil {
			t.Fatalf("the lead's set-up with the option on: %v", err)
		}
		r.setUpReturned(t, "the lead's set-up with the option on")
		r.keySent(t, "the lead's set-up with the option on")
		r.polled(t, "the lead's set-up with the option on")

		r.firstLoad()
		r.keyNotSent(t, "the first load after the lead's set-up")
		r.notPolled(t, "the first load after the lead's set-up")
		if n := r.skippedRuns(); n != 0 {
			t.Errorf("the first load after the lead's set-up ran the set-up again (%d times)\n%s", n, r.alog)
		}
	})

	t.Run("first load twice, then the same term again", func(t *testing.T) {
		r := newFirstLoadRig(t, "twice.firstload.example.")
		r.gossipLead(7, r.us)
		r.setUpReturned(t, "the lead taken from gossip")
		r.firstLoad()
		r.keySent(t, "the first load")
		r.polled(t, "the first load")

		r.firstLoad()
		r.keyNotSent(t, "a second first load")
		r.notPolled(t, "a second first load")
		if n := r.skippedRuns(); n != 1 {
			t.Errorf("two first loads ran the skipped set-up %d times, want once\n%s", n, r.alog)
		}

		r.gossipLead(7, r.us)
		if err, ok := recvWithin(r.setUps, 300*time.Millisecond); ok {
			t.Fatalf("the same term heard again ran the lead's set-up once more (%v)", err)
		}
		r.keyNotSent(t, "the same term heard again")
		r.notPolled(t, "the same term heard again")
	})
}

// A set-up skipped in a lead that has ended is not run by the first load:
// another agent leads the zone by then, and its own set-up is the one that
// counts. Nor is it run for a zone whose owner syncs its delegation: the
// first load leaves the option off.
func TestASkippedKeySetupRunsOnlyForTheLeadThatSkippedIt(t *testing.T) {
	t.Run("lead lost", func(t *testing.T) {
		r := newFirstLoadRig(t, "lost.firstload.example.")
		r.gossipLead(7, r.us)
		r.setUpReturned(t, "the lead taken from gossip")
		r.gossipLead(8, r.them)
		if r.lem.IsLeader(r.zone) {
			t.Fatal("this agent still leads the zone after a newer term names the other provider")
		}
		r.firstLoad()
		r.keyNotSent(t, "the first load after the lead moved")
		r.notPolled(t, "the first load after the lead moved")
	})

	t.Run("owner syncs", func(t *testing.T) {
		r := newFirstLoadRig(t, "owner.firstload.example.")
		r.gossipLead(7, r.us)
		r.setUpReturned(t, "the lead taken from gossip")
		r.lem.electAtFirstLoad(r.mpzd.ZoneData) // the option stays off
		r.keyNotSent(t, "the first load of a zone whose owner syncs")
		r.notPolled(t, "the first load of a zone whose owner syncs")
	})
}

// A renewal of the lead while the poll that the first load's set-up started
// still runs leaves the KEY and the poll as they are: one publication and
// one poll, as before #407, when the renewal's set-up was the lead's first.
// A publication that failed meanwhile is retried: the renewal publishes the
// key, and the zone is no longer held for it. A new lead publishes the key
// and polls anew, whatever runs of the old lead's poll.
func TestARenewalWhileTheFirstLoadsPollRunsKeepsTheKey(t *testing.T) {
	t.Run("renewal", func(t *testing.T) {
		r := newFirstLoadRig(t, "renewal.firstload.example.")
		r.gossipLead(7, r.us)
		r.setUpReturned(t, "the lead taken from gossip")
		r.firstLoad()
		r.keySent(t, "the first load")
		r.polled(t, "the first load")
		lead := r.lem.LeadStart(r.zone)

		r.gossipLead(8, r.us)
		if err := r.setUpReturned(t, "the renewal"); err != nil {
			t.Fatalf("the renewal's set-up: %v", err)
		}
		if got := r.lem.LeadStart(r.zone); lead == 0 || got != lead {
			t.Fatalf("precondition: the renewal is of the same lead, %d, not %d", lead, got)
		}
		r.keyNotSent(t, "the renewal while the poll runs")
		r.notPolled(t, "the renewal while the poll runs")
		if !strings.Contains(r.alog.String(), "a renewal of the lead keeps the zone's SIG(0) key as it is: published, and its poll in this lead runs") {
			t.Errorf("the renewal did not say that it keeps the key whose poll runs\n%s", r.alog)
		}
	})

	t.Run("publication failed", func(t *testing.T) {
		r := newFirstLoadRig(t, "failed.firstload.example.")
		r.gossipLead(7, r.us)
		r.setUpReturned(t, "the lead taken from gossip")
		r.firstLoad()
		r.keySent(t, "the first load")
		r.polled(t, "the first load")
		// a set-up in the lead whose publication failed, as one that retired
		// a second active key and then could not send the KEY leaves it
		r.conf.InternalMp.keyPolls.begin(r.zone).end(true)

		r.gossipLead(8, r.us)
		if err := r.setUpReturned(t, "the renewal after a failed publication"); err != nil {
			t.Fatalf("the renewal's set-up: %v", err)
		}
		r.keySent(t, "the renewal after a failed publication")
		r.polled(t, "the renewal after a failed publication")
		if _, unpublished, _ := r.conf.InternalMp.keyPolls.state(r.zone); unpublished {
			t.Errorf("the zone is still held for the failed publication after the renewal published the key\n%s", r.alog)
		}
	})

	t.Run("new lead", func(t *testing.T) {
		r := newFirstLoadRig(t, "newlead.firstload.example.")
		r.gossipLead(7, r.us)
		r.setUpReturned(t, "the lead taken from gossip")
		r.firstLoad()
		r.keySent(t, "the first load")
		r.polled(t, "the first load")
		lead := r.lem.LeadStart(r.zone)

		r.gossipLead(8, r.them)
		if r.lem.IsLeader(r.zone) {
			t.Fatal("this agent still leads the zone after a newer term names the other provider")
		}
		r.gossipLead(9, r.us)
		if err := r.setUpReturned(t, "the new lead"); err != nil {
			t.Fatalf("the new lead's set-up: %v", err)
		}
		if got := r.lem.LeadStart(r.zone); got == 0 || got == lead {
			t.Fatalf("precondition: a new lead, not %d (the first was %d)", got, lead)
		}
		r.keySent(t, "the new lead")
		if keyid := r.polled(t, "the new lead"); keyid != r.key.keyid {
			t.Errorf("the new lead's poll is of key %d, want the zone's key %d", keyid, r.key.keyid)
		}
	})
}

// The take-up after a freeze polls the zone's key whatever poll is counted
// as running: a poll that the freeze held is counted until it returns, and
// ends with the key unpolled (plan S6). The first load's poll that runs
// stands for it here. A renewal keeps the key while that poll runs.
func TestTheTakeUpPollsTheKeyWhileAPollIsCounted(t *testing.T) {
	r := newFirstLoadRig(t, "takeup.firstload.example.")
	r.gossipLead(7, r.us)
	r.setUpReturned(t, "the lead taken from gossip")
	r.firstLoad()
	r.keySent(t, "the first load")
	r.polled(t, "the first load")

	r.conf.takeUp(r.ctx, r.zone)
	r.keySent(t, "the take-up")
	if keyid := r.polled(t, "the take-up"); keyid != r.key.keyid {
		t.Errorf("the take-up's poll is of key %d, want the zone's key %d", keyid, r.key.keyid)
	}
}

// A poll that offers the key to the parent again, with no publication
// (reofferZoneKey), does not stand for the set-up's: the set-up that runs
// meanwhile hands the combiner the KEY, and polls. Only a poll that follows
// a send of the key in the lead keeps it.
func TestAPollOnlyOfferDoesNotKeepTheKeyFromTheSetUp(t *testing.T) {
	r := newFirstLoadRig(t, "reoffer.firstload.example.")
	r.gossipLead(7, r.us)
	r.setUpReturned(t, "the lead taken from gossip")
	r.mpzd.SetRuntimeOption(tdns.OptParentSync, true)
	// a key round's offer again of the key the zone publishes, before the
	// first load's callback runs: a poll, and no KEY to the combiner
	r.conf.launchKeyPoll(r.ctx, nil, r.zone, string(r.zone), r.key.keyid, r.key.key.Algorithm)
	r.polled(t, "the offer again")
	r.keyNotSent(t, "the offer again")

	r.lem.electAtFirstLoad(r.mpzd.ZoneData)
	r.keySent(t, "the first load while the offer's poll runs")
	if keyid := r.polled(t, "the first load while the offer's poll runs"); keyid != r.key.keyid {
		t.Errorf("the first load's poll is of key %d, want the zone's key %d", keyid, r.key.keyid)
	}
}
