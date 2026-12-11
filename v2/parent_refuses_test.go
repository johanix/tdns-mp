/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdnsmp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// A removal whose parent does not move (decision 110).

// refusesKey has the leader hold the zone's key, the parent's last word on it a
// refusal.
func (r *leaverRig) refusesKey() (*tdns.KeyDB, uint16) {
	r.t.Helper()
	kdb := newMPTestKeyDB(r.t)
	r.conf.Config.Internal.KeyDB = kdb
	k := testSig0Key(r.t, kdb, r.zone)
	tdns.UpdateParentState(kdb, r.zone, k.keyid, edns0.KeyStateRefused)
	return kdb, k.keyid
}

// The status of a watch says that the parent refuses the zone's key and what
// that leaves. Past leaving-timeout it warns too, once an hour, and with the key
// no longer refused it says no more.
func TestAWatchOnAParentThatRefusesTheKeySaysSoAndWarnsOnceAnHour(t *testing.T) {
	r := newLeaverRig(t, "refused.remove.example.", "agent")
	logbuf := &lockedBuffer{}
	logTo(t, lg, slog.NewJSONHandler(logbuf, nil))
	warned := func() int { return strings.Count(logbuf.String(), "a removal's step waits for a parent that refuses") }
	r.next()
	r.next()
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent no longer names") || strings.Contains(line, "refuses") {
		t.Fatalf("the watch with the key not refused: %q", line)
	}
	kdb, keyid := r.refusesKey()
	r.next()
	line := r.conf.thawLine(r.zone)
	for _, want := range []string{"until the parent no longer names", fmt.Sprintf("the parent refuses the zone's SIG(0) key %d", keyid), "agent parentsync go-on"} {
		if !strings.Contains(line, want) {
			t.Errorf("the watch's status lacks %q: %q", want, line)
		}
	}
	if warned() != 0 {
		t.Fatalf("a warning before leaving-timeout:\n%s", logbuf)
	}
	r.aged(leavingTimeoutFor(r.conf.MpConfig()) + time.Minute)
	r.next()
	r.next()
	if warned() != 1 {
		t.Fatalf("%d warnings past leaving-timeout, want one an hour:\n%s", warned(), logbuf)
	}
	rb := &r.conf.InternalMp.reconciles
	rb.mu.Lock()
	rb.zone(canonicalName(r.zone)).warnedAt = time.Now().Add(-refusalWarnEvery)
	rb.mu.Unlock()
	r.next()
	if warned() != 2 {
		t.Fatalf("%d warnings an hour on, want a second:\n%s", warned(), logbuf)
	}
	tdns.UpdateParentState(kdb, r.zone, keyid, edns0.KeyStateTrusted)
	r.next()
	if line := r.conf.thawLine(r.zone); strings.Contains(line, "refuses") {
		t.Errorf("the status with the key trusted again: %q", line)
	}
}

// A replacement transition's watch counts leaving-timeout from its own start:
// the refusal the watch before met warns for that one, not at the new one's
// first look (CodeRabbit 4871737996).
func TestAReplacementTransitionsRefusalWarnsAfterItsOwnTimeout(t *testing.T) {
	r := newLeaverRig(t, "refusedagain.remove.example.", "agent")
	logbuf := &lockedBuffer{}
	logTo(t, lg, slog.NewJSONHandler(logbuf, nil))
	warned := func() int { return strings.Count(logbuf.String(), "a removal's step waits for a parent that refuses") }
	r.toDSStep()
	r.refusesKey()
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent no longer serves its DS") || !strings.Contains(line, "refuses") {
		t.Fatalf("the DS watch with the key refused: %q", line)
	}
	r.aged(leavingTimeoutFor(r.conf.MpConfig()) + time.Minute)
	w := removalAt(t, 43, "agent", "a,b", "a")
	r.holdUnjudged(w, time.Now())
	if err := r.conf.activate(r.zone, Thaw{From: sd(r.v), To: sd(w)}, roleA); err != nil {
		t.Fatal(err)
	}
	r.v = w
	r.next() // names
	r.next() // ds
	r.next() // its watch
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "42->43") || !strings.Contains(line, "until the parent no longer serves its DS") {
		t.Fatalf("the DS watch of the transition to 43: %q", line)
	}
	if n := warned(); n != 0 {
		t.Errorf("%d warnings at the first looks of the transition to 43, before its own leaving-timeout:\n%s", n, logbuf)
	}
	r.aged(leavingTimeoutFor(r.conf.MpConfig()) + time.Minute)
	r.next()
	if n := warned(); n != 1 {
		t.Errorf("%d warnings past the transition to 43's own leaving-timeout, want one:\n%s", n, logbuf)
	}
}

// The DS step's watch says it too.
func TestTheDSWatchSaysThatTheParentRefusesTheKey(t *testing.T) {
	r := newLeaverRig(t, "refusedds.remove.example.", "agent")
	r.toDSStep()
	_, keyid := r.refusesKey()
	r.next()
	line := r.conf.thawLine(r.zone)
	for _, want := range []string{"until the parent no longer serves its DS", fmt.Sprintf("the parent refuses the zone's SIG(0) key %d", keyid)} {
		if !strings.Contains(line, want) {
			t.Errorf("the DS watch's status lacks %q: %q", want, line)
		}
	}
}

// unread has nothing read of the parent, as after a restart, and the parent
// answer no look.
func (r *leaverRig) unread() {
	r.parentErr = fmt.Errorf("no answer")
	rb := &r.conf.InternalMp.reconciles
	rb.mu.Lock()
	defer rb.mu.Unlock()
	zr := rb.zone(canonicalName(r.zone))
	zr.parent, zr.lookedAt = parentSeen{}, time.Time{}
}

// A watch whose parent has not been read, and does not answer, says that the
// parent refuses the zone's key too, at the NS step and at the DS step; with
// the key not refused it says no more than that it waits for the parent.
func TestAWatchOnAParentNotReadSaysThatTheParentRefusesTheKey(t *testing.T) {
	r := newLeaverRig(t, "unread.remove.example.", "agent")
	r.next() // names
	r.next() // ns
	r.next() // its wait
	r.unread()
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent's NS RRset is known") || strings.Contains(line, "refuses") {
		t.Fatalf("the NS watch on a parent not read, the key not refused: %q", line)
	}
	_, keyid := r.refusesKey()
	r.next()
	refused := fmt.Sprintf("the parent refuses the zone's SIG(0) key %d", keyid)
	for _, want := range []string{"until the parent's NS RRset is known", refused, "agent parentsync go-on"} {
		if line := r.conf.thawLine(r.zone); !strings.Contains(line, want) {
			t.Errorf("the NS watch on a parent not read lacks %q: %q", want, line)
		}
	}

	d := newLeaverRig(t, "unreadds.remove.example.", "agent")
	d.toDSStep()
	d.unread()
	_, keyid = d.refusesKey()
	d.next()
	refused = fmt.Sprintf("the parent refuses the zone's SIG(0) key %d", keyid)
	for _, want := range []string{"until the parent's DS RRset is known", refused} {
		if line := d.conf.thawLine(d.zone); !strings.Contains(line, want) {
			t.Errorf("the DS watch on a parent not read lacks %q: %q", want, line)
		}
	}
}

// With several KEYs at the apex the parent is asked about this agent's one
// active key (severalKEYsHold): a refusal of it is told. With two active keys
// here none is the one, and nothing is told.
func TestARefusalOfTheOneActiveKeyIsToldWhileTheApexCarriesSeveralKEYs(t *testing.T) {
	const zone = "several.refused.example."
	kdb := newMPTestKeyDB(t)
	mine := testSig0Key(t, kdb, zone)
	keyZone(t, zone, mine, testSig0Key(t, newMPTestKeyDB(t), zone)).KeyDB = kdb
	tdns.UpdateParentState(kdb, zone, mine.keyid, edns0.KeyStateRefused)
	conf := &Config{}
	if keyid, state, refused := conf.parentRefusesKey(zone); !refused || keyid != mine.keyid {
		t.Errorf("two KEYs at the apex, key %d refused: told %v, key %d (%s)", mine.keyid, refused, keyid, state)
	}
	testSig0Key(t, kdb, zone)
	if keyid, _, refused := conf.parentRefusesKey(zone); refused {
		t.Errorf("a refusal of key %d told with two active keys", keyid)
	}
}

// The join: the parent refuses the zone's key and offers no NOTIFY, so the
// step's sync is held and nothing reaches the parent. The names leave the parent
// by hand, and the step's look at the parent, over the wire, goes on to its TTL.
func TestAStepHeldByARefusedKeyGoesOnWhenTheNamesLeaveTheParentByHand(t *testing.T) {
	r := newKeyHoldRig(t, "byhand.removal.example.")
	r.notifyRig.us.Bridge.combinerID = rigCombiner
	tdns.UpdateParentState(r.mpzd.KeyDB, string(r.zone), r.key.keyid, edns0.KeyStateRefused)
	freezeServed(t, r.conf, r.mpzd)
	z := string(r.zone)
	if err := r.conf.InternalMp.Instructions.update(z, func(zs *zoneSerials) error {
		zs.Removals = []Removal{{Label: "n", Identity: roleN, NSNames: []string{canonicalName(r.oldNS)}, Since: time.Now()}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wait := func() string { return r.conf.removalNSWait(z, "n", roleN, false, SerialDigest{}) }
	lookAgain := func() {
		rb := &r.conf.InternalMp.reconciles
		rb.mu.Lock()
		defer rb.mu.Unlock()
		rb.zone(canonicalName(z)).lookedAt = time.Time{}
	}
	waitUntil(t, "the step did not come to watch the parent\n"+r.log.String(), func() bool {
		lookAgain()
		return strings.Contains(wait(), "until the parent no longer names "+canonicalName(r.oldNS))
	})
	if got := wait(); !strings.Contains(got, fmt.Sprintf("the parent refuses the zone's SIG(0) key %d", r.key.keyid)) {
		t.Errorf("the watch does not say the parent refuses the key: %q", got)
	}
	time.Sleep(200 * time.Millisecond)
	if n := r.parent.updatesSeen(); n != 0 {
		t.Fatalf("%d UPDATEs reached a parent that refuses the key\n%s", n, r.log)
	}
	r.parent.holdsNS("ns1." + r.mpzd.ZoneName) // by hand
	waitUntil(t, "the step did not go on once the names had left the parent\n"+r.log.String(), func() bool {
		lookAgain()
		return strings.HasPrefix(wait(), "for the NS TTL until ")
	})
	if n := r.parent.updatesSeen(); n != 0 {
		t.Fatalf("%d UPDATEs reached a parent that refuses the key\n%s", n, r.log)
	}
}

// A parent that takes UPDATE alone: the sync needs the key, and stays held.
// The look at the parent takes time, and the key's hold can end during it. The
// release then finds nothing owed, so the sync must not be owed after it, or
// nothing asks for it until the 30 s ticker: it goes out now.
func TestAHoldThatEndsDuringTheLookAtTheParentLeavesNoSyncOwed(t *testing.T) {
	saved := parentNotifyTarget
	t.Cleanup(func() { parentNotifyTarget = saved })
	r := newKeyHoldRig(t, "during.look.example.")
	tdns.UpdateParentState(r.mpzd.KeyDB, string(r.zone), r.key.keyid, edns0.KeyStateRefused)
	parentNotifyTarget = func(ctx context.Context, conf *Config, _ *tdns.ZoneData) *tdns.DsyncTarget {
		trustKey(r.mpzd.KeyDB, string(r.zone), r.key.keyid)
		conf.releaseKeyHold(ctx, r.zone)
		return nil
	}
	if got := r.explicit(t); strings.Contains(got.Msg, "waits for the zone's SIG(0) key") {
		t.Errorf("held by a hold that has ended: %q", got.Msg)
	}
	if r.keyOwed() {
		t.Error("the sync is owed for a key that has come, with nothing to ask for it")
	}
	waitUntil(t, "the sync went out", func() bool { return r.parent.updatesSeen() > 0 })
}

func TestASyncThatNeedsTheKeyStaysHeldWhileTheParentRefusesIt(t *testing.T) {
	r := newKeyHoldRig(t, "update.refused.example.")
	tdns.UpdateParentState(r.mpzd.KeyDB, string(r.zone), r.key.keyid, edns0.KeyStateRefused)
	if got := r.explicit(t); !strings.Contains(got.Msg, "waits for the zone's SIG(0) key") {
		t.Errorf("the explicit sync's answer: %q", got.Msg)
	}
	if !r.keyOwed() {
		t.Error("the sync held is not owed for the key")
	}
	if n := r.parent.updatesSeen(); n != 0 {
		t.Errorf("%d UPDATEs reached a parent that refuses the key", n)
	}
}

// The send reads the hold again. Its look can find no NOTIFY target where the
// look at the hold found one, or the hold can have come since: no UPDATE goes
// with that key. The sync fails, is asked again, and the hold takes it.
func TestASendHeldByTheKeyWithNoNotifyTargetSendsNoUpdate(t *testing.T) {
	saved := parentNotifyTarget
	t.Cleanup(func() { parentNotifyTarget = saved })
	r := newKeyHoldRig(t, "second.look.example.")
	failureDelays(t, 50*time.Millisecond)
	tdns.UpdateParentState(r.mpzd.KeyDB, string(r.zone), r.key.keyid, edns0.KeyStateRefused)
	var looks atomic.Int32
	parentNotifyTarget = func(context.Context, *Config, *tdns.ZoneData) *tdns.DsyncTarget {
		if looks.Add(1) == 1 {
			return &tdns.DsyncTarget{}
		}
		return nil
	}
	if got := r.explicit(t); !got.Error || !strings.Contains(got.ErrorMsg, "no NOTIFY target") {
		t.Errorf("the sync's answer: %+v", got)
	}
	waitUntil(t, "the sync asked again is owed for the key", r.keyOwed)
	if n := r.parent.updatesSeen(); n != 0 {
		t.Errorf("%d UPDATEs went with the key that holds them", n)
	}
}

// The look for a NOTIFY target can fail while the parent refuses the zone's
// key: the sync is owed for the key. The refusal stands, but a NOTIFY needs no
// key, so the retest asks for that sync once the parent gives a target again,
// and no UPDATE goes with the key.
func TestASyncOwedWhenTheNotifyLookFailedIsAskedForOnceATargetIsFound(t *testing.T) {
	saved := parentNotifyTarget
	t.Cleanup(func() { parentNotifyTarget = saved })
	r := newKeyHoldRig(t, "notify.later.example.")
	tdns.UpdateParentState(r.mpzd.KeyDB, string(r.zone), r.key.keyid, edns0.KeyStateRefused)
	var found atomic.Bool
	var looks atomic.Int32
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(r.parent.port))) // the fake parent's
	parentNotifyTarget = func(context.Context, *Config, *tdns.ZoneData) *tdns.DsyncTarget {
		looks.Add(1)
		if found.Load() {
			return &tdns.DsyncTarget{Addresses: []string{target}}
		}
		return nil
	}
	if got := r.explicit(t); !strings.Contains(got.Msg, "waits for the zone's SIG(0) key") {
		t.Fatalf("the explicit sync's answer: %q", got.Msg)
	}
	if !r.keyOwed() {
		t.Fatal("the sync held is not owed for the key")
	}
	r.conf.retestKeyHolds(r.ctx)
	if !r.keyOwed() {
		t.Fatal("the retest released the sync with no NOTIFY target")
	}
	found.Store(true)
	before := looks.Load()
	r.conf.retestKeyHolds(r.ctx)
	if r.keyOwed() {
		t.Error("the sync is still owed for the key with a NOTIFY target given")
	}
	// the retest's look, and the syncher's at the hold
	waitUntil(t, "the sync was not asked for\n"+r.log.String(), func() bool { return looks.Load() >= before+2 })
	r.notified(t, "the sync asked for by the retest", dns.TypeCSYNC)
	time.Sleep(200 * time.Millisecond)
	if n := r.parent.updatesSeen(); n != 0 {
		t.Errorf("%d UPDATEs reached a parent that refuses the key", n)
	}
}

// With several KEYs at the apex the parent's word at the send can refuse the
// key while a NOTIFY goes: that sync is owed for the key all the same, until
// the parent trusts it. The owed mark cannot tell it from one whose look for a
// target failed, so the retest asks for neither while the hold stands: no other
// NOTIFY, and no look for a target (the reviewer's run of CodeRabbit
// 4830362998).
func TestASyncOwedAtTheSendWithSeveralKEYsWaitsForTheParentsTrust(t *testing.T) {
	saved := parentNotifyTarget
	t.Cleanup(func() { parentNotifyTarget = saved })
	r := newSeveralRig(t, "several.notified.example.")
	if _, sent := r.explicitSync(t); !sent {
		t.Fatal("no UPDATE went out while the parent trusted the key")
	}
	r.parentForgets(r.old.keyid)
	var looks atomic.Int32
	parentNotifyTarget = func(context.Context, *Config, *tdns.ZoneData) *tdns.DsyncTarget {
		looks.Add(1)
		return &tdns.DsyncTarget{}
	}
	if got, sent := r.explicitSync(t); sent {
		t.Fatalf("an UPDATE went with a key the parent does not trust: %q", got)
	}
	owed := func() bool { return slices.Contains(r.conf.InternalMp.CatchUp.keyOwedZones(), r.zone) }
	if !owed() {
		t.Fatal("the sync the parent's word refused is not owed for the key")
	}
	before := looks.Load()
	r.conf.retestKeyHolds(r.ctx)
	r.conf.retestKeyHolds(r.ctx)
	if !owed() {
		t.Error("the retest released the sync owed until the parent trusts the key")
	}
	time.Sleep(200 * time.Millisecond)
	if n := looks.Load() - before; n != 0 {
		t.Errorf("the retest looked for a NOTIFY target %d times while the key's hold stood", n)
	}
}

// A parent that takes both: a NOTIFY needs no key, so the sync is not held. It
// goes alone: no UPDATE signed with the refused key goes first, though the parent
// takes UPDATE, and nothing is owed for the key.
func TestASyncThatNeedsNoKeyGoesAloneByNotifyWhileTheParentRefusesTheKey(t *testing.T) {
	awaitedEvery(t, time.Hour)
	h := newHoldRig(t, "both.refused.example.", "BOTH", true, repeat(time.Hour, 4)...)
	// the operator prefers UPDATE: tdns's walk would try it first
	cs, ps, prev := *tdns.ChildSyncConfig(), *tdns.ParentSyncConfig(), *tdns.ParentSyncConfig()
	t.Cleanup(func() { _ = tdns.SetDelegationSyncConfig(cs, prev) })
	ps.Schemes = []string{"update", "notify"}
	if err := tdns.SetDelegationSyncConfig(cs, ps); err != nil {
		t.Fatal(err)
	}
	z := h.mpzd.ZoneName
	k := testSig0Key(t, h.mpzd.KeyDB, z)
	tdns.UpdateParentState(h.mpzd.KeyDB, z, k.keyid, edns0.KeyStateRefused)
	if _, why := h.conf.keyHold(h.ctx, ZoneName(z)); why == "" {
		t.Fatal("the key does not hold an UPDATE")
	}
	h.parent.holdsNS("ns1."+z, h.oldNS)
	h.caughtUp()
	h.ask()
	info, _ := h.csync(t, "")
	h.confirms(rigCombiner, info.DistributionID, info.RR)
	h.confirms(h.peer.Identity, info.DistributionID, info.RR)
	h.notified(t, "the sync by NOTIFY, past the key's hold", dns.TypeCSYNC)
	if n := h.parent.updatesSeen(); n != 0 {
		t.Errorf("%d UPDATEs went before the NOTIFY\n%s", n, h.log)
	}
}

// The parent's plan is what tdns's walk reads: no NOTIFY target from a parent
// that offers none.
func TestTheNotifyTargetIsThePlans(t *testing.T) {
	both := newNotifyRigFor(t, "both.plan.example.", "BOTH", true, repeat(time.Hour, 4)...)
	if parentNotifyTarget(both.ctx, both.conf, both.mpzd.ZoneData) == nil {
		t.Error("no target from a parent that takes NOTIFY, for a signed zone")
	}
	update := newNotifyRigFor(t, "update.plan.example.", "UPDATE", true, repeat(time.Hour, 4)...)
	if parentNotifyTarget(update.ctx, update.conf, update.mpzd.ZoneData) != nil {
		t.Error("a target from a parent that takes UPDATE alone")
	}
}

// The word of the leader's operator ends each watch, and only the watch: the
// TTLs after it are counted from the word, the word survives a restart, and it
// is gone when the transition is done. It is refused with no watch to end.
func TestTheOperatorsWordEndsTheWatchAndNotWhatFollowsIt(t *testing.T) {
	r := newLeaverRig(t, "word.remove.example.", "agent")
	r.dsThere = func(seen parentSeen) bool { return !slices.Contains(seen.ds, 2) }
	if _, err := r.conf.goOnPastParent(r.zone); err == nil {
		t.Fatal("the word is taken with no step that watches the parent")
	}
	logbuf := &lockedBuffer{}
	logTo(t, lg, slog.NewJSONHandler(logbuf, nil))
	r.next() // names
	r.next() // ns
	r.next() // its wait
	if slices.Contains(r.taken(), "confirmers") {
		t.Fatalf("the watch ended by itself: %v", r.taken())
	}
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatalf("the word at the NS watch: %v", err)
	}
	if !strings.Contains(logbuf.String(), `"level":"WARN"`) || !strings.Contains(logbuf.String(), `"step":"remove n ns"`) {
		t.Errorf("the word is not logged as a warning:\n%s", logbuf)
	}
	if _, err := r.conf.goOnPastParent(r.zone); err == nil {
		t.Error("the word is taken again with the watch ended")
	}
	r.restart()
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "for the NS TTL until") {
		t.Fatalf("after the word and a restart: %q", line)
	}
	if slices.Contains(r.taken(), "confirmers") {
		t.Fatalf("the word passed the NS TTL too: %v", r.taken())
	}
	r.aged(2 * time.Hour)
	r.next()
	if !slices.Contains(r.taken(), "confirmers") {
		t.Fatalf("the NS step did not end after the word and the TTL: %v", r.taken())
	}
	r.next() // ds
	r.next() // its wait
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent no longer serves its DS") {
		t.Fatalf("the DS watch: %q", line)
	}
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatalf("the word at the DS watch: %v", err)
	}
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "for the DS TTL until") {
		t.Fatalf("after the word at the DS watch: %q", line)
	}
	r.aged(3 * time.Hour)
	r.next() // dnskey
	r.next() // done
	r.next() // last
	r.next() // transition done
	st := status(t, r.store, r.zone)
	if st.Phase != PhaseSteady || len(st.Removals) != 0 {
		t.Fatalf("the removal did not end: %+v", st)
	}
	if r.store.parentWord(r.zone, removalKey("n", "ns")) || r.store.parentWord(r.zone, removalKey("n", "ds")) {
		t.Error("the word outlives the transition")
	}

	// The leaving provider's status tells what the parent still names, as far as
	// it has been read.
	mp := r.conf.MpConfig()
	id, names := mp.Identity, mp.Local.Nameservers
	mp.Identity, mp.Local.Nameservers = roleN, []string{"ns1.n.example."}
	defer func() { mp.Identity, mp.Local.Nameservers = id, names }()
	if line := r.conf.thawLine(r.zone); !strings.HasSuffix(line, "; safe to remove, though the parent still names ns1.n.example.") {
		t.Errorf("n's status with the parent naming it: %q", line)
	}
	r.served(parentSeen{ns: []string{"ns1.a.example.", "ns1.b.example."}, nsTTL: 600})
	if line := r.conf.thawLine(r.zone); !strings.HasSuffix(line, "; safe to remove") {
		t.Errorf("n's status with the parent no longer naming it: %q", line)
	}
	r.conf.InternalMp.reconciles.forget(canonicalName(r.zone))
	r.parentErr = fmt.Errorf("no answer")
	if line := r.conf.thawLine(r.zone); !strings.HasSuffix(line, "; safe to remove (what the parent names has not been read yet)") {
		t.Errorf("n's status with the parent not read: %q", line)
	}
}

// What follows the watch counts from the word, not from when the step's wait
// is next read: that read waits until every voting member holds the step, and
// the time in between counts. So at the NS watch and at the DS watch.
func TestTheTTLsAfterTheWordCountFromTheWord(t *testing.T) {
	r := newLeaverRig(t, "fromword.remove.example.", "agent")
	r.dsThere = func(seen parentSeen) bool { return !slices.Contains(seen.ds, 2) }
	r.next() // names
	r.next() // ns
	r.next() // its wait
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatalf("the word at the NS watch: %v", err)
	}
	r.aged(2 * time.Hour) // past the NS TTL before the wait is read again
	r.next()
	if !slices.Contains(r.taken(), "confirmers") {
		t.Fatalf("the NS TTL was not counted from the word: %v, %q", r.taken(), r.conf.thawLine(r.zone))
	}
	r.next() // ds
	r.next() // its wait
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatalf("the word at the DS watch: %v", err)
	}
	r.aged(3 * time.Hour) // past the DS and DNSKEY TTLs
	r.next()
	if !slices.Contains(r.taken(), "dnskey") {
		t.Errorf("the DS and DNSKEY TTLs were not counted from the word: %v, %q", r.taken(), r.conf.thawLine(r.zone))
	}
}

// The TTLs after the word count from the word in memory only: a restart
// restarts the wait of a step held by the word, from the first look after it.
// The step waits longer than from the word, unless the parent serves a lower
// TTL after the restart: the largest TTL served is not kept across a restart
// either (CodeRabbit on #363).
func TestARestartAfterTheWordRestartsTheTTLWait(t *testing.T) {
	r := newLeaverRig(t, "wordwait.remove.example.", "agent")
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 7200, ds: r.parent.ds, dsTTL: 900})
	r.next() // names
	r.next() // ns
	r.next() // its wait
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatalf("the word at the NS watch: %v", err)
	}
	r.aged(90 * time.Minute)
	r.restart()
	r.conf.InternalMp.reconciles.forget(canonicalName(r.zone)) // the book is gone too
	r.next()
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "for the NS TTL until") {
		t.Fatalf("the NS step after the word and a restart: %q", line)
	}
	r.aged(60 * time.Minute) // past the TTL from the word, not from the restart
	r.next()
	if slices.Contains(r.taken(), "confirmers") {
		t.Fatalf("the wait counted from before the restart: %v", r.taken())
	}
	r.aged(90 * time.Minute) // past the TTL from the restart
	r.next()
	if !slices.Contains(r.taken(), "confirmers") {
		t.Fatalf("the NS step did not end after the restarted wait: %v, %q", r.taken(), r.conf.thawLine(r.zone))
	}
}

// A word kept from before a restart was given on what the parent served then:
// with the parent not read since, a TTL it served is not known, and the step
// watches until the parent is read again, its TTL counted from then; or until
// the word is given again. So at the NS watch and at the DS watch (CodeRabbit
// on #363).
func TestAWordFromBeforeARestartWaitsForTheParentToBeReadAgain(t *testing.T) {
	r := newLeaverRig(t, "wordrestart.remove.example.", "agent")
	r.dsThere = func(seen parentSeen) bool { return !slices.Contains(seen.ds, 2) }
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 86400, ds: r.parent.ds, dsTTL: 900})
	restart := func() {
		r.restart()
		r.conf.InternalMp.reconciles.forget(canonicalName(r.zone)) // the book is gone too
		r.unread()
	}
	r.next() // names
	r.next() // ns
	r.next() // its wait
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatalf("the word at the NS watch: %v", err)
	}
	restart()
	r.next()
	r.aged(2 * time.Hour)
	r.next()
	if slices.Contains(r.taken(), "confirmers") {
		t.Fatalf("went on by the zone's NS TTL alone, the parent's not known: %v", r.taken())
	}
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent's NS RRset is known") {
		t.Fatalf("the NS step after a restart, the parent not read: %q", line)
	}
	r.parentErr = nil
	r.served(r.parent)
	r.next()
	r.aged(2 * time.Hour)
	r.next()
	if slices.Contains(r.taken(), "confirmers") {
		t.Fatalf("the parent's NS TTL read again was not counted: %v, %q", r.taken(), r.conf.thawLine(r.zone))
	}
	r.aged(24 * time.Hour)
	r.next()
	if !slices.Contains(r.taken(), "confirmers") {
		t.Fatalf("the NS step did not end with the parent read again: %v, %q", r.taken(), r.conf.thawLine(r.zone))
	}

	r.next() // ds
	r.next() // its wait
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatalf("the word at the DS watch: %v", err)
	}
	restart()
	r.next()
	r.aged(3 * time.Hour)
	r.next()
	if slices.Contains(r.taken(), "dnskey") {
		t.Fatalf("the DS step went on, the parent's DS TTL not known: %v", r.taken())
	}
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent's DS RRset is known") {
		t.Fatalf("the DS step after a restart, the parent not read: %q", line)
	}
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatalf("the word given again, the parent not read: %v", err)
	}
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "for the hour, as a server of the parent has not told of its DS, until") {
		t.Fatalf("after the word given again: %q", line)
	}
}

// A word is kept for the transition its watch was read in. A transition
// activated since, which may watch a step of the same key, keeps none: its
// watch ends only by a word given for it.
func TestAWordReadInAnotherTransitionIsNotKept(t *testing.T) {
	r := newLeaverRig(t, "moved.remove.example.", "agent")
	r.next() // names
	r.next() // ns
	r.next() // its wait
	step := removalKey("n", "ns")
	if err := r.store.giveParentWord(r.zone, step, sd(r.n)); err == nil || errors.Is(err, errToldUnchanged) {
		t.Errorf("a word read in the transition to %d, with the one to %d under way: %v", r.n.Serial, r.v.Serial, err)
	}
	if r.store.parentWord(r.zone, step) {
		t.Fatal("a word read in another transition was kept")
	}
	if err := r.store.giveParentWord(r.zone, step, sd(r.v)); err != nil {
		t.Fatalf("the word in the transition under way: %v", err)
	}
	if !r.store.parentWord(r.zone, step) {
		t.Error("the word in the transition under way was not kept")
	}
}

// A transition done between the go-on's read of the watch and the word's
// keeping keeps no word: the go-on says so, and starts no wait.
func TestAWordAfterTheTransitionIsDoneIsRefused(t *testing.T) {
	r := newLeaverRig(t, "wordafterdone.remove.example.", "agent")
	r.next() // names
	r.next() // ns
	r.next() // its wait
	if err := r.store.Done(r.zone); err != nil {
		t.Fatal(err)
	}
	if msg, err := r.conf.goOnPastParent(r.zone); err == nil {
		t.Fatalf("a word for a transition done was taken: %q", msg)
	}
	if err := r.store.giveParentWord(r.zone, removalKey("n", "ns"), sd(r.v)); err == nil || errors.Is(err, errToldUnchanged) {
		t.Errorf("a word for a transition done: %v", err)
	}
}

// The watch keeps the transition it was noted in. One activated since takes no
// step at once, so the earlier one's watch stands until it does, and a word
// given at it keeps nothing: the new one's step of the same key watches the
// parent as ever (the reviewer's run of CodeRabbit 4830363038).
func TestAWordAtAReplacedTransitionsWatchIsNotKept(t *testing.T) {
	r := newLeaverRig(t, "replaced.remove.example.", "agent")
	r.toDSStep()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent no longer serves its DS") {
		t.Fatalf("the DS watch: %q", line)
	}
	w := removalAt(t, 43, "agent", "a,b", "a")
	r.holdUnjudged(w, time.Now())
	if err := r.conf.activate(r.zone, Thaw{From: sd(r.v), To: sd(w)}, roleA); err != nil {
		t.Fatal(err)
	}
	if _, err := r.conf.goOnPastParent(r.zone); err == nil {
		t.Error("the word at the watch of the transition to 42 was taken in the one to 43")
	}
	if r.store.parentWord(r.zone, removalKey("n", "ds")) {
		t.Fatal("the word at the watch of the transition to 42 is kept in the one to 43")
	}
	r.v = w
	for range 3 {
		r.next()
	}
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "42->43") || !strings.Contains(line, "until the parent no longer serves its DS") {
		t.Errorf("the DS step of the transition to 43: %q", line)
	}
}

// A step taken from a member's stamp is not the one whose watch was noted: the
// word is refused until the step held notes a watch of its own, and nothing is
// kept for the step before (CodeRabbit 4859568738).
func TestAStepTakenFromAMemberEndsTheWatchOfTheStepBefore(t *testing.T) {
	r := newLeaverRig(t, "takenfrom.remove.example.", "agent")
	r.next() // names
	r.next() // ns
	r.next() // its wait
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent no longer names") {
		t.Fatalf("the NS watch: %q", line)
	}
	st := r.own()
	further := *st.Step
	further.Number++
	further.Taken = append(slices.Clone(further.Taken), removalKey("n", "confirmers"))
	st.Step = &further
	r.seq++
	r.stamps.note(&GossipMessage{GroupHash: stampGroupHash, Members: map[string]*MemberState{
		roleB: {Identity: roleB, Timestamp: time.Now(), Epoch: 1, Seq: r.seq, Crypto: true, Nameservers: r.bNS, Instr: map[string]InstrStamp{r.zone: st}}}}, roleB, "DNS")
	r.turn(time.Now())
	if held, _ := r.step(); held.Number != further.Number {
		t.Fatalf("b's step %d was not taken: %+v", further.Number, held)
	}
	if _, err := r.conf.goOnPastParent(r.zone); err == nil {
		t.Error("the word was taken at the NS step's watch, the step held being b's")
	}
	if r.store.parentWord(r.zone, removalKey("n", "ns")) {
		t.Error("the word was kept for a step no longer held")
	}
}

// The watch may be noted again while the word is being kept: a replacement
// transition's step of the same key notes its own. The word ends only the
// watch it was given at (CodeRabbit 4859568753).
func TestTheWordEndsOnlyTheWatchItWasGivenAt(t *testing.T) {
	r := newLeaverRig(t, "rewatched.remove.example.", "agent")
	r.next() // names
	r.next() // ns
	r.next() // its wait
	rb := &r.conf.InternalMp.reconciles
	key, step := canonicalName(r.zone), removalKey("n", "ns")
	replaced := SerialDigest{Serial: 43, Digest: "replacement"}
	// the database held, the word waits to be kept with the store's lock
	// held, the watch read by then
	r.hdb.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := r.conf.goOnPastParent(r.zone)
		done <- err
	}()
	for held, deadline := 0, time.Now().Add(5*time.Second); held < 10; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			r.hdb.Unlock()
			t.Fatal("the word is not being kept")
		}
		if r.store.mu.TryLock() {
			r.store.mu.Unlock()
			held = 0
		} else {
			held++
		}
	}
	rb.watches(key, step, replaced)
	r.hdb.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the word: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the word was not kept")
	}
	rb.mu.Lock()
	watching, in := rb.zones[key].watching, rb.zones[key].watchedIn
	rb.mu.Unlock()
	if watching != step || in != replaced {
		t.Errorf("the watch noted while the word was kept is gone: %q in %v", watching, in)
	}
}

// A wait counts from its own transition's start. A replacement transition's
// step of the same key starts its wait at its first look where the record is
// gone, not at the word given in the transition before (CodeRabbit
// 4859568766).
func TestAReplacementTransitionCountsItsOwnWait(t *testing.T) {
	r := newLeaverRig(t, "ownwait.remove.example.", "agent")
	r.toDSStep()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent no longer serves its DS") {
		t.Fatalf("the DS watch: %q", line)
	}
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatalf("the word at the DS watch: %v", err)
	}
	r.aged(3 * time.Hour) // past the DS TTL from the word
	w := removalAt(t, 43, "agent", "a,b", "a")
	r.holdUnjudged(w, time.Now())
	if err := r.conf.activate(r.zone, Thaw{From: sd(r.v), To: sd(w)}, roleA); err != nil {
		t.Fatal(err)
	}
	r.v = w
	// n's DS gone
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTTL: 900})
	r.next() // names
	r.next() // ds
	r.next() // its wait
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "42->43") || !strings.Contains(line, "for the DS TTL until") {
		t.Fatalf("the DS step of the transition to 43: %q", line)
	}
	r.next()
	if slices.Contains(r.taken(), "dnskey") {
		t.Fatalf("the transition to 43 counted its DS wait from the word given in the one to 42: %v", r.taken())
	}
	r.aged(3 * time.Hour)
	r.next()
	if !slices.Contains(r.taken(), "dnskey") {
		t.Errorf("the DS step of the transition to 43 did not end after its own wait: %v, %q", r.taken(), r.conf.thawLine(r.zone))
	}
}

// With the transition done no removal's step waits: a look at the parent that
// fails, as for the leaving provider's status, says only that it failed
// (CodeRabbit 4859568783).
func TestAFailedLookAtTheParentAfterTheTransitionSaysNoStepWaits(t *testing.T) {
	r := newLeaverRig(t, "donelook.remove.example.", "agent")
	r.run()
	if st := status(t, r.store, r.zone); st.Phase != PhaseSteady {
		t.Fatalf("the removal did not end: %+v", st)
	}
	mp := r.conf.MpConfig()
	id, names := mp.Identity, mp.Local.Nameservers
	mp.Identity, mp.Local.Nameservers = roleN, []string{"ns1.n.example."}
	defer func() { mp.Identity, mp.Local.Nameservers = id, names }()
	r.conf.InternalMp.reconciles.forget(canonicalName(r.zone))
	r.parentErr = fmt.Errorf("no answer")
	logbuf := &lockedBuffer{}
	logTo(t, lg, slog.NewJSONHandler(logbuf, nil))
	if line := r.conf.thawLine(r.zone); !strings.HasSuffix(line, "; safe to remove (what the parent names has not been read yet)") {
		t.Fatalf("n's status with the parent not read: %q", line)
	}
	if !strings.Contains(logbuf.String(), "could not be read") {
		t.Fatalf("the failed look is not logged:\n%s", logbuf)
	}
	if strings.Contains(logbuf.String(), "step waits") {
		t.Errorf("a failed look after the transition says a step waits:\n%s", logbuf)
	}
}

// The operator may name the zone in any case: the word is kept all the same,
// and the turn it asks for comes.
func TestTheWordIsKeptWhateverCaseTheZoneIsNamedIn(t *testing.T) {
	r := newLeaverRig(t, "case.remove.example.", "agent")
	r.dsThere = func(seen parentSeen) bool { return !slices.Contains(seen.ds, 2) }
	r.next() // names
	r.next() // ns
	r.next() // its wait
	// the turn the activation asked is not the word's: with the parent just
	// looked at, no look's answer asks one either
	b := &r.conf.InternalMp.thaws
	b.mu.Lock()
	delete(b.pending, canonicalName(r.zone))
	b.mu.Unlock()
	named := strings.ToUpper(r.zone)
	if _, err := r.conf.goOnPastParent(named); err != nil {
		t.Fatalf("the word: %v", err)
	}
	step := removalKey("n", "ns")
	if !r.store.parentWord(r.zone, step) || !r.store.parentWord(named, step) {
		t.Fatalf("the word was not kept: under the store's name %v, as named %v",
			r.store.parentWord(r.zone, step), r.store.parentWord(named, step))
	}
	b.mu.Lock()
	asked := b.pending[canonicalName(r.zone)]
	b.mu.Unlock()
	if !asked {
		t.Error("the word asked for no turn")
	}
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "for the NS TTL until") {
		t.Errorf("after the word: %q", line)
	}
}

// A wait that read no word may go on to its watch after the go-on: as when the
// go-on comes while the wait asks the step's sync. It neither starts the wait
// the word began over nor watches again, so a second go-on is refused
// (CodeRabbit 4871738023).
func TestAWaitThatReadNoWordLeavesTheWordsWait(t *testing.T) {
	r := newLeaverRig(t, "inflight.remove.example.", "agent")
	r.next() // names
	r.next() // ns
	r.next() // its watch
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent no longer names") {
		t.Fatalf("the NS watch: %q", line)
	}
	gave := false
	stepSyncAsk = func(*Config, string, string) {
		if gave {
			return
		}
		gave = true
		if _, err := r.conf.goOnPastParent(r.zone); err != nil {
			t.Errorf("the word: %v", err)
		}
	}
	r.syncDue()
	r.next()
	if !gave {
		t.Fatal("the wait asked no sync")
	}
	rb := &r.conf.InternalMp.reconciles
	key, wait := canonicalName(r.zone), waitOf(removalKey("n", "ns"), sd(r.v))
	rb.mu.Lock()
	watching := rb.zones[key].watching
	_, counting := rb.zones[key].since[wait]
	rb.mu.Unlock()
	if watching != "" || !counting {
		t.Errorf("the wait that read no word undid the go-on: watching %q, its wait counting %v", watching, counting)
	}
	if _, err := r.conf.goOnPastParent(r.zone); err == nil {
		t.Error("a second go-on was taken at a watch the word had ended")
	}
}

// The same at the DS watch: a DS wait that read no word, the parent still
// serving the leaver's DS, leaves the wait the go-on began (CodeRabbit
// 4871738023).
func TestADSWaitThatReadNoWordLeavesTheWordsWait(t *testing.T) {
	r := newLeaverRig(t, "inflightds.remove.example.", "agent")
	r.dsThere = func(seen parentSeen) bool { return !slices.Contains(seen.ds, 2) }
	r.next() // names
	r.next() // ns
	r.next() // its watch
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatal(err)
	}
	r.next()
	r.aged(2 * time.Hour)
	r.next()
	r.next()
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent no longer serves its DS") {
		t.Fatalf("the DS watch: %q", line)
	}
	gave := false
	stepSyncAsk = func(*Config, string, string) {
		if gave {
			return
		}
		gave = true
		if _, err := r.conf.goOnPastParent(r.zone); err != nil {
			t.Errorf("the word: %v", err)
		}
	}
	r.syncDue()
	r.next()
	if !gave {
		t.Fatal("the wait asked no sync")
	}
	rb := &r.conf.InternalMp.reconciles
	key, wait := canonicalName(r.zone), waitOf(removalKey("n", "ds"), sd(r.v))
	rb.mu.Lock()
	watching := rb.zones[key].watching
	_, counting := rb.zones[key].since[wait]
	rb.mu.Unlock()
	if watching != "" || !counting {
		t.Errorf("the DS wait that read no word undid the go-on: watching %q, its wait counting %v", watching, counting)
	}
	if _, err := r.conf.goOnPastParent(r.zone); err == nil {
		t.Error("a second go-on was taken at a DS watch the word had ended")
	}
}

// A word given for one step's watch does not end another's: the DS watch still
// watches after the word at the NS watch.
func TestAWordAtTheNSWatchLeavesTheDSWatch(t *testing.T) {
	r := newLeaverRig(t, "oneword.remove.example.", "agent")
	r.dsThere = func(seen parentSeen) bool { return !slices.Contains(seen.ds, 2) }
	r.next()
	r.next()
	r.next()
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatal(err)
	}
	r.next()
	r.aged(2 * time.Hour)
	r.next()
	r.next()
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent no longer serves its DS") {
		t.Errorf("after the word at the NS watch only: %q", line)
	}
}

// The leader's operator gives the word: the command is refused at an agent that
// does not lead the zone, and at one with no watch to end.
func TestTheGoOnCommandIsTheLeaders(t *testing.T) {
	r := newAgentAPIRig(t, roleA, "goon.lead.example.")
	resp := r.post(t, AgentMgmtPost{Command: "parentsync-go-on"})
	if !resp.Error || !strings.Contains(resp.ErrorMsg, "is not the delegation sync leader") {
		t.Errorf("at an agent that does not lead: error=%v %q", resp.Error, resp.ErrorMsg)
	}
	lem := r.conf.InternalMp.LeaderElectionManager
	lem.mu.Lock()
	lem.elections[r.zone] = &LeaderElection{Zone: r.zone, Leader: AgentId(roleA), LeaderExpiry: time.Now().Add(time.Hour)}
	lem.mu.Unlock()
	resp = r.post(t, AgentMgmtPost{Command: "parentsync-go-on"})
	if !resp.Error || !strings.Contains(resp.ErrorMsg, "no removal's step here watches the parent") {
		t.Errorf("at the leader with no watch: error=%v %q", resp.Error, resp.ErrorMsg)
	}
}
