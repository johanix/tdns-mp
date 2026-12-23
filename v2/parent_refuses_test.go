/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdnsmp

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/johanix/tdns/v2/edns0"
)

// A removal whose parent does not move (decision 110).

// refusesKey: the leader holds the zone's key, the parent's last word on it state.
func (r *leaverRig) refusesKey(state uint8) uint16 {
	r.t.Helper()
	kdb := newMPTestKeyDB(r.t)
	r.conf.Config.Internal.KeyDB = kdb
	k := testSig0Key(r.t, kdb, r.zone)
	tdns.UpdateParentState(kdb, r.zone, k.keyid, state)
	return k.keyid
}

// unread: nothing read of the parent, as after a restart, and no look answers.
func (r *leaverRig) unread() {
	r.parentErr = errors.New("no answer")
	rb := &r.conf.InternalMp.reconciles
	rb.mu.Lock()
	defer rb.mu.Unlock()
	zr := rb.zone(canonicalName(r.zone))
	zr.parent, zr.lookedAt = parentSeen{}, time.Time{}
}

func (r *leaverRig) goOn() string {
	r.t.Helper()
	msg, err := r.conf.goOnPastParent(r.zone)
	if err != nil {
		r.t.Fatalf("the word: %v", err)
	}
	return msg
}

// wordAt is when the word counts from for n's step part, if it counts.
func (r *leaverRig) wordAt(part string) (time.Time, bool) {
	return r.conf.wordAt(r.zone, removalKey("n", part), sd(r.v))
}

// holdStarts has this agent's hold of the lead start at h.
func (r *leaverRig) holdStarts(h uint64) {
	r.lem.mu.Lock()
	defer r.lem.mu.Unlock()
	r.lem.elections[ZoneName(r.zone)].holdStart = h
}

// stepAged moves the step's start back by d.
func (r *leaverRig) stepAged(d time.Duration) {
	r.t.Helper()
	if err := r.store.update(r.zone, func(z *zoneSerials) error { z.StepAt = z.StepAt.Add(-d); return nil }); err != nil {
		r.t.Fatal(err)
	}
}

// thawsTo makes v the zone's active serial here, whatever its judgement.
func (r *leaverRig) thawsTo(v *Instructions) {
	r.t.Helper()
	r.holdUnjudged(v, time.Now())
	if err := r.conf.activate(r.zone, Thaw{From: sd(r.v), To: sd(v)}, roleA); err != nil {
		r.t.Fatal(err)
	}
	r.v = v
}

// watching: a status line that says a step watches a parent that was read.
func watching(line string) bool { return strings.Contains(line, "until the parent no longer") }

func toNSWatch(r *leaverRig) { r.next(); r.next(); r.next() }

// Each watch says when the parent refuses the zone's key, refused or invalid,
// and go-on only of a parent that was read. With several KEYs at the apex the
// one active key is the one read (CodeRabbit 4830363008).
func TestAWatchOnARefusedKeySaysSo(t *testing.T) {
	for i, tc := range []struct {
		want string
		to   func(r *leaverRig)
	}{
		{"until the parent no longer names", toNSWatch},
		{"until the parent's NS RRset is known", func(r *leaverRig) { r.next(); r.next(); r.unread(); r.next() }},
		{"until the parent no longer serves its DS", (*leaverRig).toDSStep},
		{"until the parent's DS RRset is known", func(r *leaverRig) { r.toDSStep(); r.unread(); r.next() }},
	} {
		for _, state := range []uint8{edns0.KeyStateTrusted, edns0.KeyStateRefused, edns0.KeyStateInvalid} {
			r := newLeaverRig(t, fmt.Sprintf("w%d-%d.refused.example.", i, state), "agent")
			keyid := r.refusesKey(state)
			tc.to(r)
			line, refused := r.conf.thawLine(r.zone), state != edns0.KeyStateTrusted
			note := fmt.Sprintf("the parent refuses the zone's SIG(0) key %d (%s)", keyid, edns0.KeyStateToString(state))
			if !strings.Contains(line, tc.want) || strings.Contains(line, note) != refused || strings.Contains(line, "(agent parentsync go-on), and the step then ends at a look at the parent after the TTLs") != (refused && watching(tc.want)) {
				t.Errorf("the watch %q, key %s: %q", tc.want, edns0.KeyStateToString(state), line)
			}
		}
	}
	const zone = "several.refused.example."
	kdb := newMPTestKeyDB(t)
	mine := testSig0Key(t, kdb, zone)
	keyZone(t, zone, mine, testSig0Key(t, newMPTestKeyDB(t), zone)).KeyDB = kdb
	tdns.UpdateParentState(kdb, zone, mine.keyid, edns0.KeyStateRefused)
	if keyid, _, refused := (&Config{}).parentRefusesKey(zone); !refused || keyid != mine.keyid {
		t.Errorf("two KEYs at the apex, key %d refused: told %v, key %d", mine.keyid, refused, keyid)
	}
	testSig0Key(t, kdb, zone) // two active keys: none is the one
	if keyid, _, refused := (&Config{}).parentRefusesKey(zone); refused {
		t.Errorf("a refusal of key %d told with two active keys", keyid)
	}
}

// The warning is the turn's, from leaving-timeout after the step was taken,
// once an hour, until the word; a status read never warns. A replacement
// transition's step counts its own timeout (CodeRabbit 4871737996). Of a parent
// not read, it does not name go-on.
func TestTheRefusalWarnsFromTheTurnOnceAnHour(t *testing.T) {
	r := newLeaverRig(t, "warns.refused.example.", "agent")
	logbuf := &lockedBuffer{}
	logTo(t, lg, slog.NewJSONHandler(logbuf, nil))
	warned := func() int { return strings.Count(logbuf.String(), "still watches the parent (the parent refuses") }
	anHourOn := func() {
		h := &r.conf.InternalMp.keyLogs
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(h.last, "refused watch "+r.zone)
	}
	timeout := leavingTimeoutFor(r.conf.MpConfig())
	keyid := r.refusesKey(edns0.KeyStateRefused)
	r.toDSStep()
	if r.next(); warned() != 0 {
		t.Fatal("a warning before leaving-timeout")
	}
	r.stepAged(timeout + time.Minute)
	if r.conf.thawLine(r.zone); warned() != 0 {
		t.Fatal("a status read warned")
	}
	r.next()
	r.next()
	if n := warned(); n != 1 {
		t.Fatalf("%d warnings past leaving-timeout, want one an hour", n)
	}
	anHourOn()
	r.next()
	if n := warned(); n != 2 {
		t.Fatalf("%d warnings an hour on, want a second", n)
	}
	anHourOn()
	r.goOn()
	if r.next(); warned() != 2 {
		t.Fatal("the turn warned after the word")
	}
	r.thawsTo(removalAt(t, 43, "agent", "a,b", "a"))
	toNSWatch(r) // names, ds, its watch
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "42->43") || !strings.Contains(line, "until the parent no longer serves its DS") {
		t.Fatalf("the DS watch of the transition to 43: %q", line)
	}
	if n := warned(); n != 2 {
		t.Errorf("%d warnings: the transition to 43 warned before its own leaving-timeout", n)
	}
	r.stepAged(timeout + time.Minute)
	r.next()
	if n := warned(); n != 3 {
		t.Errorf("%d warnings past the transition to 43's own leaving-timeout, want three", n)
	}
	r.unread()
	anHourOn()
	r.next()
	bare := fmt.Sprintf("still watches the parent (the parent refuses the zone's SIG(0) key %d (%s), so no UPDATE goes)", keyid, edns0.KeyStateToString(edns0.KeyStateRefused))
	if n := strings.Count(logbuf.String(), bare); warned() != 4 || n != 1 {
		t.Errorf("%d warnings, %d of a parent not read; want four and one", warned(), n)
	}
}

// The join: the parent refuses the zone's key and takes UPDATE alone, so the
// step's sync is owed for the key and nothing reaches the parent. The names
// leave the parent by hand, and the step's look, over the wire, counts the NS
// TTL from then (CodeRabbit 4882727827).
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
	wait := func() string {
		rb := &r.conf.InternalMp.reconciles
		rb.mu.Lock()
		rb.zone(canonicalName(z)).lookedAt = time.Time{}
		rb.mu.Unlock()
		return r.conf.removalNSWait(z, "n", roleN, false, SerialDigest{})
	}
	waitUntil(t, "the step did not come to watch the parent\n"+r.log.String(), func() bool {
		return strings.Contains(wait(), "until the parent no longer names "+canonicalName(r.oldNS))
	})
	if got := wait(); !strings.Contains(got, fmt.Sprintf("the parent refuses the zone's SIG(0) key %d", r.key.keyid)) {
		t.Errorf("the watch does not say the parent refuses the key: %q", got)
	}
	waitUntil(t, "the step's sync was not held for the key\n"+r.log.String(), r.keyOwed)
	if n := r.parent.updatesSeen(); n != 0 {
		t.Fatalf("%d UPDATEs reached a parent that refuses the key\n%s", n, r.log)
	}
	r.parent.holdsNS("ns1." + r.mpzd.ZoneName) // by hand
	waitUntil(t, "the step did not go on once the names had left the parent\n"+r.log.String(), func() bool {
		return strings.HasPrefix(wait(), "for the NS TTL until ")
	})
	rb := &r.conf.InternalMp.reconciles
	rb.mu.Lock()
	for k, at := range rb.zone(canonicalName(z)).since {
		rb.zone(canonicalName(z)).since[k] = at.Add(-2 * time.Hour) // the NS TTL passes
	}
	rb.mu.Unlock()
	if got := wait(); got != "" || r.parent.updatesSeen() != 0 {
		t.Errorf("after the NS TTL the step waits %q, %d UPDATEs\n%s", got, r.parent.updatesSeen(), r.log)
	}
}

// The word ends the watch, at the NS step and at the DS step, and the TTLs
// (10 minutes, an hour) count from the word (CodeRabbit 4830363053).
// The look after them ends the step though the parent still holds what leaves
// (4882727858). The word asks the next turn (4871737989).
func TestTheWordEndsTheWatchAndCountsTheTTLsFromItself(t *testing.T) {
	for i, tc := range []struct {
		watch, next string
		to          func(r *leaverRig)
		under, over time.Duration
	}{
		{"until the parent no longer names", "confirmers", toNSWatch, 5 * time.Minute, 12 * time.Minute},
		{"until the parent no longer serves its DS", "dnskey", (*leaverRig).toDSStep, 50 * time.Minute, 75 * time.Minute},
	} {
		r := newLeaverRig(t, fmt.Sprintf("w%d.fromword.example.", i), "agent")
		tc.to(r)
		if line := r.conf.thawLine(r.zone); !strings.Contains(line, tc.watch) {
			t.Fatalf("%q: %q", tc.watch, line)
		}
		b := &r.conf.InternalMp.thaws
		b.mu.Lock()
		delete(b.pending, canonicalName(r.zone)) // the turn the activation asked
		b.mu.Unlock()
		r.goOn()
		b.mu.Lock()
		asked := b.pending[canonicalName(r.zone)]
		b.mu.Unlock()
		if line := r.conf.thawLine(r.zone); !asked || watching(line) {
			t.Errorf("%q: the word asked a turn %v; %q", tc.watch, asked, line)
		}
		r.aged(tc.under)
		if r.next(); slices.Contains(r.taken(), tc.next) {
			t.Fatalf("%q: went on before the TTLs: %v", tc.watch, r.taken())
		}
		r.aged(tc.over - tc.under)
		if r.next(); !slices.Contains(r.taken(), tc.next) {
			t.Errorf("%q: the TTLs were not counted from the word: %v, %q", tc.watch, r.taken(), r.conf.thawLine(r.zone))
		}
	}
}

// The word passes what the parent still holds, never a parent that cannot be
// read (the project owner, 2026-12-22). Not read yet: refused, with the reason.
// Read once, the word is taken, though later looks fail; past the TTLs the step
// waits until a look succeeds, and ends though the parent still holds what leaves.
func TestTheWordDoesNotPassAParentThatCannotBeRead(t *testing.T) {
	for _, tc := range []struct {
		watch, look, next string
		to                func(r *leaverRig)
	}{
		{"until the parent's NS RRset is known", "until a look at the parent after the NS TTL", "confirmers", toNSWatch},
		{"until the parent's DS RRset is known", "until a look at the parent after the DS and DNSKEY TTLs", "dnskey", (*leaverRig).toDSStep},
	} {
		r := newLeaverRig(t, "unread"+tc.next+".word.example.", "agent")
		tc.to(r)
		r.unread()
		_, err := r.conf.goOnPastParent(r.zone)
		if line := r.conf.thawLine(r.zone); !strings.Contains(line, tc.watch) || err == nil || !strings.Contains(err.Error(), "has not read the parent") {
			t.Fatalf("the parent not read: %q, the word %v", line, err)
		}
		r.parentErr = nil
		r.served(r.parent)
		r.next()
		r.parentErr = errors.New("no answer")
		r.aged(time.Minute)
		r.next() // a look that fails
		r.goOn()
		r.aged(3 * time.Hour) // past every TTL
		r.next()
		if line := r.conf.thawLine(r.zone); !strings.Contains(line, tc.look) || slices.Contains(r.taken(), tc.next) {
			t.Fatalf("no look after the TTLs: %q, steps %v", line, r.taken())
		}
		r.parentErr = nil
		r.aged(time.Minute) // a look is due
		if r.next(); !slices.Contains(r.taken(), tc.next) {
			t.Errorf("a look after the TTLs did not end the step: %q", r.conf.thawLine(r.zone))
		}
	}
}

// The word stands: a status read whose wait read no word before it, a turn, a
// repeat (CodeRabbit 4871738023, 4882727833, 4882727842, 4882727852). The
// repeat names the first word's time, and two at once keep one word.
func TestTheWordStandsThroughStatusReadsTurnsAndARepeat(t *testing.T) {
	r := newLeaverRig(t, "stands.word.example.", "agent")
	toNSWatch(r)
	stepSyncAsk = func(*Config, string, string) {
		stepSyncAsk = func(*Config, string, string) {}
		r.goOn()
	}
	r.syncDue()
	r.conf.thawLine(r.zone) // its wait reads no word, and asks the sync
	at, ok := r.wordAt("ns")
	before := r.conf.thawLine(r.zone)
	if !ok || !strings.Contains(before, "for the NS TTL until") {
		t.Fatalf("the word in a status read: %v, %q", ok, before)
	}
	r.next()
	r.conf.thawLine(r.zone)
	r.next()
	if again, ok := r.wordAt("ns"); !ok || !again.Equal(at) || r.conf.thawLine(r.zone) != before {
		t.Errorf("the word moved: %v %v, %q", again, ok, r.conf.thawLine(r.zone))
	}
	if msg := r.goOn(); !strings.Contains(msg, "was given at "+removalTime(at)) {
		t.Errorf("a repeat: %q", msg)
	}

	d := newLeaverRig(t, "twice.word.example.", "agent")
	toNSWatch(d)
	var wg sync.WaitGroup
	msgs := make([]string, 2)
	for i := range msgs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			msgs[i], _ = d.conf.goOnPastParent(d.zone)
		}()
	}
	wg.Wait()
	at, _ = d.wordAt("ns")
	slices.Sort(msgs) // "...: step ..." before "...: the word ..."
	if !strings.Contains(msgs[0], "goes on, whatever the parent still holds") || !strings.Contains(msgs[1], "was given at "+removalTime(at)) {
		t.Errorf("two words at once: %q", msgs)
	}
}

// The word is the leader's, while a step watches the parent, as its status shows
// in each of these states: refused without a transition, after "done", before the
// first step (the parent's NS RRset is not known yet), before b holds the step (the parent has not been asked to change), before the withdrawal
// is confirmed, at the names, confirmers and DNSKEY steps, after the
// parent has moved, and before it has been read (CodeRabbit 4484387722,
// 4859568738, 4871738014). The zone named in any case.
func TestTheWordIsRefused(t *testing.T) {
	for i, st := range []struct {
		refusal string                    // "" for taken
		to      func(r *leaverRig) string // the zone, as the operator names it
	}{
		{"does not lead", func(r *leaverRig) string { toNSWatch(r); r.lead(roleB, time.Now().Add(time.Hour)); return r.zone }},
		{"no transition here", func(r *leaverRig) string { return "nowhere.example." }},
		{"no transition here", func(r *leaverRig) string { r.run(); return r.zone }},
		{"no removal's step watches", func(r *leaverRig) string { r.confirmed = false; toNSWatch(r); return r.zone }},
		{"no removal's step watches", func(r *leaverRig) string { r.unread(); r.turn(time.Now()); return r.zone }},
		{"no removal's step watches", func(r *leaverRig) string { r.next(); r.next(); r.partsTake(); r.turn(time.Now()); return r.zone }},
		{"no removal's step watches", func(r *leaverRig) string { // a status read of the NS step, ended late (CodeRabbit 5025783546)
			r.next()
			r.next()
			r.toNSGone()
			r.next()
			r.served(parentSeen{ns: []string{"ns1.n.example."}, nsTTL: 600, ds: []uint16{1, 2}, dsTTL: 900})
			r.conf.removalNSWait(r.zone, "n", roleN, true, sd(r.v))
			return r.zone
		}},
		{"no removal's step watches", func(r *leaverRig) string { // the DS step of 43, after that of 42 watched
			r.toDSStep()
			r.thawsTo(removalAt(t, 43, "agent", "a,b", "a"))
			r.next()
			r.next()
			return r.zone
		}},
		{"no removal's step watches", func(r *leaverRig) string { r.next(); return r.zone }},
		{"no removal's step watches", func(r *leaverRig) string { r.next(); r.next(); r.toNSGone(); return r.zone }},
		{"no removal's step watches", func(r *leaverRig) string { r.toDSStep(); r.toDSGone(); return r.zone }},
		{"no removal's step watches", func(r *leaverRig) string { toNSWatch(r); r.served(parentSeen{nsTTL: 600}); r.next(); return r.zone }},
		{"", func(r *leaverRig) string { toNSWatch(r); return strings.ToUpper(r.zone) }},
		{"has not read the parent", func(r *leaverRig) string { r.toDSStep(); r.unread(); r.next(); return r.zone }},
		{"", func(r *leaverRig) string { r.toDSStep(); return r.zone }},
		{"no removal's step watches", func(r *leaverRig) string { r.toDSStep(); r.served(parentSeen{}); r.next(); return r.zone }},
	} {
		r := newLeaverRig(t, fmt.Sprintf("r%d.refused.word.example.", i), "agent")
		r.dsThere = func(seen parentSeen) bool { return !slices.Contains(seen.ds, 2) }
		zone := st.to(r)
		line := r.conf.thawLine(zone)
		_, err := r.conf.goOnPastParent(zone)
		if after := r.conf.thawLine(r.zone); watching(line) != (err == nil) || err == nil && watching(after) || st.refusal == "" && err != nil || st.refusal != "" && (err == nil || !strings.Contains(err.Error(), st.refusal)) {
			t.Errorf("state %d: the status %q, the word %v, want %q", i, line, err, st.refusal)
		}
	}
}

// The word counts for its step, in its transition, in this agent's hold of the
// lead (CodeRabbit 4830363038, 4859568766, 4871737978). The next step watches
// with no word; a replacement transition does not see it; another agent's lead
// ends it, a renewal does not; a restart forgets it, and a new word counts from
// itself.
func TestTheWordIsBoundToItsStepTransitionAndHold(t *testing.T) {
	r := newLeaverRig(t, "bound.word.example.", "agent")
	r.dsThere = func(seen parentSeen) bool { return !slices.Contains(seen.ds, 2) }
	toNSWatch(r)
	r.holdStarts(0) // the lead goes while the word is given (CodeRabbit 5023236247)
	if msg, err := r.conf.goOnPastParent(r.zone); err == nil || !strings.Contains(err.Error(), "does not lead") {
		t.Errorf("the word with no hold of the lead: %q, %v", msg, err)
	}
	r.holdStarts(7)
	r.goOn()
	r.lead(roleA, time.Now().Add(2*time.Hour)) // renewed
	r.holdStarts(7)
	if _, ok := r.wordAt("ns"); !ok {
		t.Fatal("a renewal ended the word")
	}
	r.lead(roleB, time.Now().Add(time.Hour))
	r.lead(roleA, time.Now().Add(time.Hour))
	r.holdStarts(8)
	if _, ok := r.wordAt("ns"); ok || !watching(r.conf.thawLine(r.zone)) {
		t.Fatalf("the word of an earlier hold counts: %q", r.conf.thawLine(r.zone))
	}
	r.goOn()
	r.aged(2 * time.Hour)
	r.next()
	r.next()
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent no longer serves its DS") {
		t.Fatalf("the DS step after the word at the NS step: %q", line)
	}
	there := r.dsThere
	r.dsThere = func(seen parentSeen) bool { r.lead(roleB, time.Now().Add(time.Hour)); return there(seen) } // read after the lead was checked
	if msg, err := r.conf.goOnPastParent(r.zone); err == nil || !strings.Contains(err.Error(), "does not lead") {
		t.Errorf("the lead went while the word was given: %q, %v", msg, err)
	}
	r.dsThere = there
	r.lead(roleA, time.Now().Add(time.Hour))
	r.holdStarts(8)
	r.goOn()
	r.thawsTo(removalAt(t, 43, "agent", "a,b", "a"))
	toNSWatch(r)
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "42->43") || !strings.Contains(line, "until the parent no longer serves its DS") {
		t.Fatalf("the transition to 43 saw the word given in the one to 42: %q", line)
	}
	r.restart()
	r.conf.InternalMp.reconciles.forget(canonicalName(r.zone))
	r.aged(time.Hour)
	if r.next(); !watching(r.conf.thawLine(r.zone)) {
		t.Fatalf("after a restart: %q", r.conf.thawLine(r.zone))
	}
	r.goOn()
	if at, ok := r.wordAt("ds"); !ok || time.Since(at) > time.Minute {
		t.Errorf("the new word counts from %v, %v", at, ok)
	}
}

// In a zone with one voting member nobody else can lead, and it goes on with a
// lapsed lease. Its word outlives the lapse, given during it or before it (the
// external review of tdns-mp #452).
func TestTheOnlyVotersWordOutlivesALapsedLease(t *testing.T) {
	for _, lapsed := range []bool{true, false} {
		r := newLeaverRigAt(t, fmt.Sprintf("lone%v.word.example.", lapsed), removalAt(t, 41, "agent", "a,n", "a,n"), removalAt(t, 42, "agent", "a", "a"),
			parentSeen{ns: []string{"ns1.a.example.", "ns1.n.example."}, nsTTL: 600, ds: []uint16{1, 2}, dsTTL: 900})
		lease := func(ends time.Time) { r.lead(roleA, ends); r.holdStarts(7) }
		lapse, back := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
		toNSWatch(r)
		lease(map[bool]time.Time{true: lapse, false: back}[lapsed])
		r.goOn()
		for _, ends := range []time.Time{lapse, back} {
			lease(ends)
			if _, ok := r.wordAt("ns"); !ok || watching(r.conf.thawLine(r.zone)) {
				t.Errorf("given with the lease lapsed %v, the lease now ends %v: %q", lapsed, ends, r.conf.thawLine(r.zone))
			}
		}
		r.aged(2 * time.Hour)
		if r.next(); !slices.Contains(r.taken(), "confirmers") {
			t.Errorf("lapsed %v: the step did not end after its TTLs: %v, %q", lapsed, r.taken(), r.conf.thawLine(r.zone))
		}
	}
}

// What a status read looked up at rest does not count in the next transition,
// begun by a thaw or by the restart rule: each starts with an empty book. a left
// servers= at 42, and its status was read; 43 has it back and takes n's roles.
// The first step waits for a look of this transition, and keeps the names it
// shows. A transition that replaces one under way goes on with its book.
func TestALookAtRestDoesNotCountInTheNextTransition(t *testing.T) {
	defer withRunners(stepRunner{name: "removal", kind: stepRemoval, steps: removalSteps})() // a's servers serve at once
	r := newLeaverRigAt(t, "atrest.word.example.", removalAt(t, 41, "agent", "a,b,n", "b,n"), removalAt(t, 42, "agent", "b,n", "b,n"),
		parentSeen{ns: []string{"ns1.a.example.", "ns1.b.example.", "ns1.n.example."}, nsTTL: 600})
	r.conf.transitionDone(r.zone, 42)
	if line := r.conf.thawLine(r.zone); !strings.HasSuffix(line, "though the parent still names ns1.a.example.") {
		t.Fatalf("a's status at rest: %q", line)
	}
	r.parent.ns, r.parentErr = append(r.parent.ns, "ns2.n.example."), errors.New("no answer")
	r.thawsTo(removalAt(t, 43, "agent", "a,b", "b"))
	r.next()
	if line := r.conf.thawLine(r.zone); len(r.taken()) != 0 || !strings.Contains(line, "until the parent's NS RRset is known") {
		t.Errorf("the parent not read in the transition to 43: steps %v, %q", r.taken(), line)
	}
	r.parentErr = nil
	r.served(r.parent)
	r.next()
	if rm, _ := r.store.removal(r.zone, "n", ""); !slices.Equal(rm.NSNames, []string{"ns1.n.example.", "ns2.n.example."}) {
		t.Errorf("n's names, by the parent now: %v", rm.NSNames)
	}
	r.parentErr = errors.New("no answer")
	r.thawsTo(removalAt(t, 44, "agent", "a,b", "a"))
	if _, ok := r.conf.parentNow(r.zone); !ok {
		t.Error("the transition to 44, which replaces the one to 43, lost what the parent serves")
	}
	r.loseRecord(r.v)
	r.conf.know(r.zone, sd(r.v), nil, true, roleB, knownFromLeader)
	if _, ok := r.conf.parentNow(r.zone); ok {
		t.Error("a look from before the record was lost counts in the transition the restart rule begins")
	}
}

// The leaving provider's status says which of its names the parent still serves,
// or that it has not been read. The "done" log says the latter at once: its look
// is off the turn, and names no step (CodeRabbit 4859568783, 4882727865).
func TestTheLeavingProviderIsToldWhatTheParentStillNames(t *testing.T) {
	for i, tc := range []struct {
		ns   []string
		err  error
		said string
	}{
		{[]string{"ns1.a.example.", "ns1.n.example."}, nil, "safe to remove, though the parent still names ns1.n.example."},
		{nil, errors.New("no answer"), "safe to remove (what the parent still names has not been read yet; see the next status)"},
		{[]string{"ns1.a.example."}, nil, "safe to remove"},
	} {
		r := newLeaverRig(t, fmt.Sprintf("n%d.names.example.", i), "agent")
		logbuf := &lockedBuffer{}
		logTo(t, lg, slog.NewJSONHandler(logbuf, nil))
		mp := r.conf.MpConfig()
		mp.Identity, mp.Local.Nameservers = roleN, []string{"ns1.n.example."}
		r.parent.ns, r.parentErr = tc.ns, tc.err
		var look func()
		parentLookGo = func(f func()) { look = f }
		r.conf.transitionDone(r.zone, 42)
		if look == nil || !strings.Contains(logbuf.String(), `"msg":"safe to remove (what the parent still names has not been read yet; see the next status)"`) {
			t.Fatalf("the done log, before its look:\n%s", logbuf)
		}
		look()
		if line := r.conf.thawLine(r.zone); !strings.HasSuffix(line, "; "+tc.said) || strings.Contains(logbuf.String(), "a removal's step waits") {
			t.Errorf("the status, %q: %q\n%s", tc.said, line, logbuf)
		}
	}
}
