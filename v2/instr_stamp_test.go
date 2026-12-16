/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Stamps in beats (plan S5a).
 */
package tdnsmp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

const (
	stampZone  = "stamp.example."
	stampAlpha = "agent.alpha.example."
	stampBeta  = "agent.beta.example."
	stampDelta = "agent.delta.example." // an auditor: a member that does not vote
	stampOmega = "agent.omega.example." // not listed
)

// stampRecords are alpha (a signer and a server), beta (a server) and delta
// (an auditor).
var stampRecords = []string{
	`3600 IN HSYNC3 ON alpha agent.alpha.example. .`,
	`3600 IN HSYNC3 ON beta agent.beta.example. alpha`,
	`3600 IN HSYNC3 ON delta agent.delta.example. .`,
}

// stampAt is the zone's instructions at serial; suffix tells two copies of
// one serial apart, as an edit without a raised serial does.
func stampAt(t *testing.T, serial uint32, suffix string) *Instructions {
	t.Helper()
	return jAt(t, serial, fmt.Sprintf(`servers="alpha,beta" signers="alpha" auditors="delta" suffix="%s"`, suffix), stampRecords...)
}

// stampTableAt is local's stamp table, with a store of its own that holds
// the zone at in.
func stampTableAt(t *testing.T, local string, in *Instructions) *stampTable {
	t.Helper()
	s := newStore(t)
	noteKnown(t, s, stampZone, in)
	return newStampTable(local, s, 1, true, []string{"ns1." + local})
}

// told is a stamp entry from sender: its own row, with st for the zone.
func told(sender string, epoch, seq uint64, st InstrStamp) *GossipMessage {
	return &GossipMessage{GroupHash: stampGroupHash, Members: map[string]*MemberState{
		sender: {Identity: sender, Timestamp: time.Now(), Epoch: epoch, Seq: seq, Crypto: true, Instr: map[string]InstrStamp{stampZone: st}}}}
}

// tells is the stamp of a member at active and newest.
func tells(active, newest *Instructions) InstrStamp {
	return InstrStamp{Known: true, Active: active.Serial, ActiveDigest: active.Digest(), Newest: newest.Serial, NewestDigest: newest.Digest()}
}

// tellEveryZoneOnce has st tell every zone it shares with peer once, as a
// peer's first stamp since st's start does (plan S22).
func tellEveryZoneOnce(st *stampTable, peer string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.tellOnceLocked(canonicalName(peer))
}

// rowFor is the status row of id.
func rowFor(t *testing.T, rows []MemberInstructions, id string) MemberInstructions {
	t.Helper()
	for _, r := range rows {
		if r.Identity == id {
			return r
		}
	}
	t.Fatalf("no row for %s in %+v", id, rows)
	return MemberInstructions{}
}

// A beat that tells every zone, as the first after a peer's start does,
// tells every zone the two share, and only those.
func TestAStampIsToldForEveryZoneTheTwoShare(t *testing.T) {
	st := stampTableAt(t, stampAlpha, stampAt(t, 7, "a"))
	other := stampAt(t, 3, "a")
	noteKnown(t, st.store, "other.example.", other)
	// a zone alpha has no role in
	noteKnown(t, st.store, "elsewhere.example.", jAt(t, 4, `servers="beta"`, stampRecords[1]))
	tellEveryZoneOnce(st, stampBeta)
	e := st.entryFor(stampBeta)
	if e == nil {
		t.Fatal("no stamp entry for beta")
	}
	zones := slices.Sorted(func(yield func(string) bool) {
		for z := range e.Members[stampAlpha].Instr {
			if !yield(z) {
				return
			}
		}
	})
	if want := []string{"other.example.", stampZone}; !slices.Equal(zones, want) {
		t.Errorf("zones told to beta: %v, want %v", zones, want)
	}
	if st.entryFor(stampOmega) != nil {
		t.Error("a stamp entry for an agent that shares no zone")
	}
}

// A zone is shared when both are listed under the active or the newest serial.
func TestAStampIsToldUnderEitherSerial(t *testing.T) {
	seven := stampAt(t, 7, "a")
	st := stampTableAt(t, stampAlpha, seven)
	enforced(t, st.store, stampZone)
	// at 8 omega is listed with a role: alpha tells omega under its newest
	eight := jAt(t, 8, `servers="alpha,beta,omega" signers="alpha" auditors="delta" suffix="a"`,
		append(slices.Clone(stampRecords), `3600 IN HSYNC3 ON omega agent.omega.example. alpha`)...)
	noteKnown(t, st.store, stampZone, eight)
	e := st.entryFor(stampOmega)
	if e == nil {
		t.Fatal("no stamp for a member under the newest serial only")
	}
	got := e.Members[stampAlpha].Instr[stampZone]
	if got.Active != 7 || got.Newest != 8 || got.ActiveDigest != seven.Digest() || got.NewestDigest != eight.Digest() {
		t.Errorf("the stamp: %+v", got)
	}
}

// The stamp entry has the reserved hash and one row, the sender's, whose sequence rises.
func TestTheStampEntryCarriesOnlyTheSendersRow(t *testing.T) {
	st := stampTableAt(t, stampAlpha, stampAt(t, 7, "a"))
	e := st.entryFor(stampBeta)
	if e.GroupHash != stampGroupHash || len(e.Members) != 1 || e.Members[stampAlpha] == nil {
		t.Fatalf("the stamp entry: %+v", e)
	}
	row := e.Members[stampAlpha]
	if row.Identity != stampAlpha || row.Epoch != 1 || row.Seq == 0 {
		t.Errorf("the row: %+v", row)
	}
	if next := st.entryFor(stampBeta).Members[stampAlpha]; next.Seq <= row.Seq {
		t.Errorf("the sequence did not rise: %d then %d", row.Seq, next.Seq)
	}
}

// The stamp entry is noted where a beat arrives and merged into no group:
// MergeGossip takes nothing for it, and neither does the engine's merge.
func TestTheStampEntryIsNotMergedAsAGroup(t *testing.T) {
	gst := NewGossipStateTable(stampBeta)
	e := stampTableAt(t, stampAlpha, stampAt(t, 7, "a")).entryFor(stampBeta)
	gst.MergeGossip(e, stampAlpha, nil, false)
	gst.mu.RLock()
	defer gst.mu.RUnlock()
	if _, ok := gst.States[stampGroupHash]; ok {
		t.Error("the stamp entry was merged as a group")
	}
}

// A stamp from a beat is noted as its sender's, with the beat's mechanism.
func TestAStampFromABeatIsFirstHand(t *testing.T) {
	seven := stampAt(t, 7, "a")
	bob := stampTableAt(t, stampBeta, seven)
	alice := stampTableAt(t, stampAlpha, seven)
	tellEveryZoneOnce(alice, stampBeta)
	bob.note(alice.entryFor(stampBeta), stampAlpha, "DNS")
	m := bob.heard(stampAlpha)
	if m == nil || m.Instr[stampZone].Active != 7 || m.Mechanism != "DNS" || !m.Enveloped {
		t.Fatalf("alice's stamp, heard: %+v", m)
	}
}

// Only the row of the transport's sender is noted, its name in any case.
func TestARowWhoseIdentityIsNotTheSenderIsNotNoted(t *testing.T) {
	seven := stampAt(t, 7, "a")
	bob := stampTableAt(t, stampBeta, seven)
	// alice's entry, as if delta passed it on
	bob.note(stampTableAt(t, stampAlpha, seven).entryFor(stampBeta), stampDelta, "DNS")
	if bob.heard(stampAlpha) != nil || bob.heard(stampDelta) != nil {
		t.Error("a row that is not its sender's was noted")
	}
	// a row under the sender's key that names another identity
	msg := told(stampAlpha, 1, 1, tells(seven, seven))
	msg.Members[stampAlpha].Identity = stampDelta
	bob.note(msg, stampAlpha, "DNS")
	if bob.heard(stampAlpha) != nil {
		t.Error("a row naming another identity was noted")
	}
	// the sender's own row, its name in another case
	bob.note(told("Agent.Alpha.Example.", 1, 1, tells(seven, seven)), stampAlpha, "DNS")
	if bob.heard(stampAlpha) == nil {
		t.Error("the sender's own row in another case was not noted")
	}
}

// Within an epoch only a higher sequence replaces a stamp; an earlier epoch never does.
func TestAnOlderSeqDoesNotReplaceANewerStamp(t *testing.T) {
	seven, eight := stampAt(t, 7, "a"), stampAt(t, 8, "a")
	bob := stampTableAt(t, stampBeta, seven)
	bob.note(told(stampAlpha, 5, 10, tells(eight, eight)), stampAlpha, "DNS")
	bob.note(told(stampAlpha, 5, 9, tells(seven, seven)), stampAlpha, "DNS")
	bob.note(told(stampAlpha, 5, 10, tells(seven, seven)), stampAlpha, "DNS")
	if got := bob.heard(stampAlpha).Instr[stampZone].Active; got != 8 {
		t.Errorf("an older or the same sequence replaced the stamp: active %d", got)
	}
	bob.note(told(stampAlpha, 4, 99, tells(seven, seven)), stampAlpha, "DNS")
	if got := bob.heard(stampAlpha).Instr[stampZone].Active; got != 8 {
		t.Errorf("a stamp from an earlier start replaced the stamp: active %d", got)
	}
}

// A higher epoch, a later start, replaces everything kept of the member.
func TestANewEpochReplacesAPeersStamps(t *testing.T) {
	seven, eight := stampAt(t, 7, "a"), stampAt(t, 8, "a")
	bob := stampTableAt(t, stampBeta, seven)
	two := told(stampAlpha, 5, 40, tells(eight, eight))
	two.Members[stampAlpha].Instr["other.example."] = tells(seven, seven)
	bob.note(two, stampAlpha, "DNS")
	// alice restarted: its first stamp, at sequence 1, tells one zone
	bob.note(told(stampAlpha, 6, 1, tells(seven, seven)), stampAlpha, "API")
	m := bob.heard(stampAlpha)
	if m.Epoch != 6 || m.Instr[stampZone].Active != 7 || len(m.Instr) != 1 || m.Mechanism != "API" || m.Enveloped {
		t.Errorf("after a new epoch: %+v", m)
	}
}

// The epoch rises at every start, whatever the clock does, and starts at the clock after a wipe.
func TestTheEpochIsACounterThatSurvivesARestart(t *testing.T) {
	path, hdb := storeDB(t)
	at := time.Unix(1_000_000, 0)
	first, err := loadStore(t, hdb).RaiseEpoch(at)
	if err != nil || first != 1_000_000_000 {
		t.Fatalf("the first epoch: %d %v, want the clock's milliseconds", first, err)
	}
	// a restart within the millisecond, then one whose clock ran backwards
	for i, now := range []time.Time{at, at.Add(-time.Hour)} {
		e, err := loadStore(t, openStoreDB(t, path)).RaiseEpoch(now)
		if err != nil || e != first+uint64(i)+1 {
			t.Errorf("restart %d: epoch %d %v, want %d", i+1, e, err, first+uint64(i)+1)
		}
	}
	// a wiped database starts at the clock, above what its peers hold, even
	// a second after those restarts
	_, wiped := storeDB(t)
	if e, err := loadStore(t, wiped).RaiseEpoch(at.Add(time.Second)); err != nil || e <= first+2 {
		t.Errorf("after a wipe: epoch %d %v", e, err)
	}
}

// A voting member's other digest for this agent's serial is an owner error, ended by a higher serial.
func TestAVotingPeersOtherDigestAtTheSameSerialIsAnOwnerError(t *testing.T) {
	sevenA, sevenB := stampAt(t, 7, "a"), stampAt(t, 7, "b")
	bob := stampTableAt(t, stampBeta, sevenA)
	bob.note(told(stampAlpha, 1, 1, tells(sevenB, sevenB)), stampAlpha, "DNS")
	st := status(t, bob.store, stampZone)
	want := fmt.Sprintf("serial 7 told with two digests (%s)", strings.Join(slices.Sorted(slices.Values([]string{sevenA.Digest(), sevenB.Digest()})), ", "))
	if st.Phase != PhaseOwnerError || st.OwnerError != want {
		t.Fatalf("phase %s, owner error %q; want %q", st.Phase, st.OwnerError, want)
	}
	// it ends at a higher serial only
	noteKnown(t, bob.store, stampZone, stampAt(t, 8, "a"))
	if st := status(t, bob.store, stampZone); st.OwnerError != "" {
		t.Errorf("after serial 8: %q", st.OwnerError)
	}
	// alice still tells 7 with its digest: below the highest held, passed
	bob.note(told(stampAlpha, 1, 2, tells(sevenB, sevenB)), stampAlpha, "DNS")
	if st := status(t, bob.store, stampZone); st.OwnerError != "" {
		t.Errorf("a conflict below the highest held was marked again: %q", st.OwnerError)
	}
}

// Two voting members that tell one serial with two digests, a serial this
// agent does not hold yet, are an owner error here too.
func TestTwoVotingPeersTellingOneSerialWithTwoDigestsIsAnOwnerError(t *testing.T) {
	delta := stampTableAt(t, stampDelta, stampAt(t, 7, "a"))
	eightA, eightB := stampAt(t, 8, "a"), stampAt(t, 8, "b")
	delta.note(told(stampAlpha, 1, 1, tells(eightA, eightA)), stampAlpha, "DNS")
	if st := status(t, delta.store, stampZone); st.OwnerError != "" {
		t.Fatalf("one member's newer serial: %q", st.OwnerError)
	}
	delta.note(told(stampBeta, 1, 1, tells(eightB, eightB)), stampBeta, "DNS")
	if st := status(t, delta.store, stampZone); st.Phase != PhaseOwnerError || !strings.HasPrefix(st.OwnerError, "serial 8 told with two digests") {
		t.Errorf("phase %s, owner error %q", st.Phase, st.OwnerError)
	}
}

// An auditor's other digest is shown, and holds nothing.
func TestADigestConflictFromAMemberThatDoesNotVoteHoldsNothing(t *testing.T) {
	sevenA, sevenB := stampAt(t, 7, "a"), stampAt(t, 7, "b")
	bob := stampTableAt(t, stampBeta, sevenA)
	bob.note(told(stampDelta, 1, 1, tells(sevenB, sevenB)), stampDelta, "DNS")
	if st := status(t, bob.store, stampZone); st.Phase != PhaseSteady || st.OwnerError != "" {
		t.Errorf("an auditor's other digest held the zone: phase %s, %q", st.Phase, st.OwnerError)
	}
	row := rowFor(t, bob.members(stampZone), stampDelta)
	if row.OtherDigest == nil || *row.OtherDigest != 7 {
		t.Errorf("the auditor's other digest is not shown: %+v", row)
	}
}

// The stamp tells the judge's refusal of the newest serial, and the serial agreed on.
func TestTheStampCarriesARefusal(t *testing.T) {
	seven := stampAt(t, 7, "a")
	st := stampTableAt(t, stampAlpha, seven)
	enforced(t, st.store, stampZone)
	// a server role for zulu, which has no record
	eight := jAt(t, 8, `servers="alpha,beta,zulu" signers="alpha" auditors="delta" suffix="a"`, stampRecords...)
	noteKnown(t, st.store, stampZone, eight)
	got := st.entryFor(stampBeta).Members[stampAlpha].Instr[stampZone]
	if got.Refused != RefusedRoleWithoutRecord || got.Newest != 8 || got.AgreeingDigest != "" {
		t.Errorf("the stamp of a refused newest serial: %+v", got)
	}
	nine := stampAt(t, 9, "z")
	noteKnown(t, st.store, stampZone, nine)
	got = st.entryFor(stampBeta).Members[stampAlpha].Instr[stampZone]
	if got.Agreeing != 9 || got.AgreeingDigest != nine.Digest() || got.Refused != "" {
		t.Errorf("the stamp with an accepted newest serial: %+v", got)
	}
}

// The status marks the member behind the others.
func TestTheStatusSaysWhichPeerLags(t *testing.T) {
	seven, eight := stampAt(t, 7, "a"), stampAt(t, 8, "a")
	alpha := stampTableAt(t, stampAlpha, eight)
	alpha.note(told(stampBeta, 1, 1, tells(seven, seven)), stampBeta, "DNS")
	alpha.note(told(stampDelta, 1, 1, tells(eight, eight)), stampDelta, "API")
	rows := alpha.members(stampZone)
	if len(rows) != 3 || !rows[0].Self || rows[0].Identity != stampAlpha {
		t.Fatalf("rows: %+v", rows)
	}
	if !rowFor(t, rows, stampBeta).Lags {
		t.Error("beta, at 7, does not lag")
	}
	if rowFor(t, rows, stampAlpha).Lags || rowFor(t, rows, stampDelta).Lags {
		t.Error("a member at 8 lags")
	}
}

// The status names a member whose newest serial no other member holds.
func TestAMemberTellingASerialNobodyHoldsIsNamed(t *testing.T) {
	seven, eight := stampAt(t, 7, "a"), stampAt(t, 8, "a")
	alpha := stampTableAt(t, stampAlpha, seven)
	alpha.note(told(stampBeta, 1, 1, tells(seven, eight)), stampBeta, "DNS")
	alpha.note(told(stampDelta, 1, 1, tells(seven, seven)), stampDelta, "DNS")
	rows := alpha.members(stampZone)
	if r := rowFor(t, rows, stampBeta); !r.Alone || r.Lags {
		t.Errorf("beta tells 8, which nobody else holds: %+v", r)
	}
	if r := rowFor(t, rows, stampDelta); r.Alone || !r.Lags {
		t.Errorf("delta: %+v", r)
	}
}

// A newer serial told is fetched at once, then once a minute while behind.
func TestHearingANewerSerialFetchesOncePerSerialAndMinute(t *testing.T) {
	seven, eight, nine := stampAt(t, 7, "a"), stampAt(t, 8, "a"), stampAt(t, 9, "a")
	bob := stampTableAt(t, stampBeta, seven)
	var fetched []string
	bob.fetch = func(zone string) (string, bool) {
		fetched = append(fetched, zone)
		return zone, true
	}
	seq := uint64(0)
	hear := func(from string, in *Instructions) {
		seq++
		bob.note(told(from, 1, seq, tells(seven, in)), from, "DNS")
	}
	hear(stampAlpha, seven)
	if len(fetched) != 0 {
		t.Fatalf("a serial this agent holds was fetched: %v", fetched)
	}
	hear(stampAlpha, eight)
	hear(stampAlpha, eight)
	hear(stampDelta, eight)
	if !slices.Equal(fetched, []string{stampZone}) {
		t.Fatalf("serial 8 told three times: fetched %v, want once", fetched)
	}
	hear(stampAlpha, nine)
	if len(fetched) != 2 {
		t.Fatalf("a higher serial within the minute: fetched %d times, want 2", len(fetched))
	}
	// a minute on, still behind: fetched again
	bob.mu.Lock()
	f := bob.fetched[stampZone]
	f.at = f.at.Add(-fetchInterval)
	bob.fetched[stampZone] = f
	bob.mu.Unlock()
	hear(stampAlpha, nine)
	if len(fetched) != 3 {
		t.Errorf("a minute later, still behind: fetched %d times, want 3", len(fetched))
	}
	// caught up: no more
	noteKnown(t, bob.store, stampZone, nine)
	bob.mu.Lock()
	f = bob.fetched[stampZone]
	f.at = f.at.Add(-fetchInterval)
	bob.fetched[stampZone] = f
	bob.mu.Unlock()
	hear(stampAlpha, nine)
	if len(fetched) != 3 {
		t.Errorf("caught up: fetched %d times, want 3", len(fetched))
	}
}

// A refresh the full queue dropped, or one for a zone that is not here yet,
// is asked again at the next telling, not a minute later; and a zone this
// agent holds no active serial for is fetched too (design 3.4).
func TestAFetchTheQueueDroppedIsAskedAgain(t *testing.T) {
	seven, eight := stampAt(t, 7, "a"), stampAt(t, 8, "a")
	bob := stampTableAt(t, stampBeta, seven)
	full := true
	asked := 0
	bob.fetch = func(zone string) (string, bool) {
		asked++
		return zone, !full
	}
	bob.note(told(stampAlpha, 1, 1, tells(seven, eight)), stampAlpha, "DNS")
	full = false
	bob.note(told(stampAlpha, 1, 2, tells(seven, eight)), stampAlpha, "DNS")
	bob.note(told(stampAlpha, 1, 3, tells(seven, eight)), stampAlpha, "DNS")
	if asked != 2 {
		t.Errorf("asked %d times, want 2: once dropped, once queued, then paced", asked)
	}

	// a zone that is not here yet is asked for again at the next telling,
	// and fetched once it is
	later := stampTableAt(t, stampBeta, seven)
	here := false
	var fetchedLater []string
	later.fetch = func(zone string) (string, bool) {
		fetchedLater = append(fetchedLater, zone)
		if !here {
			return "", false
		}
		return zone, true
	}
	later.note(told(stampAlpha, 1, 1, tells(seven, eight)), stampAlpha, "DNS")
	here = true
	later.note(told(stampAlpha, 1, 2, tells(seven, eight)), stampAlpha, "DNS")
	later.note(told(stampAlpha, 1, 3, tells(seven, eight)), stampAlpha, "DNS")
	if len(fetchedLater) != 2 {
		t.Errorf("a zone not here yet: asked %d times, want 2: once not here, once queued, then paced", len(fetchedLater))
	}

	// a store that holds nothing for the zone: a newcomer whose copy has no
	// reading of the instructions yet
	none := newStampTable(stampBeta, newStore(t), 1, true, nil)
	var names []string
	none.fetch = func(zone string) (string, bool) {
		names = append(names, zone)
		return zone, true
	}
	none.note(told(stampAlpha, 1, 1, tells(eight, eight)), stampAlpha, "DNS")
	if !slices.Equal(names, []string{stampZone}) {
		t.Errorf("a zone with no active serial here: fetched %v", names)
	}
}

// One member telling one serial with two digests is no conflict between
// members: rule 2 asks for two.
func TestOneMemberTellingOneSerialWithTwoDigestsIsNoOwnerError(t *testing.T) {
	seven, eightA, eightB := stampAt(t, 7, "a"), stampAt(t, 8, "a"), stampAt(t, 8, "b")
	bob := stampTableAt(t, stampBeta, seven)
	bob.note(told(stampAlpha, 1, 1, tells(eightA, eightB)), stampAlpha, "DNS")
	if st := status(t, bob.store, stampZone); st.OwnerError != "" {
		t.Errorf("one member's two digests: %q", st.OwnerError)
	}
}

// An agent that does not vote compares its active copy (rule 2), and is not
// named among the voting members of the conflict.
func TestAnAuditorIsNotNamedAmongTheVotingMembers(t *testing.T) {
	sevenA, sevenB := stampAt(t, 7, "a"), stampAt(t, 7, "b")
	delta := stampTableAt(t, stampDelta, sevenA)
	delta.note(told(stampAlpha, 1, 1, tells(sevenB, sevenB)), stampAlpha, "DNS")
	if st := status(t, delta.store, stampZone); st.Phase != PhaseOwnerError {
		t.Fatalf("a voting member's other digest for the auditor's active serial: phase %s", st.Phase)
	}
	_, conflicts, _ := delta.toldConflicts(stampZone)
	if len(conflicts) != 1 || !slices.Equal(conflicts[0].members, []string{stampAlpha}) {
		t.Errorf("the conflicts: %+v, want alpha named alone", conflicts)
	}
}

// The stamp row tells whether payload encryption is on.
func TestTheStampTellsPayloadEncryption(t *testing.T) {
	seven := stampAt(t, 7, "a")
	off := newStampTable(stampAlpha, stampTableAt(t, stampAlpha, seven).store, 1, false, nil)
	if off.entryFor(stampBeta).Members[stampAlpha].Crypto {
		t.Error("an agent with payload encryption off tells it on")
	}
	bob := stampTableAt(t, stampBeta, seven)
	tellEveryZoneOnce(off, stampBeta)
	bob.note(off.entryFor(stampBeta), stampAlpha, "DNS")
	if r := rowFor(t, bob.members(stampZone), stampAlpha); r.Crypto {
		t.Errorf("alice's row: %+v", r)
	}
	if r := rowFor(t, bob.members(stampZone), stampBeta); !r.Crypto {
		t.Errorf("bob's own row: %+v", r)
	}
}

// The stamp row carries the provider's own nameserver names.
func TestTheStampRowCarriesTheProvidersNameservers(t *testing.T) {
	seven := stampAt(t, 7, "a")
	row := stampTableAt(t, stampAlpha, seven).entryFor(stampBeta).Members[stampAlpha]
	if !slices.Equal(row.Nameservers, []string{"ns1." + stampAlpha}) {
		t.Errorf("nameservers: %v", row.Nameservers)
	}
}

// rolloverUnderWay over each key state and each flag.
func TestTheRolloverPredicateCoversEveryPhase(t *testing.T) {
	yes, no := true, false
	key := func(state string, flags uint16, ds *bool) []tdns.KeyInventoryItem {
		return []tdns.KeyInventoryItem{{KeyTag: 1, State: state, Flags: flags, DS: ds}}
	}
	for _, tc := range []struct {
		what  string
		keys  []tdns.KeyInventoryItem
		flags rolloverFlags
		want  bool
	}{
		{"steady: active and standby", append(key(KeyStateActive, 257, &yes), key(KeyStateStandby, 256, nil)...), rolloverFlags{}, false},
		{"created", key(KeyStateCreated, 256, nil), rolloverFlags{}, false},
		{"mpdist", key(KeyStateMpdist, 256, nil), rolloverFlags{}, true},
		{"published", key(KeyStatePublished, 257, &no), rolloverFlags{}, true},
		{"published, only adding a standby key", key(KeyStatePublished, 256, &no), rolloverFlags{Additions: map[uint16]bool{1: true}}, false},
		{"published, another key the addition", key(KeyStatePublished, 256, &no), rolloverFlags{Additions: map[uint16]bool{2: true}}, true},
		{"mpdist, named an addition", key(KeyStateMpdist, 256, nil), rolloverFlags{Additions: map[uint16]bool{1: true}}, true},
		{"retired", key(KeyStateRetired, 257, &yes), rolloverFlags{}, true},
		{"mpremove", key(KeyStateMpremove, 256, nil), rolloverFlags{}, true},
		{"removed", key(KeyStateRemoved, 256, nil), rolloverFlags{}, false},
		{"a foreign key", key(KeyStateForeign, 257, nil), rolloverFlags{}, false},
		{"an active KSK whose DS withdrawal started", key(KeyStateActive, 257, &no), rolloverFlags{}, true},
		{"an active KSK with no ds column", key(KeyStateActive, 257, nil), rolloverFlags{}, false},
		{"an active ZSK", key(KeyStateActive, 256, &no), rolloverFlags{}, false},
		{"a requested rollover", nil, rolloverFlags{Requested: true}, true},
		{"an algorithm rollover", nil, rolloverFlags{AlgRoll: true}, true},
		{"a DNSKEY distribution pending", nil, rolloverFlags{PropagationPending: true}, true},
	} {
		if got := rolloverUnderWay(tc.keys, tc.flags); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.what, got, tc.want)
		}
	}
}

// The agent's rollover flag follows what its signer's last inventory says,
// the signer judging on its own state (plan S11), and its pending
// distributions.
func TestTheRolloverFlagFollowsTheInventory(t *testing.T) {
	tm := &MPTransportBridge{pendingDnskeyPropagations: map[string]*PendingDnskeyPropagation{}}
	zd := &tdns.ZoneData{ZoneName: "rollover.stamp.example."}
	tdns.Zones.Set(zd.ZoneName, zd)
	t.Cleanup(func() {
		tdns.Zones.Remove(zd.ZoneName)
		Zones.Invalidate(zd.ZoneName)
	})
	mpzd, _ := Zones.Get(zd.ZoneName)
	if tm.rolloverAt(zd.ZoneName) {
		t.Fatal("a rollover with no inventory")
	}
	mpzd.SetLastKeyInventory(&KeyInventorySnapshot{Inventory: []KeyInventoryItem{{KeyTag: 1, State: KeyStateActive, Flags: 257}, {KeyTag: 2, State: KeyStatePublished, Flags: 256}}, Rollover: true})
	if !tm.rolloverAt(zd.ZoneName) {
		t.Error("no rollover where the signer says one is under way")
	}
	mpzd.SetLastKeyInventory(&KeyInventorySnapshot{Inventory: []KeyInventoryItem{{KeyTag: 1, State: KeyStateActive, Flags: 257}, {KeyTag: 2, State: KeyStatePublished, Flags: 256}}})
	if tm.rolloverAt(zd.ZoneName) {
		t.Error("a rollover where the signer says none is under way")
	}
	tm.pendingDnskeyPropagations["d1"] = &PendingDnskeyPropagation{Zone: "Rollover.Stamp.Example."}
	if !tm.rolloverAt(zd.ZoneName) {
		t.Error("no rollover with a DNSKEY distribution pending")
	}
}

// The stamp names whom a rollover under way waits on: the other signers
// whose "applied" the keys in flight miss, by the signer's inventory (plan
// S11), in a beat and in a message (S5b), whose stamp replaces the beat's.
// A provider with no rollover under way names nobody.
func TestTheStampNamesWhomTheRolloverWaitsOn(t *testing.T) {
	st := stampTableAt(t, stampAlpha, stampAt(t, 7, "a"))
	rollover := false
	st.rollover = func(string) bool { return rollover }
	st.waitsOn = func(string) []string { return []string{"p2", "p3"} }
	told := func() InstrStamp {
		t.Helper()
		e := st.entryFor(stampBeta)
		if e == nil {
			t.Fatal("no stamp entry for beta")
		}
		return e.Members[stampAlpha].Instr[stampZone]
	}
	if got := told(); got.Rollover || got.WaitsOn != nil {
		t.Errorf("no rollover under way, and the stamp tells %v waiting on %v", got.Rollover, got.WaitsOn)
	}
	rollover = true
	if got := told(); !got.Rollover || !slices.Equal(got.WaitsOn, []string{"p2", "p3"}) {
		t.Errorf("a rollover under way: the stamp tells %v waiting on %v, want p2 and p3", got.Rollover, got.WaitsOn)
	}
	if ms := st.messageStamp(stampZone); ms == nil || !ms.Rollover || !slices.Equal(ms.WaitsOn, []string{"p2", "p3"}) {
		t.Errorf("a rollover under way: a message's stamp tells %+v, want it waiting on p2 and p3", ms)
	}

	zd := &tdns.ZoneData{ZoneName: "waits.stamp.example."}
	tdns.Zones.Set(zd.ZoneName, zd)
	t.Cleanup(func() {
		tdns.Zones.Remove(zd.ZoneName)
		Zones.Invalidate(zd.ZoneName)
	})
	mpzd, _ := Zones.Get(zd.ZoneName)
	mpzd.SetLastKeyInventory(&KeyInventorySnapshot{Rollover: true, WaitsOn: map[uint16][]string{1: {"p3"}, 2: {"p2", "p3"}}})
	if got := waitsOnAt(zd.ZoneName); !slices.Equal(got, []string{"p2", "p3"}) {
		t.Errorf("the inventory's keys wait on %v, want p2 and p3", got)
	}
}

// The stamp entry on the wire. The goldens of the groups' gossip are
// unchanged: the new fields are omitted from a group's rows.
func TestGoldenGossipWithStamps(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	gossip := []GossipMessage{
		{GroupHash: "0123456789abcdef", Members: map[string]*MemberState{
			stampAlpha: {Identity: stampAlpha, PeerStates: map[string]string{stampBeta: "OPERATIONAL"}, Zones: []string{stampZone}, Timestamp: at}}},
		{GroupHash: stampGroupHash, Members: map[string]*MemberState{
			stampAlpha: {Identity: stampAlpha, Timestamp: at, Epoch: 1767323045, Seq: 42, Crypto: true,
				Nameservers: []string{"ns1.alpha.example."},
				Instr: map[string]InstrStamp{stampZone: {
					Active: 41, ActiveDigest: "5f3a19c2e07b4d11", Newest: 42, NewestDigest: "9c01aa47b2e3f650",
					Agreeing: 42, AgreeingDigest: "9c01aa47b2e3f650", Known: true, Rollover: true,
					Thaw: &Thaw{From: SerialDigest{Serial: 40, Digest: "0aa1"}, To: SerialDigest{Serial: 41, Digest: "5f3a19c2e07b4d11"}}}}}}},
	}
	got, err := json.MarshalIndent(gossip, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	path := filepath.Join("testdata", "golden-wire", "gossip-with-stamps.json")
	if *updateGolden {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing golden file (run `go test -run TestGoldenGossipWithStamps -update`): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("WIRE DRIFT in the stamp entry:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

// The rows of a beat's answer are taken, and no election record or term
// with them (membership decision 35); its stamp entry is not merged either.
func TestGossipRowsInABeatAnswerTakeNoElection(t *testing.T) {
	gst := NewGossipStateTable(stampBeta)
	called := false
	gst.SetOnElectionUpdate(func(string, GroupElectionState) { called = true })
	group := &ProviderGroup{GroupHash: "0123456789abcdef", Members: []string{stampAlpha, stampBeta}, VotingMembers: []string{stampAlpha, stampBeta}}
	gst.MergeGossip(&GossipMessage{GroupHash: group.GroupHash, Members: map[string]*MemberState{
		stampAlpha: {Identity: stampAlpha, Timestamp: time.Now()}},
		Election: GroupElectionState{Leader: stampAlpha, Term: 9}}, stampAlpha, group, true)
	if rowOf(gst, group.GroupHash, stampAlpha) == nil {
		t.Error("the answer's row was not taken")
	}
	if electionOf(gst, group.GroupHash) != nil || called {
		t.Error("the answer's election record was taken")
	}
}

// A member's telling fetches only a zone tdns holds, multi-provider and with
// its type set: not one that left the configuration, whose wrapper Zones
// keeps, nor one the refresh engine would make a zone of type 0 of.
func TestAFetchAsksOnlyForAZoneTdnsHolds(t *testing.T) {
	const zone = "fetched.stamp.example."
	conf := &Config{Config: &tdns.Config{}}
	conf.Config.Internal.RefreshZoneCh = make(chan tdns.ZoneRefresher, 4)
	set := func(typ tdns.ZoneType, mp bool) {
		tdns.Zones.Set(zone, &tdns.ZoneData{ZoneName: zone, ZoneType: typ,
			Options: map[tdns.ZoneOption]bool{tdns.OptMultiProvider: mp}})
	}
	t.Cleanup(func() {
		tdns.Zones.Remove(zone)
		Zones.Invalidate(zone)
	})

	set(tdns.Primary, true)
	if name, queued := conf.fetchZone("FETCHED.stamp.example."); !queued || name != zone {
		t.Fatalf("a zone tdns holds: fetchZone = %q, %v, want %q, queued", name, queued, zone)
	}
	<-conf.Config.Internal.RefreshZoneCh

	if _, ok := Zones.Get(zone); !ok {
		t.Fatal("the zone's wrapper is not kept")
	}
	tdns.Zones.Remove(zone) // as a reload takes it out: the wrapper Zones keeps stays
	for _, c := range []struct {
		what string
		set  func()
	}{
		{"a zone that left the configuration", func() {}},
		{"a zone with no type", func() { set(0, true) }},
		{"a zone that is not multi-provider", func() { set(tdns.Secondary, false) }},
	} {
		c.set()
		if name, queued := conf.fetchZone(zone); queued || name != "" {
			t.Errorf("%s: fetchZone = %q, %v, want nothing fetched", c.what, name, queued)
		}
	}
	if n := len(conf.Config.Internal.RefreshZoneCh); n != 0 {
		t.Errorf("%d refreshes queued, want none", n)
	}
}

// A serial told that refreshes do not bring is warned of once, past
// copyStuckAfter, and not while a newer serial only moves what is told; caught
// up, the count starts over.
func TestACopyThatDoesNotMoveIsWarnedOfOnce(t *testing.T) {
	seven, eight, nine, ten := stampAt(t, 7, "a"), stampAt(t, 8, "a"), stampAt(t, 9, "a"), stampAt(t, 10, "a")
	bob := stampTableAt(t, stampBeta, seven)
	bob.fetch = func(zone string) (string, bool) { return zone, true }
	var warned []uint32
	bob.copyStuck = func(_ string, told uint32, member string) {
		warned = append(warned, told)
		if member != stampAlpha {
			t.Errorf("the member: %s", member)
		}
	}
	seq := uint64(0)
	hear := func(in *Instructions) {
		seq++
		bob.note(told(stampAlpha, 1, seq, tells(seven, in)), stampAlpha, "DNS")
	}
	aged := func(d time.Duration) {
		bob.mu.Lock()
		defer bob.mu.Unlock()
		f := bob.fetched[canonicalName(stampZone)]
		f.since, f.at = f.since.Add(-d), f.at.Add(-d)
		bob.fetched[canonicalName(stampZone)] = f
	}
	hear(eight)
	aged(copyStuckAfter - time.Minute)
	hear(eight)
	if len(warned) != 0 {
		t.Fatalf("warned within copyStuckAfter: %v", warned)
	}
	aged(2 * time.Minute)
	hear(eight)
	if !slices.Equal(warned, []uint32{8}) {
		t.Fatalf("past copyStuckAfter: warned %v", warned)
	}
	aged(time.Hour)
	hear(nine)
	hear(nine)
	if len(warned) != 1 {
		t.Errorf("warned again: %v", warned)
	}

	// the agent holds what it was told, and is later told more
	bob.store.Note(stampZone, nine, nil)
	hear(ten)
	if len(warned) != 1 {
		t.Errorf("caught up, the wait did not start over: %v", warned)
	}
	aged(copyStuckAfter + time.Minute)
	hear(ten)
	if !slices.Equal(warned, []uint32{8, 10}) {
		t.Errorf("stuck again: warned %v", warned)
	}
}

// A lower serial told after a higher one does not start the count over once
// the copy holds it: the higher one has still not come (CodeRabbit on #373).
func TestALowerSerialToldDoesNotStartTheCountOver(t *testing.T) {
	seven, eight, ten := stampAt(t, 7, "a"), stampAt(t, 8, "a"), stampAt(t, 10, "a")
	bob := stampTableAt(t, stampBeta, seven)
	bob.fetch = func(zone string) (string, bool) { return zone, true }
	var warned []uint32
	bob.copyStuck = func(_ string, told uint32, _ string) { warned = append(warned, told) }
	seq := uint64(0)
	hear := func(from string, in *Instructions) {
		seq++
		bob.note(told(from, 1, seq, tells(seven, in)), from, "DNS")
	}
	aged := func(d time.Duration) {
		bob.mu.Lock()
		defer bob.mu.Unlock()
		f := bob.fetched[canonicalName(stampZone)]
		f.since, f.at = f.since.Add(-d), f.at.Add(-d)
		bob.fetched[canonicalName(stampZone)] = f
	}
	hear(stampAlpha, ten)
	aged(copyStuckAfter - time.Minute)
	hear(stampDelta, eight)
	bob.store.Note(stampZone, eight, nil)
	aged(2 * time.Minute)
	hear(stampAlpha, ten)
	if !slices.Equal(warned, []uint32{10}) {
		t.Errorf("10 told for longer than copyStuckAfter, the copy at 8: warned %v, want 10", warned)
	}
}

// A lower serial told past copyStuckAfter warns of the higher one still owed,
// with the member that told it: the refresh may bring the lower one, and the
// warning would be said of nothing while the higher one stays out (CodeRabbit
// 4883293400 on #373).
func TestTheWarningNamesTheHighestSerialToldAndItsMember(t *testing.T) {
	seven, eight, ten := stampAt(t, 7, "a"), stampAt(t, 8, "a"), stampAt(t, 10, "a")
	bob := stampTableAt(t, stampBeta, seven)
	bob.fetch = func(zone string) (string, bool) { return zone, true }
	var warned []string
	bob.copyStuck = func(_ string, told uint32, member string) {
		warned = append(warned, fmt.Sprintf("%d %s", told, member))
	}
	seq := uint64(0)
	hear := func(from string, in *Instructions) {
		seq++
		bob.note(told(from, 1, seq, tells(seven, in)), from, "DNS")
	}
	hear(stampAlpha, ten)
	bob.mu.Lock()
	f := bob.fetched[canonicalName(stampZone)]
	f.since, f.at = f.since.Add(-copyStuckAfter-time.Minute), f.at.Add(-copyStuckAfter-time.Minute)
	bob.fetched[canonicalName(stampZone)] = f
	bob.mu.Unlock()
	hear(stampDelta, eight)
	if want := []string{fmt.Sprintf("10 %s", stampAlpha)}; !slices.Equal(warned, want) {
		t.Errorf("warned %v, want %v", warned, want)
	}
}

// soaServer answers for zone's SOA with serial; the address it listens on is
// what it returns.
func soaServer(t *testing.T, zone string, serial uint32) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	soa, err := dns.NewRR(fmt.Sprintf("%s 300 IN SOA ns. hostmaster. %d 1 1 1 1", zone, serial))
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Net: "udp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Answer = []dns.RR{soa}
		if err := w.WriteMsg(m); err != nil {
			t.Error(err)
		}
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// The warning reads the zone's upstreams under the zone's lock: the refresh asked
// with it may set them anew, as tdns does under that lock (setUpstreamsFor).
// Caught by the race detector (CodeRabbit 4883293409 on #373).
func TestTheWarningReadsTheUpstreamsUnderTheZonesLock(t *testing.T) {
	const zone = "locked.soa.example."
	zd := seedZoneWithHSYNC3(t, zone, roleA)
	tdns.Zones.Set(zone, zd)
	t.Cleanup(func() { tdns.Zones.Remove(zone) })
	upstreams := []tdns.PeerConf{{Addr: soaServer(t, zone, 427)}}
	zd.Lock()
	zd.Upstreams = upstreams
	zd.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			zd.Lock()
			zd.Upstreams = slices.Clone(upstreams)
			zd.Unlock()
		}
	}()
	warnCopyStuck(nil, zone, 425, stampAlpha)
	<-done
}

// The rig's RA1: the agent's copy came from another provider's chain, and its
// own chain's SOA is lower. The warning names both and what its operator does.
func TestTheWarningNamesACopyAboveItsUpstream(t *testing.T) {
	const zone = "stuck.soa.example."
	var logs bytes.Buffer
	prev := lgGossip
	lgGossip = slog.New(slog.NewTextHandler(&logs, nil))
	t.Cleanup(func() { lgGossip = prev })
	zd := seedZoneWithHSYNC3(t, zone, roleA)
	soa, err := zd.GetSOA()
	if err != nil {
		t.Fatal(err)
	}
	soa.Serial = 430
	tdns.Zones.Set(zone, zd)
	t.Cleanup(func() { tdns.Zones.Remove(zone) })

	lower := soaServer(t, zone, 427)
	zd.Upstreams = []tdns.PeerConf{{Addr: lower}}
	warnCopyStuck(nil, "STUCK.soa.example.", 425, stampAlpha)
	got := logs.String()
	for _, term := range []string{"refreshing the zone has not brought them", "a higher SOA than its upstream", "takes the zone out", "zone=STUCK.soa.example.", "told=425", "copy_soa=430", "upstream_soa=", lower + "=427"} {
		if !strings.Contains(got, term) {
			t.Errorf("no %q in %s", term, got)
		}
	}

	logs.Reset()
	zd.Upstreams = []tdns.PeerConf{{Addr: soaServer(t, zone, 431)}}
	warnCopyStuck(nil, zone, 425, stampAlpha)
	got = logs.String()
	if !strings.Contains(got, "refreshing the zone has not brought them") || strings.Contains(got, "a higher SOA") {
		t.Errorf("a copy below its upstream: %s", got)
	}

	// the advice takes every upstream that answers being below the copy, and with
	// one that does not answer it says to look at that one first
	for name, c := range map[string]struct {
		upstreams []string
		want      bool
		first     bool
	}{
		"one lower, one higher":      {[]string{lower, soaServer(t, zone, 431)}, false, false},
		"one higher, one lower":      {[]string{soaServer(t, zone, 431), lower}, false, false},
		"one lower, one at the copy": {[]string{lower, soaServer(t, zone, 430)}, false, false},
		"at the copy":                {[]string{soaServer(t, zone, 430)}, false, false},
		"two lower":                  {[]string{lower, soaServer(t, zone, 428)}, true, false},
		"one lower, one silent":      {[]string{lower, goneServer(t)}, true, true},
		"silent":                     {[]string{goneServer(t)}, false, false},
	} {
		logs.Reset()
		zd.Upstreams = nil
		for _, addr := range c.upstreams {
			zd.Upstreams = append(zd.Upstreams, tdns.PeerConf{Addr: addr})
		}
		warnCopyStuck(nil, zone, 425, stampAlpha)
		if got := strings.Contains(logs.String(), "a higher SOA"); got != c.want {
			t.Errorf("%s: names a higher SOA: %v, want %v: %s", name, got, c.want, logs.String())
		}
		if got := strings.Contains(logs.String(), "looks at those first"); got != c.first {
			t.Errorf("%s: says to look at an upstream that does not answer: %v, want %v: %s", name, got, c.first, logs.String())
		}
		if got := strings.Contains(logs.String(), "takes the zone out"); got != c.want {
			t.Errorf("%s: says to take the zone out: %v, want %v: %s", name, got, c.want, logs.String())
		}
	}

	// the refresh asked with the warning brought the serial told: nothing is
	// said; a serial still not brought is (CodeRabbit review 6280074628 on #373)
	store := newStore(t)
	noteKnown(t, store, zone, stampAt(t, 425, "a"))
	zd.Upstreams = []tdns.PeerConf{{Addr: lower}}
	logs.Reset()
	warnCopyStuck(store, zone, 425, stampAlpha)
	if got := logs.String(); strings.Contains(got, "has not brought them") {
		t.Errorf("warned of a serial the store holds: %s", got)
	}
	warnCopyStuck(store, zone, 426, stampAlpha)
	if got := logs.String(); !strings.Contains(got, "has not brought them") || !strings.Contains(got, "told=426") {
		t.Errorf("no warning of a serial the store lacks: %s", got)
	}
}
