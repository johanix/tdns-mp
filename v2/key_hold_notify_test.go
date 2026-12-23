/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdnsmp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// A NOTIFY while the zone's SIG(0) key holds the UPDATE (design 6, plan S14 item 14).

// offering stands in for the look at what the parent offers, from now on: a
// NOTIFY target (1), none (0), or an offer that cannot be read (-1).
func offering(conf *Config, port uint16) *atomic.Int32 {
	var mode atomic.Int32
	target := &tdns.DsyncTarget{Addresses: []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))}}
	conf.InternalMp.parentOffer = func(context.Context, *tdns.ZoneData) (parentOffer, error) {
		switch mode.Load() {
		case -1:
			return parentOffer{}, errors.New("no answer")
		case 1:
			return parentOffer{parent: "example.", usable: true, notify: target}, nil
		}
		return parentOffer{parent: "example.", usable: true, update: true}, nil
	}
	return &mode
}

// The sync the key holds is owed whatever the parent offers, and its UPDATE goes
// at the hold's end if the parent has not moved. A NOTIFY goes meanwhile, alone,
// to a parent that takes one (CodeRabbit 4830362998). With no target, or an offer not
// read, the sync is held. A parent not analysed is asked again, key or no key.
func TestTheUpdateTheKeyHoldsStaysOwedWhateverTheParentOffers(t *testing.T) {
	for _, mode := range []int32{1, 0, -1} {
		r := newKeyHoldRig(t, fmt.Sprintf("o%d.offers.example.", mode+1))
		offering(r.conf, r.parent.port).Store(mode)
		tdns.UpdateParentState(r.mpzd.KeyDB, string(r.zone), r.key.keyid, edns0.KeyStateRefused)
		got := r.explicit(t)
		if held := strings.Contains(got.Msg, "waits for the zone's SIG(0) key"); held != (mode != 1) || !r.keyOwed() {
			t.Fatalf("offer %d: held %v (%q), owed for the key %v", mode, held, got.Msg, r.keyOwed())
		}
		if mode == 1 {
			r.notified(t, "past the key's hold", dns.TypeCSYNC)
			r.parent.quiet(true)
			if got := r.explicit(t); !got.Error || r.keyOwed() || !r.owed() {
				t.Errorf("the parent not analysed: %q, owed for the key %v, owed %v; want owed plainly", got.ErrorMsg, r.keyOwed(), r.owed())
			}
			r.parent.quiet(false)
			r.explicit(t)
		}
		if n := r.parent.updatesSeen(); n != 0 {
			t.Errorf("offer %d: %d UPDATEs while the key holds them", mode, n)
		}
		trustKey(r.mpzd.KeyDB, string(r.zone), r.key.keyid)
		r.conf.releaseKeyHold(r.ctx, r.zone)
		waitUntil(t, fmt.Sprintf("offer %d: no UPDATE at the hold's end\n%s", mode, r.log), func() bool { return r.parent.updatesSeen() > 0 && !r.owed() })
	}
}

// newBothRig: the parent takes both, by tdns's own plan, UPDATE preferred, and
// refuses the zone's key.
func newBothRig(t *testing.T, zone string, delays ...time.Duration) (*holdRig, sig0Row) {
	h := newHoldRig(t, zone, "BOTH", true, delays...)
	cs, ps, prev := *tdns.ChildSyncConfig(), *tdns.ParentSyncConfig(), *tdns.ParentSyncConfig()
	t.Cleanup(func() { _ = tdns.SetDelegationSyncConfig(cs, prev) })
	ps.Schemes = []string{"update", "notify"}
	if err := tdns.SetDelegationSyncConfig(cs, ps); err != nil {
		t.Fatal(err)
	}
	k := testSig0Key(t, h.mpzd.KeyDB, h.mpzd.ZoneName)
	tdns.UpdateParentState(h.mpzd.KeyDB, h.mpzd.ZoneName, k.keyid, edns0.KeyStateRefused)
	return h, k
}

// owedForKey waits until the UPDATE is owed for the key.
func (h *holdRig) owedForKey(t *testing.T, what string) {
	t.Helper()
	waitUntil(t, what+": the UPDATE is not owed for the key\n"+h.log.String(), func() bool { return h.tr.owedForKey(ZoneName(h.mpzd.ZoneName)) })
}

// The NOTIFY goes alone once every provider has confirmed the CSYNC. If one never
// does, no NOTIFY leaves, and the UPDATE goes at the hold's end.
func TestAParentThatTakesBothIsToldThoughNoNotifyLeaves(t *testing.T) {
	awaitedEvery(t, time.Hour)
	for _, confirmed := range []bool{true, false} {
		h, k := newBothRig(t, fmt.Sprintf("both%v.refused.example.", confirmed), repeat(time.Hour, 4)...)
		z := h.mpzd.ZoneName
		h.parent.holdsNS("ns1."+z, h.oldNS)
		h.caughtUp()
		h.ask()
		info, _ := h.csync(t, "")
		if confirmed {
			h.confirms(rigCombiner, info.DistributionID, info.RR)
			h.confirms(h.peer.Identity, info.DistributionID, info.RR)
			h.notified(t, "the sync by NOTIFY, past the key's hold", dns.TypeCSYNC)
		}
		h.owedForKey(t, fmt.Sprintf("confirmed %v", confirmed))
		if n := h.parent.updatesSeen(); n != 0 {
			t.Errorf("confirmed %v: %d UPDATEs while the key holds them\n%s", confirmed, n, h.log)
		}
		trustKey(h.mpzd.KeyDB, z, k.keyid)
		h.conf.releaseKeyHold(h.ctx, ZoneName(z))
		waitUntil(t, fmt.Sprintf("confirmed %v: no UPDATE at the hold's end\n%s", confirmed, h.log), func() bool { return h.parent.updatesSeen() > 0 })
	}
}

// The mark for the key keeps an owed sync from being asked, so it goes when the
// sync is owed for another reason too: a NOTIFY that waits is dropped as the zone
// stops being caught up, and a change comes meanwhile. Caught up again, the
// NOTIFY goes though the key is still refused.
func TestANotifyOwedForTheCatchUpGoesWhileTheKeyIsRefused(t *testing.T) {
	for _, dropped := range []bool{true, false} {
		h, _ := newBothRig(t, fmt.Sprintf("dropped%v.refused.example.", dropped), repeat(time.Hour, 4)...)
		what := fmt.Sprintf("dropped %v", dropped)
		if dropped {
			h.propagation(300 * time.Millisecond)
		}
		h.caughtUp()
		h.parent.holdsDS()
		h.inventory(h.ksk)
		if dropped {
			h.logged(t, 1, logHeld)
		} else {
			h.notified(t, "the first change", dns.TypeCDS)
		}
		h.owedForKey(t, what)
		h.notCaughtUp()
		if dropped {
			h.logged(t, 1, `msg="the held NOTIFY is dropped: the zone is not caught up; the sync is owed"`)
		} else {
			h.ask()
			waitUntil(t, what+": the change is not held for the catch-up", func() bool { return h.owed() && !h.tr.owedForKey(ZoneName(h.mpzd.ZoneName)) })
		}
		h.caughtUp()
		h.askOwed()
		h.notified(t, what+": the sync owed for the catch-up", dns.TypeCDS)
		h.owedForKey(t, what+", after the NOTIFY")
		if n := h.parent.updatesSeen(); n != 0 {
			t.Errorf("%s: %d UPDATEs while the key holds them", what, n)
		}
	}
}

// The key's mark and the freeze's keep an owed sync from being asked. Each other
// reason to owe it takes both off, and so does the end of either hold: the sync
// is asked, and marked again by what still holds it.
func TestASyncOwedForAnotherReasonDoesNotWaitForTheKey(t *testing.T) {
	const zone = ZoneName("reasons.example.")
	for reason, owe := range map[string]func(tr *catchUpTracker){
		"the catch-up, at the gate":    func(tr *catchUpTracker) { tr.holdUnlessCaughtUp(zone) },
		"the catch-up, at the NOTIFY":  func(tr *catchUpTracker) { tr.owe(zone) },
		"a full queue":                 func(tr *catchUpTracker) { tr.oweForRoom(zone) },
		"a parent that cannot be read": func(tr *catchUpTracker) { tr.oweAfterFailedAnalysis(zone, errors.New("no answer")) },
		"the freeze, ended":            func(tr *catchUpTracker) { tr.releaseFreezeOwed(zone) },
		"the key's hold, ended":        func(tr *catchUpTracker) { tr.releaseKeyOwed(zone) },
	} {
		tr := newCatchUpTracker(roleA, nil, time.Hour)
		tr.oweForKey(zone)
		tr.oweForFreeze(zone)
		owe(tr)
		for _, after := range []string{"", ", then a late mark of the freeze"} {
			if owed, _ := tr.owedState(zone); !owed || tr.owedForKey(zone) || tr.freezeOwed(zone) {
				t.Errorf("%s%s: owed %v, for the key %v, for the freeze %v; want owed alone", reason, after, owed, tr.owedForKey(zone), tr.freezeOwed(zone))
			}
			tr.oweForFreeze(zone) // a NOTIFY that waited leaves only now
		}
	}
}

// A frozen zone with a DS sync under way, whose NS set differs too: the
// NOTIFY(CDS) goes, also with a CSYNC from before the freeze that nobody has
// confirmed. The NOTIFY(CSYNC) is dropped, and the sync is owed for the key and
// for the freeze. The UPDATE goes at the end of the key's hold, for the transition
// may wait for that DS.
func TestTheUpdateGoesAtTheHoldsEndInAFrozenZone(t *testing.T) {
	h, k := newBothRig(t, "frozen.refused.example.", repeat(time.Hour, 4)...)
	z := h.mpzd.ZoneName
	h.caughtUp()
	h.inventory(h.ksk)
	h.owedForKey(t, "in step")
	h.parent.holdsNS("ns1."+z, h.oldNS)
	h.ask()
	h.logged(t, 1, `msg="a NOTIFY to the parent waits for the providers' confirmations of the zone's CSYNC"`)
	freezeServed(t, h.conf, h.mpzd)
	h.parent.holdsDS()
	h.ask()
	h.notified(t, "the DS, past the key's hold and the freeze", dns.TypeCDS)
	waitUntil(t, "the NOTIFY(CSYNC) is not owed for the freeze", func() bool { return h.tr.freezeOwed(ZoneName(z)) })
	h.owedForKey(t, "frozen")
	if n := h.parent.updatesSeen(); n != 0 {
		t.Errorf("%d UPDATEs while the key holds them", n)
	}
	trustKey(h.mpzd.KeyDB, z, k.keyid)
	h.conf.releaseKeyHold(h.ctx, ZoneName(z))
	waitUntil(t, "no UPDATE at the hold's end\n"+h.log.String(), func() bool { return h.parent.updatesSeen() > 0 })
}

// The same with a propagation wait: the hold that awaited the CSYNC becomes one
// with an end, though the difference is the same (CodeRabbit 5031488009).
func TestAHoldThatAwaitedACsyncEndsInAFreeze(t *testing.T) {
	h, _ := newBothRig(t, "wait.refused.example.", repeat(time.Hour, 4)...)
	h.propagation(300 * time.Millisecond)
	h.caughtUp()
	h.inventory(h.ksk)
	h.owedForKey(t, "in step")
	h.parent.holdsDS()
	h.parent.holdsNS("ns1."+h.mpzd.ZoneName, h.oldNS)
	h.ask()
	h.logged(t, 1, `msg="a NOTIFY to the parent waits for the providers' confirmations of the zone's CSYNC"`)
	freezeServed(t, h.conf, h.mpzd)
	h.ask()
	h.notified(t, "the DS, after the wait", dns.TypeCDS)
}

// A sync that passes the gate is owed before the parent is compared: a DS query
// that gets no answer reads as in step (tdns), and the change must not be
// forgotten.
func TestASyncIsOwedForTheKeyThoughTheParentReadsAsInStep(t *testing.T) {
	h, k := newBothRig(t, "instep.refused.example.", repeat(time.Hour, 4)...)
	z := h.mpzd.ZoneName
	h.caughtUp()
	h.parent.holdsDS(h.ds)
	h.inventory(h.ksk)
	h.owedForKey(t, "in step")
	h.parent.holdsDS()
	trustKey(h.mpzd.KeyDB, z, k.keyid)
	h.conf.releaseKeyHold(h.ctx, ZoneName(z))
	waitUntil(t, "no UPDATE at the hold's end\n"+h.log.String(), func() bool { return h.parent.updatesSeen() > 0 })
}

// The send reads the key's hold again, and the several KEYs' trust: a poll
// begun after the gate, an active key the parent does not trust, an inquiry
// that fails. With a NOTIFY target the NOTIFY goes; without, nothing. No
// UPDATE is signed, and nothing counts as a failed sync.
func TestTheSendReadsTheKeysHoldAgain(t *testing.T) {
	send := func(conf *Config, ctx context.Context, zd *tdns.ZoneData) (string, error) {
		msg, _, _, err := conf.sendDelegationSync(ctx, zd.KeyDB, make(chan tdns.NotifyRequest, 8),
			tdns.DelegationSyncRequest{ZoneName: zd.ZoneName, ZoneData: zd}, tdns.DelegationSyncStatus{ZoneName: zd.ZoneName}, conf.Config.Internal.ImrEngine)
		return msg, err
	}
	check := func(what string, target bool, msg string, err error, updates int) {
		t.Helper()
		var owed syncOwedForKey
		if updates != 0 || target != (err == nil && strings.Contains(msg, "ViaNotify")) || !target && (!errors.As(err, &owed) || !strings.Contains(err.Error(), "no UPDATE is sent")) {
			t.Errorf("%s, target %v: %d UPDATEs, %q, %v", what, target, updates, msg, err)
		}
	}
	for _, target := range []bool{true, false} {
		r := newKeyHoldRig(t, fmt.Sprintf("poll%v.send.example.", target))
		offering(r.conf, r.parent.port).Store(map[bool]int32{true: 1}[target])
		r.pollRuns(t)
		msg, err := send(r.conf, r.ctx, r.mpzd.ZoneData)
		check("a poll begun after the gate", target, msg, err, r.parent.updatesSeen())
		if !r.keyOwed() {
			t.Errorf("a poll begun after the gate, target %v: the sync is not owed for the key", target)
		}

		s := newSeveralRig(t, fmt.Sprintf("untrusted%v.send.example.", target))
		offering(s.conf, 53).Store(map[bool]int32{true: 1}[target])
		s.parentForgets(s.old.keyid)
		msg, err = send(s.conf, s.ctx, s.mpzd.ZoneData)
		check("several KEYs, the active key not trusted", target, msg, err, s.keyRoundRig.parent.updatesSeen())
	}
	s := newSeveralRig(t, "inquiry.send.example.")
	offering(s.conf, 53)
	s.parent.mu.Lock()
	s.parent.stateErr = errors.New("the parent does not answer")
	s.parent.mu.Unlock()
	msg, err := send(s.conf, s.ctx, s.mpzd.ZoneData)
	check("a trust inquiry that fails", false, msg, err, s.keyRoundRig.parent.updatesSeen())
}

// The look at the parent takes time, and the key's hold can end during it. The
// release then finds nothing owed, so the sync must not be owed after it: it
// goes out now.
func TestAHoldThatEndsDuringTheLookAtTheParentLeavesNoSyncOwed(t *testing.T) {
	r := newKeyHoldRig(t, "during.look.example.")
	tdns.UpdateParentState(r.mpzd.KeyDB, string(r.zone), r.key.keyid, edns0.KeyStateRefused)
	r.conf.InternalMp.parentOffer = func(ctx context.Context, _ *tdns.ZoneData) (parentOffer, error) {
		trustKey(r.mpzd.KeyDB, string(r.zone), r.key.keyid)
		r.conf.releaseKeyHold(ctx, r.zone)
		return parentOffer{parent: "example.", usable: true, update: true}, nil
	}
	if got := r.explicit(t); strings.Contains(got.Msg, "waits for the zone's SIG(0) key") {
		t.Errorf("held by a hold that has ended: %q", got.Msg)
	}
	if r.keyOwed() {
		t.Error("the sync is owed for a key that has come, with nothing to ask for it")
	}
	waitUntil(t, "the sync went out", func() bool { return r.parent.updatesSeen() > 0 })
}
