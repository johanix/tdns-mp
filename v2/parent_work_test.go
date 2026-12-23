/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * The level of a failed leader sync's line: a sync this agent stopped on
 * purpose is a WARN, any other failure an ERROR.
 */
package tdnsmp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	tdns "github.com/johanix/tdns/v2"
)

// A leader sync this agent stopped on purpose, at the thaw's turn, when the
// group's leader is invalidated, or because another agent took the lead, is
// logged at WARN: the end of the freeze, or the new leader, sends it again.
// So is one held for the zone's key right before the send, which is owed.
// Every other failure stays an ERROR: the parent's refusals ran out, a
// timeout, a network error, a cancel that is not this agent's. The errors
// have the shapes tdns returns (its UPDATE retry loop, its exchange, its
// walk of the sync schemes), with the cause syncDelegation puts on them.
func TestASyncStoppedOnPurposeIsAWarnAndAFailureAnError(t *testing.T) {
	const zone = "level.parent.example."
	refused := errors.New("parent REFUSED the delegation UPDATE (EDE 543: child update refused as incoherent)")
	walk := func(err error) error {
		return fmt.Errorf("zone %s: every available sync scheme failed: UPDATE failed: %w [will try UPDATE]", zone, err)
	}
	// tdns's retry loop, cancelled in its wait after a refusal
	cancelledRetry := walk(fmt.Errorf("retryWithBackoff: cancelled after attempt 2 (last error: %v): %w", refused, context.Canceled))
	// tdns's exchange, cancelled while it waited for the parent's answer
	cancelledExchange := walk(fmt.Errorf("retryWithBackoff: cancelled after attempt 1 (last error: UPDATE to %s abandoned mid-exchange with 192.0.2.53:53: context canceled): %w",
		zone, context.Canceled))
	thaw := parentWorkCancelled{why: "the thaw's turn"}
	invalidated := parentWorkCancelled{why: "the group's leader is invalidated"}
	stopped := func(cause, err error) error { return fmt.Errorf("%w: %w", cause, err) }

	for _, c := range []struct {
		name string
		err  error
		warn bool
	}{
		{"the thaw's turn, in the UPDATE's retries", stopped(thaw, cancelledRetry), true},
		{"the group's leader invalidated, in the UPDATE's retries", stopped(invalidated, cancelledRetry), true},
		{"the lead lost, mid-exchange", stopped(leadLost{}, cancelledExchange), true},
		{"the lead lost, in the UPDATE's retries", stopped(leadLost{}, cancelledRetry), true},

		// trustBeforeSigning's two: no cancel ended them
		{"owed for the key, the parent does not trust it", syncOwedForKey{errors.New("the parent does not trust key 4711 now")}, true},
		{"owed for the key, the inquiry timed out", syncOwedForKey{fmt.Errorf("the parent's KeyState could not be asked (%w)", context.DeadlineExceeded)}, true},
		{"owed for the key, the lead lost after", stopped(leadLost{}, syncOwedForKey{errors.New("the parent does not trust key 4711 now")}), true},

		{"the parent refused to the end, the thaw's cancel came after", stopped(thaw, walk(refused)), false},
		{"a timeout, the lead lost after", stopped(leadLost{}, walk(fmt.Errorf("UPDATE timed out: %w", context.DeadlineExceeded))), false},
		{"refused, never cancelled", walk(refused), false},
		{"a timeout", walk(fmt.Errorf("UPDATE timed out: %w", context.DeadlineExceeded)), false},
		{"a network error", walk(fmt.Errorf("%w: [192.0.2.53:53]", tdns.ErrUpdateUnreachable)), false},
		{"a cancel that is not this agent's: a shutdown", cancelledRetry, false},
		// What a tdns that keeps only the text of each scheme's error
		// returns: the cancel cannot be told, and the line stays an ERROR
		{"the cancel in the text only", stopped(thaw, errors.New(cancelledRetry.Error())), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var buf lockedBuffer
			logTo(t, lg, slog.NewTextHandler(&buf, nil))
			logSyncFailed("DelegationSyncher: error from SyncZoneDelegation", zone, c.err)
			l := buf.String()
			if strings.Count(l, "\n") != 1 {
				t.Fatalf("want one line:\n%s", l)
			}
			if c.warn {
				if !strings.Contains(l, "level=WARN") || !strings.Contains(l, `msg="DelegationSyncher: the sync with the parent was stopped on purpose, not failed"`) {
					t.Errorf("a sync stopped on purpose, want the WARN:\n%s", l)
				}
				if !strings.Contains(l, "zone="+zone) || !strings.Contains(l, "why=") || !strings.Contains(l, "err=") {
					t.Errorf("the WARN lacks the zone, the cause or the error:\n%s", l)
				}
				return
			}
			if !strings.Contains(l, "level=ERROR") || !strings.Contains(l, `msg="DelegationSyncher: error from SyncZoneDelegation"`) {
				t.Errorf("a failed sync, want the ERROR:\n%s", l)
			}
		})
	}
}

// A sync held for the zone's key right before the send, owed and not failed
// (trustBeforeSigning), is one WARN and no ERROR in both of the syncher's
// arms: the explicit sync's, and a refresh's.
func TestASyncOwedForTheKeyIsAWarnInBothArms(t *testing.T) {
	const (
		stopped = "DelegationSyncher: the sync with the parent was stopped on purpose, not failed"
		failed  = "DelegationSyncher: error from SyncZoneDelegation"
	)
	r := newSeveralRig(t, "level.owed.example.")
	if _, sent := r.explicitSync(t); !sent {
		t.Fatal("no UPDATE went out while the parent answered")
	}
	r.parent.mu.Lock()
	r.parent.stateErr = errors.New("the parent does not answer")
	r.parent.mu.Unlock()
	logs := zonesLog(t)

	if got, sent := r.explicitSync(t); sent || !strings.Contains(got, "could not be asked") {
		t.Fatalf("the explicit sync was not held for the key at the send: sent %v, %q", sent, got)
	}
	waitLines(t, logs, "WARN", stopped, 1)

	r.q <- tdns.DelegationSyncRequest{Command: "SYNC-DELEGATION", ZoneName: string(r.zone), ZoneData: r.mpzd.ZoneData,
		SyncStatus: tdns.DelegationSyncStatus{ZoneName: string(r.zone)}}
	waitUntil(t, "the refresh's sync logged no outcome", func() bool {
		return logLines(t, logs, "WARN", stopped)+logLines(t, logs, "ERROR", failed) >= 2
	})
	if warns, errs := logLines(t, logs, "WARN", stopped), logLines(t, logs, "ERROR", ""); warns != 2 || errs != 0 {
		t.Errorf("%d WARN and %d ERROR lines for the two owed syncs, want 2 and 0\n%s", warns, errs, logs)
	}
}

// Each stop of a run for a lost lead says so in the run's cause, which
// syncDelegation puts on the sync's error: stopRunsOfLostLead, and a retie
// to a zone that another agent leads now. A cancel of the run with no cause
// of this agent's would leave the stop an ERROR.
func TestALostLeadStopsTheRunWithItsCause(t *testing.T) {
	const zone = "cause.leadlost.example."
	conf := &Config{Config: &tdns.Config{}}
	c := &conf.InternalMp.delegationSyncChains
	// run is a run of the zone begun in hold
	run := func(hold uint64) context.Context {
		ctx, done := conf.delegationSyncRun(context.Background(), zone)
		t.Cleanup(done)
		c.mu.Lock()
		defer c.mu.Unlock()
		for id, r := range c.runs[zone] {
			if r.hold == 0 {
				r.hold = hold
				c.runs[zone][id] = r
				break
			}
		}
		return ctx
	}
	lost := func(name string, ctx context.Context) {
		t.Helper()
		var cause leadLost
		if ctx.Err() == nil || !errors.As(context.Cause(ctx), &cause) {
			t.Errorf("%s: the run's context %v, cause %v; want it stopped for the lost lead", name, ctx.Err(), context.Cause(ctx))
		}
	}

	byLoss := run(7)
	conf.stopRunsOfLostLead(7)
	lost("the lead lost to another agent", byLoss)

	byRetie := run(9)
	conf.retieRunsTo(zone, 0, true)
	lost("the zone's lead is another agent's now", byRetie)

	// The thaw's cancel keeps its own cause
	byThaw := run(11)
	conf.cancelParentWork(zone, "the thaw's turn")
	var pw parentWorkCancelled
	if !errors.As(context.Cause(byThaw), &pw) {
		t.Errorf("the thaw's cancel: cause %v", context.Cause(byThaw))
	}
}
