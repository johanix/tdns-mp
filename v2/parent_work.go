/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * The leader's work towards a zone's parent, as the thaw reads it (design
 * 3.2, plan S7). Every path to the parent runs on a context of the zone's
 * own, the run that delegationSyncRun gives it: a sync, an UPDATE that tdns
 * retries, the key's poll and its bootstrap, the operator's
 * parentsync-bootstrap. The leader thaws only once nothing is in flight
 * there; at the thaw's turn, and when its group's leader is invalidated, it
 * cancels what is left. A hand-over of the lead ends the work as before
 * (delegationSyncZoneLeft, stopRunsOfLostLead), and so does the owner's
 * taking the sync over (delegationSyncOwnerSyncs).
 */
package tdnsmp

import (
	"context"
	"errors"
	"strings"
)

// parentWorkCancelled is the cause of a run cancelled by cancelParentWork:
// a sync it stops is owed until the transition is done, not retried as a
// failure.
type parentWorkCancelled struct{ why string }

func (p parentWorkCancelled) Error() string { return "parent work for the zone cancelled: " + p.why }

// leadLost is the cause of a run stopped because the lead it began in is
// lost: to another agent (stopRunsOfLostLead, retieRunsTo), or while the
// run was being listed (delegationSyncRun). The agent that leads next
// brings the parent in line (onLeaderElected).
type leadLost struct{}

func (leadLost) Error() string { return "the lead the sync began in is lost" }

// stop cancels the run with cause; a run a test lists, with no cancelFor,
// is cancelled plainly.
func (r delegationRun) stop(cause error) {
	if r.cancelFor != nil {
		r.cancelFor(cause)
		return
	}
	r.cancel()
}

// syncStoppedOnPurpose says whether err, from a leader sync, is that sync
// stopped on purpose by this agent, and why. One held for the zone's key
// right before the send is (syncOwedForKey): it is owed, and asked for when
// the hold ends. For any other, both must hold: its run was cancelled with a
// cause of this agent's (cancelParentWork at the thaw's turn or when the
// group's leader is invalidated; a lost lead), which syncDelegation puts on
// the error, and what ended the sync is that cancel (context.Canceled:
// tdns's UPDATE retry loop, or its exchange, stopped on it). Nothing is
// lost: the end of the freeze, or the new leader, sends the sync again. A
// sync that ended on its own is no stop, even when its run was cancelled
// after: the parent's refusals ran out, a timeout, a network error. Nor is a
// cancel that is not this agent's, a shutdown.
func syncStoppedOnPurpose(err error) (why string, stopped bool) {
	var owed syncOwedForKey
	if errors.As(err, &owed) {
		return "it is owed, held for the zone's SIG(0) key", true
	}
	if !errors.Is(err, context.Canceled) {
		return "", false
	}
	var pw parentWorkCancelled
	if errors.As(err, &pw) {
		return pw.Error(), true
	}
	var lost leadLost
	if errors.As(err, &lost) {
		return lost.Error(), true
	}
	return "", false
}

// logSyncFailed logs a leader sync that returned err: at WARN when this
// agent stopped it on purpose (syncStoppedOnPurpose), which is no failure,
// and with msg at ERROR otherwise. The parent's refusals that came before
// the stop have their own WARN lines (tdns's retry loop).
func logSyncFailed(msg, zone string, err error) {
	if why, stopped := syncStoppedOnPurpose(err); stopped {
		lg.Warn("DelegationSyncher: the sync with the parent was stopped on purpose, not failed",
			"zone", zone, "why", why, "err", err)
		return
	}
	lg.Error(msg, "zone", zone, "err", err)
}

// parentWorkUnderWay is what the leader has in flight towards the zone's
// parent (design 3.2): a sync under way (its run, the key's poll among
// them), a key's poll about to start, a NOTIFY held back, or an ask of the
// chain scheduled, the check of the parent after a NOTIFY or the retry of a
// failed sync. "" when nothing is.
func (conf *Config) parentWorkUnderWay(zone string) string {
	c := &conf.InternalMp.delegationSyncChains
	c.mu.Lock()
	runs := len(c.runs[zone])
	ch := c.zones[zone]
	held := ch != nil && ch.hold != nil
	waiting := ch != nil && ch.waiting
	c.mu.Unlock()
	polls, _, _ := conf.InternalMp.keyPolls.state(ZoneName(zone))
	var what []string
	switch {
	case runs > 0:
		what = append(what, "a sync in flight")
	case polls > 0:
		what = append(what, "a key poll")
	}
	switch {
	case held:
		what = append(what, "a NOTIFY held")
	case waiting:
		what = append(what, "a check of the parent scheduled")
	}
	return strings.Join(what, ", ")
}

// cancelParentWork ends the leader's work towards the zone's parent: every
// run is cancelled, with why as its cause, and the chain is dropped as
// delegationSyncNotLeading drops it, its held NOTIFY and its scheduled asks
// with it. Each run leaves its list when it has returned. At the thaw's
// turn nothing it drops is lost: the end of the freeze takes the zone up
// (takeUp), and the leader's sync is asked for again.
func (conf *Config) cancelParentWork(zone, why string) {
	c := &conf.InternalMp.delegationSyncChains
	cause := parentWorkCancelled{why: why}
	c.mu.Lock()
	_, chained := c.zones[zone]
	c.endChainLocked(zone)
	runs := 0
	for _, run := range c.runs[zone] {
		run.stop(cause)
		runs++
	}
	c.mu.Unlock()
	if chained || runs > 0 {
		lg.Info("parent work for the zone cancelled", "zone", zone, "why", why, "syncs", runs)
	}
}

// cancelGroupParentWork cancels the parent work of every zone of a group
// whose leader is invalidated: a sync that tdns still retries, for up to
// 75 s, goes out from nobody's lead.
func (conf *Config) cancelGroupParentWork(zones []ZoneName) {
	for _, zone := range zones {
		conf.cancelParentWork(string(zone), "the group's leader is invalidated")
	}
}
