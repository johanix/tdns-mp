/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdnsmp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/johanix/tdns-transport/v2/transport"
	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// DelegationSyncher is the MP-enhanced version of the delegation sync
// loop. It adds leader election gating (only the elected leader sends
// DDNS to the parent) and peer notification after successful syncs.
// The base DelegationSyncher in tdns handles the non-MP case (no
// leader election, no peer notification).
//
// Each request runs as handleDelegationSyncRequest on tdns's per-parent
// queues (tdns.RunDelegationSyncLanes, tdns #1002): a parent that does not
// answer holds up only the syncs of the zones under it, and a zone's own
// requests run one at a time, in order.
func (hdb *HsyncDB) DelegationSyncher(ctx context.Context, delsyncq chan tdns.DelegationSyncRequest, notifyq chan tdns.NotifyRequest, conf *Config) error {

	lg.Info("DelegationSyncher: starting")
	// The parents that offered no usable scheme are looked at again, once
	// an hour, quietly (parent_offer.go).
	go conf.recheckParentOffers(ctx, hdb, delsyncq)
	return tdns.RunDelegationSyncLanes(ctx, delsyncq, func(ctx context.Context, ds tdns.DelegationSyncRequest) {
		hdb.handleDelegationSyncRequest(ctx, notifyq, conf, ds)
	})
}

// handleDelegationSyncRequest runs one request: the syncher's body. Requests
// for zones under different parents run at the same time.
func (hdb *HsyncDB) handleDelegationSyncRequest(ctx context.Context, notifyq chan tdns.NotifyRequest, conf *Config, ds tdns.DelegationSyncRequest) {
	imr := func() *Imr {
		return &Imr{conf.Config.Internal.ImrEngine}
	}
	zd := ds.ZoneData
	dss := ds.SyncStatus

	switch ds.Command {

	case "DELEGATION-SYNC-SETUP":
		// a multi-provider zone's SIG(0) key is the leader's key
		// set-up's alone (step 7b): tdns's setup would make a key
		// when none is held, or publish another beside the zone's
		if !setupArmRuns(zd) {
			lg.Info("DelegationSyncher: a multi-provider zone's SIG(0) key is the leader's key set-up's, skipping the setup", "zone", ds.ZoneName)
			return
		}
		// The bootstrap goes to the parent's UPDATE target. A parent
		// that advertises none is told once, as a warning, and the
		// setup ends here with no error; it is looked at again
		// quietly (parent_offer.go). A parent that offers no scheme
		// at all gets the one warning such a parent gets, the one the
		// sync after this setup would give as well (noteParentOffer),
		// and none for the UPDATE scheme besides it; the zone still
		// goes on the bootstrap's hourly look, unlogged, so that the
		// setup is asked for again once the parent offers UPDATE.
		// Nothing known: the setup runs.
		if off, oerr := conf.parentOfferOf(ctx, zd, hdb.KeyDB); oerr == nil {
			if !off.update && !off.usable {
				conf.noteParentOffer(ds.ZoneName, off, true)
				n := &conf.InternalMp.parentNotices
				n.note(&n.noUpdate, ds.ZoneName, off.parent, true)
				return
			}
			if !conf.noteUpdateOffer(ds.ZoneName, off, true) {
				return
			}
		}
		err := zd.DelegationSyncSetup(ctx, hdb.KeyDB)
		if err != nil {
			lg.Error("DelegationSyncher: error from DelegationSyncSetup, ignoring sync request", "zone", ds.ZoneName, "err", err)
			return
		}

	case "INITIAL-KEY-UPLOAD":
		lg.Info("DelegationSyncher: request for initial key upload", "zone", zd.ZoneName)
		lg.Info("DelegationSyncher: initial key upload complete", "zone", ds.ZoneName)
		return

	case "DELEGATION-STATUS":
		lg.Info("DelegationSyncher: request for delegation status", "zone", zd.ZoneName)

		syncstate, err := zd.AnalyseZoneDelegation(imr().Imr)
		if err != nil {
			lg.Error("DelegationSyncher: error from AnalyseZoneDelegation, ignoring sync request", "zone", ds.ZoneName, "err", err)
			syncstate.Error = true
			syncstate.ErrorMsg = err.Error()
		}
		if ds.Response != nil {
			ds.Response <- syncstate
		}
		return

	case "SYNC-DELEGATION":
		lg.Info("DelegationSyncher: request for delegation sync",
			"zone", ds.ZoneName,
			"ns_removes", len(dss.NsRemoves), "ns_adds", len(dss.NsAdds),
			"a_removes", len(dss.ARemoves), "a_adds", len(dss.AAdds),
			"aaaa_removes", len(dss.AAAARemoves), "aaaa_adds", len(dss.AAAAAdds))

		// No agent the zone no longer has sends to its parent: the owner
		// removed it in the refresh that queued this (stillParticipates).
		// Asked first: such an agent may have the option off too, and the
		// owner's reason would then be the wrong one.
		if ds.ZoneData != nil && ds.ZoneData.Options[tdns.OptMultiProvider] && !conf.stillParticipates(ds.ZoneName) {
			lg.Info("DelegationSyncher: this agent no longer participates in the zone, skipping DDNS", "zone", ds.ZoneName)
			conf.delegationSyncNotLeading(ds.ZoneName, false)
			return
		}
		// No agent sends to the parent of a zone whose owner syncs its
		// delegation; the request was queued before the owner took
		// the sync over
		if ownerSyncsDelegation(ds.ZoneData) {
			lg.Info("DelegationSyncher: the zone's owner syncs its delegation, skipping DDNS", "zone", ds.ZoneName)
			conf.delegationSyncOwnerSyncs(ds.ZoneName)
			return
		}

		// Only the elected leader of a multi-provider zone sends to the
		// parent; a zone this daemon is primary for alone (its
		// identity zone) has no election to wait for.
		if lem := conf.InternalMp.LeaderElectionManager; lem != nil && ds.ZoneData != nil && ds.ZoneData.Options[tdns.OptMultiProvider] {
			if !lem.IsLeader(ZoneName(ds.ZoneName)) {
				lg.Info("DelegationSyncher: not the delegation sync leader, skipping DDNS", "zone", ds.ZoneName)
				// a chain left from a term this agent led is over
				conf.delegationSyncNotLeading(ds.ZoneName, false)
				return
			}
		}
		// Nothing goes to the parent of a zone that is not caught up:
		// the sync is owed, and the answer that completes the
		// catch-up asks for it (design 5.6)
		if held, _ := conf.holdLeaderSync(ds); held {
			return
		}
		// Nor while the zone's SIG(0) key is not held, not the one
		// tdns signs with, or being bootstrapped (step 7b): owed, and
		// asked for when the key's hold ends
		if held, _ := conf.holdForZoneKey(ctx, ds); held {
			return
		}
		// Nor while the zone is frozen (plan S6), unless the DS set
		// is what differs: owed, and asked for when the transition
		// is done
		if held, why := conf.syncHeld(ds.ZoneName, conf.syncCauseFor(ds.ZoneName, ds.SyncStatus)); held {
			lg.Info("DelegationSyncher: the sync with the parent is held during the transition", "zone", ds.ZoneName, "phase", why)
			return
		}

		// The refresh's request has nobody that asks again: a leader's
		// sync of a multi-provider zone that fails here is owed or
		// retried as the explicit arm's is (#247), unless this agent
		// no longer takes part in the zone or leads it by then. The
		// retry is an explicit sync, which compares with the parent,
		// not with what this refresh changed.
		retried := func() bool {
			return mpLeaderSync(conf, ds) && conf.stillParticipates(ds.ZoneName) && conf.stillLeads(ds.ZoneName)
		}
		zd := ds.ZoneData
		if p := zd.GetParent(); p == "" || p == "." {
			parent, perr := imr().Imr.ParentZone(zd.ZoneName)
			if perr != nil {
				if !retried() {
					lg.Error("DelegationSyncher: error from ParentZone, ignoring sync request", "zone", ds.ZoneName, "err", perr)
				} else if logIt, since := conf.InternalMp.CatchUp.oweAfterFailedAnalysis(ZoneName(ds.ZoneName), perr); logIt {
					lg.Error("DelegationSyncher: the zone's parent cannot be found; the sync is owed, and asked for again every 30 s while the zone is caught up",
						"zone", ds.ZoneName, "since", since.UTC().Format(time.RFC3339), "err", perr)
				}
				return
			}
			zd.SetParent(parent)
		}

		msg, rcode, ur, pending, err := hdb.syncDelegation(ctx, conf, notifyq, ds, ds.SyncStatus, imr().Imr)
		var none errNoUsableScheme
		if errors.As(err, &none) {
			// Not a failure: nothing is retried (parent_offer.go)
			lg.Debug("DelegationSyncher: nothing sent", "zone", ds.ZoneName, "reason", none.Error())
			return
		}
		if err != nil {
			if !retried() {
				logSyncFailed("DelegationSyncher: error from SyncZoneDelegation, ignoring sync request", ds.ZoneName, err)
				return
			}
			logSyncFailed("DelegationSyncher: error from SyncZoneDelegation", ds.ZoneName, err)
			conf.leaderSyncFailed(ctx, ds, err)
			return
		}
		ds.SyncStatus.UpdateResult = ur
		lg.Info("DelegationSyncher: SyncZoneDelegation completed", "zone", ds.ZoneName, "msg", msg, "rcode", dns.RcodeToString[int(rcode)])
		if pending {
			// A sync sent as a NOTIFY is not done, and the peers
			// are told nothing, until the parent is seen in sync
			return
		}
		// Notify peer agents that parent sync is done
		go notifyPeersParentSyncDone(conf, ds.ZoneName, dns.RcodeToString[int(rcode)], msg)

	case "EXPLICIT-SYNC-DELEGATION":
		lg.Info("DelegationSyncher: request for explicit delegation sync", "zone", ds.ZoneName)

		// The reasons to send nothing come before the parent is
		// asked, the hold among them: a leader's sync of a zone that
		// is not caught up is owed, whether the parent answers or
		// not (design 5.6). Their answer to the operator is the
		// reason; the analysis is not made.
		skipped := tdns.DelegationSyncStatus{ZoneName: ds.ZoneName, Time: time.Now()}
		skip := func(msg string) {
			skipped.Msg = msg
			if ds.Response != nil {
				ds.Response <- skipped
			}
		}
		// An agent the zone no longer has first, as above
		if ds.ZoneData != nil && ds.ZoneData.Options[tdns.OptMultiProvider] && !conf.stillParticipates(ds.ZoneName) {
			lg.Info("DelegationSyncher: this agent no longer participates in the zone, skipping DDNS", "zone", ds.ZoneName)
			conf.delegationSyncNotLeading(ds.ZoneName, false)
			skip("this agent no longer participates in the zone, skipping DDNS")
			return
		}
		// No agent sends to the parent of a zone whose owner syncs its
		// delegation; the request was queued before the owner took
		// the sync over
		if ownerSyncsDelegation(ds.ZoneData) {
			lg.Info("DelegationSyncher: the zone's owner syncs its delegation, skipping DDNS", "zone", ds.ZoneName)
			conf.delegationSyncOwnerSyncs(ds.ZoneName)
			skip("the zone's owner syncs its delegation, skipping DDNS")
			return
		}
		// Only the elected leader of a multi-provider zone sends to the
		// parent; a zone this daemon is primary for alone (its
		// identity zone) has no election to wait for.
		if lem := conf.InternalMp.LeaderElectionManager; lem != nil && ds.ZoneData != nil && ds.ZoneData.Options[tdns.OptMultiProvider] {
			if !lem.IsLeader(ZoneName(ds.ZoneName)) {
				lg.Info("DelegationSyncher: not the delegation sync leader, skipping DDNS", "zone", ds.ZoneName)
				// a chain left from a term this agent led is over
				conf.delegationSyncNotLeading(ds.ZoneName, false)
				skip("not the delegation sync leader, skipping DDNS")
				return
			}
		}
		// Held while the zone is not caught up: the operator is told
		// so, with no error
		if held, waiting := conf.holdLeaderSync(ds); held {
			skip(fmt.Sprintf("the sync with the parent is held until the zone is caught up; waiting for %s", waiting))
			return
		}
		// Held for the zone's SIG(0) key (step 7b): answered at once,
		// also when it is the key poll's own sync after the parent
		// trusts the key, sent while the poll still counts as running
		if held, why := conf.holdForZoneKey(ctx, ds); held {
			skip("the sync with the parent waits for the zone's SIG(0) key (" + why + ")")
			return
		}

		// what was owed before the analysis, this sync answers
		analysed := time.Now()
		syncstate, err := zd.AnalyseZoneDelegation(imr().Imr)
		// An analysis that could not read all it asked for (the
		// parent's glue or DS, the keystore's DS intent) has failed,
		// whether it says in sync or not: the parent may hold what
		// was not read. It ends no retry, clears no owed sync and
		// sends nothing; it is owed and asked again like one that
		// could not ask the parent at all.
		if err == nil && !syncstate.Complete() {
			err = fmt.Errorf("the parent's delegation was not read in full; no answer for %s",
				strings.Join(syncstate.Unread, ", "))
		}
		if err != nil {
			syncstate.Error = true
			syncstate.ErrorMsg = err.Error()
			if ds.Response != nil {
				ds.Response <- syncstate
			}
			// The leader's sync of a multi-provider zone that could
			// not ask the parent is owed, and asked again every 30 s
			// while it is owed and the zone is caught up, until the
			// parent answers. That is its retry: it does not count
			// as a failed sync, so an outage does not grow the
			// backoff that the first real failure after it would
			// wait (the rig's parent-unreach). One line an hour says
			// the parent does not answer, not one per try.
			//
			// A sync that was stopped because this agent no longer
			// takes part in the zone (followParentSyncParam) is not a
			// failure to ask again for.
			if mpLeaderSync(conf, ds) && conf.stillParticipates(ds.ZoneName) {
				if logIt, since := conf.InternalMp.CatchUp.oweAfterFailedAnalysis(ZoneName(ds.ZoneName), err); logIt {
					lg.Error("DelegationSyncher: the parent's delegation cannot be analysed; the sync is owed, and asked for again every 30 s while the zone is caught up",
						"zone", ds.ZoneName, "since", since.UTC().Format(time.RFC3339), "err", err)
				}
			} else {
				lg.Error("DelegationSyncher: error from AnalyseZoneDelegation, ignoring sync request", "zone", ds.ZoneName, "err", err)
			}
			return
		}
		if was, since := conf.InternalMp.CatchUp.parentAnswered(ZoneName(ds.ZoneName)); was {
			lg.Info("DelegationSyncher: the parent's delegation can be analysed again", "zone", ds.ZoneName,
				"down_since", since.UTC().Format(time.RFC3339))
		}

		if syncstate.InSync {
			// With no DS set to compare, for a zone that names a
			// signer, NS and glue being in step is not "in sync"
			if waiting, unknown := conf.dsSetUnknown(ds); unknown {
				lg.Info("DelegationSyncher: NS and glue are in sync with the parent, the DS set is unknown",
					"zone", syncstate.ZoneName, "waiting_for", waiting)
				syncstate.Msg = fmt.Sprintf("NS and glue are in sync with the parent; the DS set is unknown, waiting for %s", waiting)
				conf.delegationSyncInSync(ds.ZoneName, false)
				if ds.Response != nil {
					ds.Response <- syncstate
				}
				return
			}
			lg.Info("DelegationSyncher: delegation data in parent is in sync with child, no action needed",
				"zone", syncstate.ZoneName, "parent", syncstate.Parent)
			// This ends the zone's retries. It is also what a sync
			// that went out as a NOTIFY waits for: the peers are
			// told of that sync now
			conf.delegationSyncInSync(ds.ZoneName, true)
			conf.owedSyncAnswered(ds.ZoneName, analysed)
			if ds.Response != nil {
				ds.Response <- syncstate
			}
			return
		}

		// Not in sync. While the zone is frozen the sync goes only
		// when the DS set differs, which a rollover under way or an
		// emergency one changes (plan S6); it carries the whole
		// delegation by the sets the parts hold. Any other is owed
		// until the transition is done. Asked after the analysis,
		// which only reads, since it tells the two apart.
		if held, why := conf.syncHeld(ds.ZoneName, conf.syncCauseFor(ds.ZoneName, syncstate)); held {
			lg.Info("DelegationSyncher: the sync with the parent is held during the transition", "zone", ds.ZoneName, "phase", why)
			syncstate.Msg = fmt.Sprintf("the sync with the parent is held during the transition (%s); it is sent when the transition is done", why)
			if ds.Response != nil {
				ds.Response <- syncstate
			}
			return
		}
		msg, rcode, ur, pending, err := hdb.syncDelegation(ctx, conf, notifyq, ds, syncstate, imr().Imr)
		var none errNoUsableScheme
		if errors.As(err, &none) {
			// Not a failure: the answer says that nothing was sent,
			// and why, with no error, as tdns's syncher answers it,
			// and nothing is retried (parent_offer.go)
			lg.Debug("DelegationSyncher: nothing sent", "zone", ds.ZoneName, "reason", none.Error())
			syncstate.NothingSent = true
			syncstate.Msg = none.Error()
			if ds.Response != nil {
				ds.Response <- syncstate
			}
			return
		}
		if err != nil {
			logSyncFailed("DelegationSyncher: error from SyncZoneDelegation", ds.ZoneName, err)
			syncstate.Error = true
			syncstate.ErrorMsg = err.Error()
			syncstate.UpdateResult = ur
			// a refusal that passes by itself (a SIG(0) key the parent
			// has not finished verifying) must not leave the parent
			// without the DS set until the keys change again
			//
			// A sync that was stopped because this agent no longer
			// takes part in the zone (followParentSyncParam), or no
			// longer leads it (the zone left the group it led, step
			// 8), is not a failure to ask again for.
			conf.leaderSyncFailed(ctx, ds, err)
		} else {
			lg.Info("DelegationSyncher: SyncZoneDelegation completed", "zone", ds.ZoneName, "msg", msg, "rcode", dns.RcodeToString[int(rcode)])
			// A sync sent as a NOTIFY is not done, and the peers
			// are told nothing, until the parent is seen in sync
			if !pending {
				conf.delegationSyncSucceeded(ds.ZoneName)
				if rcode == dns.RcodeSuccess {
					conf.owedSyncAnswered(ds.ZoneName, analysed)
				}
				// Notify peer agents that parent sync is done
				go notifyPeersParentSyncDone(conf, ds.ZoneName, dns.RcodeToString[int(rcode)], msg)
			}
		}
		syncstate.Msg = msg
		syncstate.Rcode = rcode

		if ds.Response != nil {
			ds.Response <- syncstate
		}
		return

	case "SYNC-DNSKEY-RRSET":
		lg.Info("DelegationSyncher: request for DNSKEY RRset sync", "zone", ds.ZoneName)
		if zd.Options[tdns.OptMultiProvider] {
			lg.Info("DelegationSyncher: multisigner zone, notifying controller", "zone", ds.ZoneName)
			notifyq <- tdns.NotifyRequest{
				ZoneName: zd.ZoneName,
				ZoneData: zd,
				RRtype:   dns.TypeDNSKEY,
				Targets:  zd.MultiSigner.Controller.Notify.Targets,
				Urgent:   true,
			}
		}

		// Publish CDS records from current DNSKEYs if zone has delegation
		// sync; not for an owned zone, whose CDS is its DS set's, served
		// by the signer's DS engine (S5, arrow 1)
		if syncherPublishesDNSKEYCDS(conf, zd) {
			if err := zd.PublishCdsRRs(); err != nil {
				lg.Error("DelegationSyncher: error publishing CDS", "zone", zd.ZoneName, "err", err)
			} else {
				lg.Info("DelegationSyncher: published CDS from DNSKEYs", "zone", zd.ZoneName)
			}
		}

	default:
		lg.Warn("DelegationSyncher: unknown command, ignoring", "zone", ds.ZoneName, "command", ds.Command)
	}
}

// syncDelegation is the one place where a delegation sync leaves this daemon
// for the parent, for the implicit and the explicit request alike. pending
// is set when nothing failed and the sync is still not done: it went out as
// a NOTIFY for a zone this agent leads, and the parent is looked at again
// before it counts (mp_s5_leader_sync.go). The caller then books nothing and
// tells the peers nothing yet.
//
// tdns hands a NOTIFY to the notifier through the queue it is given. For the
// leader's sync of a multi-provider zone the queue it is given is one of our
// own: what arrives on it says that the sync went out as a NOTIFY, and of
// which types, and the chain sends it on to the notifier, at once or after
// the zone's wait. An UPDATE passes through here untouched.
//
// Before the sync, the leader makes the zone's CSYNC if the NS set or the
// glue differs from the parent's and no CSYNC has been made for that
// difference, and sends it to the zone's providers
// (mp_s5_leader_csync.go). The sync does not wait for them. A NOTIFY does,
// in the chain. If the CSYNC could not be distributed, or a provider has
// rejected it, the NOTIFY is not sent and the sync has failed: the failure
// chain asks again, and that ask distributes anew.
func (hdb *HsyncDB) syncDelegation(ctx context.Context, conf *Config, notifyq chan tdns.NotifyRequest, ds tdns.DelegationSyncRequest,
	syncstate tdns.DelegationSyncStatus, imr *tdns.Imr) (msg string, rcode uint8, ur tdns.UpdateResult, pending bool, err error) {
	// The path is chosen on the zone's kind alone, not on the option: a
	// multi-provider zone never belongs on the plain path, and reading the
	// option here, before the run is listed, let a takeover that came in
	// between send one last sync down it.
	if conf == nil || ds.ZoneData == nil || !ds.ZoneData.Options[tdns.OptMultiProvider] {
		// Nothing goes to a parent that offers no scheme this zone can use
		if err := conf.noUsableScheme(ctx, hdb, ds); err != nil {
			return "", 0, tdns.UpdateResult{}, false, err
		}
		msg, rcode, ur, err = ds.ZoneData.SyncZoneDelegation(ctx, hdb.KeyDB, notifyq, syncstate, imr)
		// nor when it has dropped its last one since that look
		return msg, rcode, ur, false, conf.planOffersNothing(ds, err)
	}
	// The owner may take the sync over while it runs: the refresh that brings
	// the owner's word cancels runCtx (delegationSyncOwnerSyncs), which stops
	// an UPDATE that tdns is still retrying. The run is listed before the
	// option is read, so a takeover either finds it or is seen here.
	runCtx, done := conf.delegationSyncRun(ctx, ds.ZoneName)
	defer done()
	// A sync cancelled at the thaw's turn (cancelParentWork) is owed until
	// the transition is done, not retried as a failure (plan S7). The error
	// of a sync this agent cancelled carries the cause, so the syncher can
	// tell the stop from a failure (logSyncFailed).
	defer func() {
		if err == nil {
			return
		}
		var pw parentWorkCancelled
		var lost leadLost
		switch cause := context.Cause(runCtx); {
		case errors.As(cause, &pw):
			conf.syncHeld(ds.ZoneName, syncOther)
			err = fmt.Errorf("%w: %w", pw, err)
		case errors.As(cause, &lost):
			err = fmt.Errorf("%w: %w", lost, err)
		}
	}()
	if ownerSyncsDelegation(ds.ZoneData) {
		return "", 0, tdns.UpdateResult{}, false, errors.New("the zone's owner has taken its delegation sync over; nothing is sent")
	}
	// No CSYNC is made while the zone is frozen (plan S6): the leader's
	// CSYNC would be owed, and the sync that passes, a rollover's DS sync,
	// must not wait for its confirmations. A step's own sync makes one: a
	// parent that takes NOTIFY only follows it (S17b)
	var csyncErr error
	if len(conf.zoneFrozen(ds.ZoneName)) == 0 || conf.InternalMp.reconciles.asksSync(canonicalName(ds.ZoneName)) {
		csyncErr = conf.delegationCsyncStep(runCtx, ds.ZoneName, syncstate)
	}
	// Nothing goes to a parent that offers no scheme this zone can use. The
	// CSYNC above is made all the same: it is in the zone for a parent that
	// scans for it, whether or not it publishes DSYNC. One that could not be
	// distributed is asked again for by the failure chain, as below, while
	// the parent is still sent nothing.
	if err := conf.noUsableScheme(runCtx, hdb, ds); err != nil {
		if csyncErr != nil && runCtx.Err() == nil && !ownerSyncsDelegation(ds.ZoneData) {
			conf.delegationSyncFailed(ctx, ds.ZoneName, csyncErr)
		}
		return "", 0, tdns.UpdateResult{}, false, err
	}
	// Room for more than the two NOTIFYs a sync sends (CSYNC, CDS): the sync
	// must not wait for a reader that comes only when it has returned.
	taken := make(chan tdns.NotifyRequest, 8)
	msg, rcode, ur, err = conf.sendDelegationSync(runCtx, hdb.KeyDB, taken, ds, syncstate, imr)
	var notifies []tdns.NotifyRequest
	for len(taken) > 0 {
		notifies = append(notifies, <-taken)
	}
	if err != nil && runCtx.Err() != nil && !conf.stillParticipates(ds.ZoneName) {
		return msg, rcode, ur, false, fmt.Errorf("this agent no longer takes part in the zone; the sync is stopped: %w", err)
	}
	if err != nil && ownerSyncsDelegation(ds.ZoneData) {
		return msg, rcode, ur, false, fmt.Errorf("the zone's owner has taken its delegation sync over; the sync is stopped: %w", err)
	}
	if err != nil || len(notifies) == 0 {
		// A sync that failed has handed nothing over: tdns's NOTIFY sender
		// asks for all it needs first and sends last. Should that change,
		// what a failed sync handed over is not sent on. A parent that has
		// dropped its last usable scheme since the look above is sent
		// nothing, as one that offered none then, and a CSYNC that could
		// not be distributed is asked again for by the failure chain, as
		// at the look.
		err = conf.planOffersNothing(ds, err)
		var none errNoUsableScheme
		if errors.As(err, &none) && csyncErr != nil && runCtx.Err() == nil && !ownerSyncsDelegation(ds.ZoneData) {
			conf.delegationSyncFailed(ctx, ds.ZoneName, csyncErr)
		}
		return msg, rcode, ur, false, err
	}
	if ownerSyncsDelegation(ds.ZoneData) {
		// The zone's owner took the sync over while this sync ran: its
		// NOTIFY is not sent on, held or checked. The caller does not ask
		// again: it retries only a zone whose agents sync it (mpLeaderSync).
		return msg, rcode, ur, false, errors.New("the zone's owner has taken its delegation sync over; the NOTIFY is not sent")
	}
	delegationSyncBeforeHandoff(ds.ZoneName)
	held, failed := false, csyncErr
	if failed == nil {
		held, failed = conf.delegationSyncNotified(ctx, ds.ZoneName, delegationNotifies{requests: notifies, diff: delegationDifference(syncstate), out: notifyq, run: runCtx})
	}
	if failed != nil {
		if runCtx.Err() != nil || ownerSyncsDelegation(ds.ZoneData) {
			// The owner took the sync over after this sync last looked, or
			// the agent is stopping: nothing is asked again, and no chain is
			// made again for a zone whose owner syncs it.
			return msg, rcode, ur, false, failed
		}
		// The NOTIFY is not sent on. Asked again here, and the caller is
		// told so (syncAskedAgain): a second ask after the failure that
		// gives the zone up would start a new chain.
		conf.delegationSyncFailed(ctx, ds.ZoneName, failed)
		return msg, rcode, ur, false, syncAskedAgain{failed}
	}
	if held {
		// tdns's message says the NOTIFY was sent; whoever asked for the
		// sync is told that it waits
		msg += " (held: it leaves when the zone's nameservers have had time to serve the change)"
	}
	return msg, rcode, ur, true, nil
}

// syncAskedAgain is an error of syncDelegation's that it has asked again
// for itself (a NOTIFY it did not send on). The caller does not ask again:
// on the failure that reaches the bound, delegationSyncFailed gives the
// zone up and ends its chain, and a second ask would start a new chain at
// the first failure, so the give-up would not hold.
type syncAskedAgain struct{ err error }

func (e syncAskedAgain) Error() string { return e.err.Error() }
func (e syncAskedAgain) Unwrap() error { return e.err }

// leaderSyncFailed asks again for a leader's sync that failed in the
// syncher's arm: a multi-provider zone that this agent still takes part in
// and still leads, unless syncDelegation has asked again already, or held
// the sync owed for the zone's key (syncOwedForKey).
func (conf *Config) leaderSyncFailed(ctx context.Context, ds tdns.DelegationSyncRequest, err error) {
	var asked syncAskedAgain
	var cancelled parentWorkCancelled
	var owed syncOwedForKey
	if errors.As(err, &asked) || errors.As(err, &cancelled) || errors.As(err, &owed) {
		return
	}
	if mpLeaderSync(conf, ds) && conf.stillParticipates(ds.ZoneName) && conf.stillLeads(ds.ZoneName) {
		conf.delegationSyncFailed(ctx, ds.ZoneName, err)
	}
}

// notifyPeersParentSyncDone sends STATUS-UPDATE("parentsync-done") to all
// remote agents for the zone. Called after a successful parent delegation sync.
func notifyPeersParentSyncDone(conf *Config, zonename string, result string, msg string) {
	tm := conf.InternalMp.MPTransport
	if tm == nil || tm.DNSTransport == nil {
		lg.Debug("notifyPeersParentSyncDone: no TransportManager, skipping peer notification", "zone", zonename)
		return
	}
	// STATUS-UPDATE goes over DNS only, and DNS goes to other agents only
	// with the DNS mechanism.
	if !tm.isTransportSupported("dns") {
		lg.Debug("notifyPeersParentSyncDone: the DNS mechanism is not enabled, skipping peer notification", "zone", zonename)
		return
	}

	agents, err := tm.getAllAgentsForZone(ZoneName(zonename))
	if err != nil {
		lg.Warn("notifyPeersParentSyncDone: failed to get agents for zone", "zone", zonename, "err", err)
		return
	}

	if len(agents) == 0 {
		lg.Debug("notifyPeersParentSyncDone: no remote agents for zone", "zone", zonename)
		return
	}

	for _, agentID := range agents {
		peer, exists := tm.PeerRegistry.Get(string(agentID))
		if !exists {
			lg.Debug("notifyPeersParentSyncDone: agent not in peer registry, skipping", "agent", agentID, "zone", zonename)
			continue
		}

		post := &core.StatusUpdatePost{
			Zone:    zonename,
			SubType: "parentsync-done",
			Result:  result,
			Msg:     msg,
			Time:    time.Now(),
		}

		go func(p *transport.Peer, id AgentId) {
			sendCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			err := tm.sendStatusUpdate(sendCtx, p, post)
			if err != nil {
				lg.Warn("notifyPeersParentSyncDone: failed to send", "agent", id, "zone", zonename, "err", err)
			} else {
				lg.Info("notifyPeersParentSyncDone: sent", "agent", id, "zone", zonename)
			}
		}(peer, agentID)
	}
}

// syncherPublishesDNSKEYCDS: the pre-S5 rule, a CDS of every SEP DNSKEY
// on a DNSKEY change, holds for a zone with delegation sync that tdns's
// machine runs; an owned zone's CDS is the owner's DS set (arrow 1).
func syncherPublishesDNSKEYCDS(conf *Config, zd *tdns.ZoneData) bool {
	if zd == nil || !zd.Options[tdns.OptParentSync] {
		return false
	}
	if conf != nil {
		if o := conf.InternalMp.KeyLifecycleOwner; o != nil && o.runsKeys(zd) {
			return false
		}
	}
	return true
}

// setupArmRuns: tdns's delegation-sync setup runs for a zone tdns runs
// alone. For a zone with the multi-provider option, one with a single
// provider included, it does nothing (step 7b): through tdns's
// Sig0KeyPreparation it makes a key when none is held, and publishes another
// active key beside a published KEY it holds no private part for. The zone's
// key is the leader's key set-up's (leaderKeySetup, decideZoneKey).
func setupArmRuns(zd *tdns.ZoneData) bool {
	return zd == nil || !zd.Options[tdns.OptMultiProvider]
}

// delegationSyncBeforeHandoff runs in a leader sync after its last look at
// the option and before it hands its NOTIFY over: the window a takeover can
// land in. A test puts a takeover there.
var delegationSyncBeforeHandoff = func(zone string) {}
