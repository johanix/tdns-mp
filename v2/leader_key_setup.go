/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdnsmp

import (
	"context"
	"errors"
	"fmt"
	"slices"

	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// leaderKeySetup runs when the local agent wins a zone's leader election,
// renews its lease, or leads a zone that joins its group: the zone's SIG(0)
// key, when this agent holds it, is published to the combiner and the remote
// agents, and its poll with the parent started.
//
// It neither asks the peers nor makes a key (step 7b). When this agent does
// not hold the zone's key it notes the zone for the key rounds (keyWanted)
// and answers errZoneKeyNotHeld: the round asks every voting member and every
// agent the zone lists with no role, and its decision imports and publishes a
// key handed over, or makes one when every voting member has said it holds
// none and the zone publishes no KEY (decideZoneKey). A sync asked for
// meanwhile waits for the key (holdForZoneKey). elected no longer lets a
// leader make a key.
//
// It is a method so that tests reach it; StartMPAgent wires it into the
// election's and the arrival's callbacks.
func (conf *Config) leaderKeySetup(ctx context.Context, zone ZoneName, elected bool) error {
	lem := conf.InternalMp.LeaderElectionManager
	zd, ok := Zones.Get(string(zone))
	if !ok || zd == nil {
		return fmt.Errorf("onLeaderElected: zone %s not found", zone)
	}
	if applies, why := keySetupApplies(zd, lem.localID); !applies {
		lgAgent.Info("onLeaderElected: "+why, "zone", zone)
		// a zone not loaded yet has no option: its first load runs the
		// set-up this lead skipped (electAtFirstLoad, #407). The answer
		// says so from the read it made: a second read could see the
		// option the first load has set meanwhile, and note nothing.
		if why == keySetupNoOption {
			lem.noteKeySetupSkipped(zone)
		}
		return nil
	}
	lem.keySetupRan(zone)
	if elected {
		lgAgent.Info("onLeaderElected: processing", "zone", zone)
	} else {
		lgAgent.Info("zone joined a group this agent leads: processing", "zone", zone)
	}

	if !conf.zoneUsesKey(ctx, zone) {
		lgAgent.Info("onLeaderElected: the zone uses no SIG(0) key (its parent takes no UPDATE), skipping SIG(0) key setup", "zone", zone)
		return nil
	}

	kdb := conf.zoneKeyDB(zone)
	if kdb == nil {
		return fmt.Errorf("onLeaderElected: no keystore for zone %s", zone)
	}
	// The zone's key, if this agent holds it (readZoneKey): an active local
	// key the zone does not publish is not used.
	zk, err := readZoneKey(kdb, zone)
	if err != nil {
		return fmt.Errorf("onLeaderElected: reading the SIG(0) keys of %s: %v", zone, err)
	}
	// While this agent rolls the zone's key, the roll publishes the new
	// key and retires the old one (plan S17a): no set-up. The take-up's
	// own key the step publishes through the set-up (takeUpKey)
	if zk.rolling && !conf.parentSyncTakenUp(string(zone)) {
		lgAgent.Info("the zone's SIG(0) key is being rolled; the roll publishes the new key", "zone", zone, "keyid", zk.held.keyid)
		return nil
	}
	if zk.held == nil {
		if zk.several() {
			conf.logSeveralKeys(zone, zk)
		} else {
			lgAgent.Info("the leader does not hold the zone's SIG(0) key; it is asked for, and a sync waits for it", "zone", zone,
				"published", keyTags(zk.published))
		}
		conf.InternalMp.CatchUp.keyCheck(zone)
		return errZoneKeyNotHeld
	}
	// The key rounds offer the key again while the parent does not trust
	// it (keyPending, S14)
	defer conf.InternalMp.CatchUp.keyCheck(zone)
	// a retired key the parent still trusts is deleted there (S17a)
	defer conf.sweepInBackground(ctx, zone)
	// A renewal of a lead whose poll of this key has ended in this process,
	// with the key published, changes nothing: no publication again and no
	// poll, whatever the poll's outcome. A new lead, a new or taken key, and
	// a restart publish and poll as before. So does a renewal after a
	// publication that failed: the zone stays held until the key is
	// published (keyPolls' unpublished).
	_, unpublished, ended := conf.InternalMp.keyPolls.state(zone)
	if !conf.parentSyncTakenUp(string(zone)) && !unpublished && renewalKeepsKey(zk, ended, lem.LeadStart(zone)) {
		lgAgent.Info("a renewal of the lead keeps the zone's SIG(0) key as it is: published, and bootstrapped in this lead",
			"zone", zone, "keyid", zk.held.keyid)
		// a location the zone has gained since, at-ns once HSYNC3 is added,
		// gets the KEY with no new poll: the take-up after the transition
		// that added it comes here
		return conf.sendKeyToNewLocations(ctx, zone)
	}
	lgAgent.Info("leader has local SIG(0) key, proceeding to publish", "zone", zone, "keyid", zk.held.keyid)
	// The leader's sync of the zone waits from here until the poll this
	// set-up starts has ended (keyPolls). Counted after the renewal's test:
	// a plain renewal holds no sync. A publication that failed keeps the
	// zone held (unpublished) until a later set-up publishes the key.
	tk := conf.InternalMp.keyPolls.begin(zone)
	err = conf.publishZoneKey(ctx, zone, tk, false, 0)
	tk.end(err != nil && !errors.Is(err, errLeadMoved))
	return err
}

// makeZoneKey makes the zone's first SIG(0) key. made and madeKeyid name the
// key made only when it can be told from every other active key: there was
// none before (readEmpty, and read so again), and there is one after. A key
// another writer added meanwhile is never taken for it: what this names is
// what dropKeyMadeForALostLead deletes.
func (conf *Config) makeZoneKey(hdb *HsyncDB, zone ZoneName, readEmpty bool) (made bool, madeKeyid uint16, err error) {
	keyName := string(zone)
	lgAgent.Info("no agent asked holds the zone's SIG(0) key, and the zone publishes none: making one", "zone", zone)
	before, berr := activeSig0KeyIDs(hdb, keyName)
	resp, err := sig0KeyMgmtRetried(hdb.KeyDB, tdns.KeystorePost{
		Command:    "sig0-mgmt",
		SubCommand: "generate",
		Zone:       keyName,
		Keyname:    keyName,
		Algorithm:  parentSyncKeygenAlgorithm(),
		State:      tdns.Sig0StateActive,
		Creator:    "leader-election",
	})
	if err == nil && resp != nil && resp.Error {
		err = fmt.Errorf("%s", resp.ErrorMsg)
	}
	if err != nil {
		return false, 0, fmt.Errorf("failed to generate SIG(0) keypair: %v", err)
	}
	lgAgent.Info("generated SIG(0) keypair", "zone", zone, "msg", resp.Msg)
	after, aerr := activeSig0KeyIDs(hdb, keyName)
	if readEmpty && berr == nil && aerr == nil && len(before) == 0 && len(after) == 1 {
		for id := range after {
			return true, id, nil
		}
	}
	lgAgent.Info("onLeaderElected: the SIG(0) key just made cannot be told from another active key; it is kept whatever becomes of the lead", "zone", zone)
	return false, 0, nil
}

// publishZoneKey publishes the zone's key, the only active one, to the
// combiner and the remote agents, and starts its poll with the parent, which
// takes tk. The others are retired first: tdns signs with the first active
// row and bootstraps it. When this agent no longer leads the zone nothing is
// published, a key made for the lead (made) is deleted, and the answer is
// errLeadMoved.
func (conf *Config) publishZoneKey(ctx context.Context, zone ZoneName, tk *keyPollToken, made bool, madeKeyid uint16) error {
	lem := conf.InternalMp.LeaderElectionManager
	kdb := conf.zoneKeyDB(zone)
	hdb := NewHsyncDB(kdb)
	zd, ok := Zones.Get(string(zone))
	if !ok || zd == nil {
		return fmt.Errorf("onLeaderElected: zone %s not found", zone)
	}
	if lem == nil || !lem.IsLeader(zone) {
		lgAgent.Info("onLeaderElected: this agent no longer leads the zone; its KEY is not published", "zone", zone)
		if made {
			dropKeyMadeForALostLead(hdb, zd.ZoneName, string(zone), madeKeyid)
		}
		return errLeadMoved
	}
	// The KEY is not published while the zone is frozen (plan S6), unless a
	// rollover under way waits for the parent to trust it (S14) or a step's
	// own sync waits for it (S17b): the take-up when the transition is done
	// publishes it (takeUp)
	if held, why := conf.offerHeld(ctx, zone); held {
		lgAgent.Info("the zone's KEY is published when the transition is done", "zone", zone, "phase", why)
		return errHeldDuringTransition
	}
	zk, err := readZoneKey(kdb, zone)
	if err != nil || zk.held == nil || zk.held.key == nil {
		return fmt.Errorf("onLeaderElected: the zone's SIG(0) key is not held after the setup for zone %s (%v)", zone, err)
	}
	// tdns's bootstrap uploads the first active key: while another one is
	// active, the key is neither published nor polled. The take-up's new
	// key, not active yet, is the zone's key beside the old one, which stays
	// active until the new one is (takeUpKey). The step is read once: its
	// serial is kept with the take-up's key, and a transition done after
	// this read does not leave the key with none
	serial, takenUp := conf.InternalMp.Instructions.takenAt(string(zone), parentSyncTakeUpKey)
	takingUp := zk.rolling && takenUp
	if only, err := retireOthers(kdb, zone, zk); !takingUp && (err != nil || !only) {
		lgAgent.Warn("an active SIG(0) key that is not the zone's key could not be retired; the key is not published, and the sync with the parent waits", "zone", zone, "keyid", zk.held.keyid, "err", err)
		return errOtherKeysActive
	}
	held := *zk.held
	keyRR := held.key
	lgAgent.Info("publishing KEY to combiner with PublishInstruction", "zone", zone, "keyid", held.keyid)
	// As the step that takes the parent sync up, every recipient's word on
	// the KEY comes before its offer: the step offers it (plan S20). The
	// KEY is the take-up's new key's
	if takenUp {
		key, err := conf.takeUpKey(kdb, zone, zk, made, serial)
		if err != nil {
			return err
		}
		if err := conf.publishRolledKEY(zone, key); err != nil {
			return err
		}
		// the booking is this take-up's: one an earlier take-up left is no
		// confirmation of this one's KEY (takeUpWait)
		if st, ok := conf.InternalMp.MPTransport.rollKEYs.state(zone); ok {
			conf.InternalMp.parentSyncs.with(string(zone), func(z *parentSyncZone) { z.booked, z.bookedAt = st.distID, serial })
		}
		return nil
	}
	lead, locations := lem.LeadStart(zone), publishLocations(zone)
	if _, _, _, err := sendZoneKEYAt(conf.InternalMp.MPTransport, zone, keyRR, "", locations); err != nil {
		return err
	}
	conf.noteKeySent(zone, held.keyid, lead, locations)
	conf.InternalMp.keyPolls.published(zone)

	// The KeyState inquiry and bootstrap with the parent (async), for the
	// zone's key: the poll takes the set-up's count (keyPolls).
	if zd.Options[tdns.OptParentSync] {
		conf.launchKeyPoll(ctx, tk, zone, string(zone), held.keyid, keyRR.Algorithm)
	}
	return nil
}

// sendZoneKEY is sendZoneKEYAt where publishLocations says now.
func sendZoneKEY(tm *MPTransportBridge, zone ZoneName, keyRR *dns.KEY, distID string) (_ string, _ []AgentId, agentsErr, err error) {
	return sendZoneKEYAt(tm, zone, keyRR, distID, publishLocations(zone))
}

// sendZoneKEYAt sends the leader's KEY, as its replace with the publish
// instruction for locations, to its combiner and to the zone's other agents,
// under one distribution (distID, or a new one), and returns it with the
// agents it went to. err is the combiner's; agentsErr names the agents the
// KEY could not be queued for, which is logged. A send of the zone's key in
// a lead is followed by noteKeySent, with the same locations.
func sendZoneKEYAt(tm *MPTransportBridge, zone ZoneName, keyRR *dns.KEY, distID string, locations []string) (_ string, _ []AgentId, agentsErr, err error) {
	zu := zoneKEYUpdate(zone, keyRR, locations)
	distID, err = tm.EnqueueForCombiner(zone, zu, distID)
	if err != nil {
		lgAgent.Error("failed to publish KEY to combiner", "zone", zone, "err", err)
		return "", nil, nil, err
	}
	lgAgent.Info("KEY + PublishInstruction sent to combiner", "zone", zone, "distID", distID, "locations", locations)

	// The KEY is the group's: every provider's combiner publishes it where
	// the instruction says, at-ns under its own nameservers too (#206)
	agentUpdate := &ZoneUpdate{
		Zone:       zone,
		Operations: zu.Operations,
		Publish:    zu.Publish,
	}
	agents, _ := tm.getAllAgentsForZone(zone)
	if agentsErr = tm.EnqueueForZoneAgents(zone, agentUpdate, distID); agentsErr != nil {
		lgAgent.Error("failed to enqueue KEY for remote agents", "zone", zone, "err", agentsErr)
	}
	return distID, agents, agentsErr, nil
}

// zoneKEYUpdate is the leader's KEY as sendZoneKEYAt sends it: its replace,
// with the publish instruction for locations.
func zoneKEYUpdate(zone ZoneName, keyRR *dns.KEY, locations []string) *ZoneUpdate {
	return &ZoneUpdate{
		Zone: zone,
		Operations: []core.RROperation{{
			Operation: "replace",
			RRtype:    "KEY",
			Records:   []string{keyRR.String()},
		}},
		Publish: &core.PublishInstruction{
			KEYRRs:    []string{keyRR.String()},
			Locations: locations,
		},
	}
}

// noteKeySent notes, after sendZoneKEYAt, where the zone's KEY keyid went,
// and in which lead (keyPolls.sentTo): the locations its payload named and
// the lead, both read before the send. Read again after it, a refresh in
// between would note a location the payload did not name, and the KEY
// would not go there (sendKeyToNewLocations).
//
// The KEY is under this agent's own name again: a drop of it the combiner
// made after an earlier lead is forgotten, so that at the next step-down
// the KEY is asked to be dropped anew (dropOwnKEY).
func (conf *Config) noteKeySent(zone ZoneName, keyid uint16, lead uint64, locations []string) {
	conf.InternalMp.keyPolls.sentTo(zone, keyid, lead, locations)
	if tm, self := conf.InternalMp.MPTransport, conf.localAgentID(); tm != nil && self != "" {
		tm.keyPurges.forget(zone, self)
	}
}

// sendKeyToNewLocations sends the zone's KEY again, with its publish
// instruction, when the zone has a location for it now that the KEY's last
// send in this lead did not name: HSYNC3 added to a zone that says pubkey,
// and that this agent led before and leads still, adds at-ns
// (publishLocations). The lead's set-up does not run for that: the lead did
// not change, and a renewal keeps the key as it is (renewalKeepsKey). The
// same key goes, and neither a poll nor a hold starts: the key rounds offer
// it again while the parent does not trust it (keyCheck). A new key, or
// none sent in this lead, is the set-up's. Held while the zone is frozen:
// the take-up when the transition is done sends it (takeUp).
func (conf *Config) sendKeyToNewLocations(ctx context.Context, zone ZoneName) error {
	lem := conf.InternalMp.LeaderElectionManager
	if lem == nil || !lem.IsLeader(zone) {
		return nil
	}
	last := conf.InternalMp.keyPolls.lastSent(zone)
	lead, locations := lem.LeadStart(zone), publishLocations(zone)
	gained := slices.ContainsFunc(locations, func(l string) bool { return !slices.Contains(last.locations, l) })
	if last.leadStart == 0 || last.leadStart != lead || !gained {
		return nil
	}
	kdb := conf.zoneKeyDB(zone)
	if kdb == nil {
		return fmt.Errorf("no keystore for zone %s", zone)
	}
	zk, err := readZoneKey(kdb, zone)
	if err != nil {
		return fmt.Errorf("reading the SIG(0) keys of %s: %v", zone, err)
	}
	if zk.held == nil || zk.held.key == nil || zk.held.keyid != last.keyid || len(zk.active) != 1 {
		return nil
	}
	if held, why := conf.offerHeld(ctx, zone); held {
		lgAgent.Info("the zone's KEY goes to its new locations when the transition is done", "zone", zone, "phase", why, "locations", locations)
		return errHeldDuringTransition
	}
	lgAgent.Info("the zone has a location for its KEY that the KEY's last send in this lead did not name: sending it again",
		"zone", zone, "keyid", zk.held.keyid, "was", last.locations, "now", locations)
	if _, _, _, err := sendZoneKEYAt(conf.InternalMp.MPTransport, zone, zk.held.key, "", locations); err != nil {
		return err
	}
	conf.noteKeySent(zone, zk.held.keyid, lead, locations)
	conf.InternalMp.CatchUp.keyCheck(zone)
	return nil
}

// runSkippedKeySetup is, at a zone's first load, the key set-up that this
// agent's present lead of the zone skipped because the zone had no
// parentsync option yet (SetOnSkippedKeySetup, #407), and the sync with the
// parent that the lead asked for when the zone did not sync through its
// agents. It is what a zone that joins a group this agent leads gets
// (onZoneJoined): the zone's key is left as it is, the key this agent holds
// is published and polled, and one it does not hold is asked for by the key
// rounds. The sync is asked for whatever the set-up said: while the zone's
// key is not held, or still bootstrapped, it waits for it.
func (conf *Config) runSkippedKeySetup(ctx context.Context, zone ZoneName) error {
	lem := conf.InternalMp.LeaderElectionManager
	if lem == nil || !lem.IsLeader(zone) {
		return nil
	}
	lgAgent.Info("the zone's first load gave it its parentsync option: the key set-up that this agent's lead skipped runs now", "zone", zone)
	err := conf.leaderKeySetup(ctx, zone, false)
	if errors.Is(err, errLeadMoved) {
		return nil // a sync asked for now would go out from nobody
	}
	if err != nil && !errors.Is(err, errZoneKeyNotHeld) && !errors.Is(err, errHeldDuringTransition) {
		lgAgent.Warn("the key set-up at the zone's first load failed; the sync waits for the key", "zone", zone, "err", err)
	}
	conf.requestDelegationSync(ctx, string(zone), "the zone's first load gave it its parentsync option, and this agent leads it")
	return nil
}

// errHeldDuringTransition: the zone is frozen (plan S6); the KEY is
// published, and polled, when a step's own sync asks for it, or when the
// transition is done.
var errHeldDuringTransition = errors.New("held until the zone's transition is done")

// errOtherKeysActive: the zone's key is not its only active key, and could
// not be made so; nothing is published or polled.
var errOtherKeysActive = errors.New("another active SIG(0) key of the zone could not be retired")

// retireOthers is retireOtherActiveKeys; a test stands in for it.
var retireOthers = retireOtherActiveKeys
