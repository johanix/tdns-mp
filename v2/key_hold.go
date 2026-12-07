/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdnsmp

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// The leader's sync waits for the zone's SIG(0) key (step 7b, settle point 1).
//
// tdns signs the leader's UPDATE with the first active key row, and on BADKEY
// uploads that key to the parent as a bootstrap, without waiting for the key
// to be served. A sync signed with a key the parent does not trust yet, or
// with a key that is not the zone's, starts that. So the leader's sync of a
// zone that uses a key waits while
//
//   - the key tdns would sign with is not the zone's key (readZoneKey), or
//     there is not exactly one active key; or
//   - a poll of the zone's key with its parent runs in this process
//     (ParentSyncAfterKeyPublication): it bootstraps the key once the key
//     is served, and the sync signed with it waits for that; or
//   - a key this agent made or took was not published; or
//   - the parent's last verdict on the zone's key, as tdns recorded it, is
//     that it does not trust the key yet (keyPending, plan S14): every sync
//     the leader asks for, the election's included, waits until the key is
//     usable, and tdns asks for one when the parent trusts it
//     (ParentSyncAfterKeyPublication). A key the parent never gave a verdict
//     on waits only until a poll of it has run to its end in this lead
//     (parentHoldsKey).
//
// The held sync is owed, and asked for when the hold ends: when the last
// poll of the zone's key ends (keyPollEnded), when the key is retired to one,
// and from the 30 s ticker (retestKeyHolds).

// keyPollBook is the per-zone state of the hold, under its own lock: a leaf,
// taken by nothing that holds another lock of this package's.
type keyPollBook struct {
	mu sync.Mutex
	// running: the polls that run, and the set-ups that are about to start
	// one (a key being made or taken counts from before it is made).
	running map[ZoneName]int
	// unpublished: a key made or taken whose publication failed. The zone
	// stays held until a later set-up publishes the key and starts a poll.
	unpublished map[ZoneName]bool
	// ended: the zone's key whose poll last ended in this process, and the
	// lead it ran in (LeaderElectionManager.LeadStart). A renewal of that
	// lead neither publishes the key again nor starts another poll, and a
	// key the parent gave no verdict on holds no sync after it
	// (parentHoldsKey).
	ended map[ZoneName]keyPollEnd
	// polling: the polls that run, by the key and the lead they started in
	// (launchKeyPoll). A renewal of that lead neither publishes the key
	// again nor starts a second poll while one runs (renewalPoll).
	polling map[ZoneName]map[keyPollEnd]int
	// owed: zones held with no catch-up tracker to keep the owed mark.
	owed map[ZoneName]bool
	// offered: when the zone's key was last offered to the parent (a poll
	// launched), which paces the leader's offers again (plan S14).
	offered map[ZoneName]time.Time
	// lost: the zone publishes a KEY that no agent asked holds, by its key
	// id, as the leader's last round found (step 7b); shown as LOST.
	lost map[ZoneName]uint16
	// logged: when the hold was last logged for the zone (once an hour).
	logged map[ZoneName]time.Time
	// sent: where the zone's KEY last went with its publish instruction,
	// and the lead it went in (sendZoneKey). A location the zone has now that
	// it did not name sends the KEY again (sendKeyToNewLocations).
	sent map[ZoneName]keySent
	// retesting: a backstop pass runs (retestKeyHoldsInBackground).
	retesting atomic.Bool
	// goroutines: the polls and the backstop passes, each to its end, the
	// release of the hold after a poll included. Both read the keystore.
	goroutines sync.WaitGroup
}

// wait returns when every poll and backstop pass started has ended: what
// closes the keystore waits for them first.
func (b *keyPollBook) wait() { b.goroutines.Wait() }

type keyPollEnd struct {
	keyid     uint16
	leadStart uint64
}

type keySent struct {
	keyid     uint16
	leadStart uint64
	locations []string
}

func (b *keyPollBook) init() {
	if b.running == nil {
		b.running = map[ZoneName]int{}
		b.unpublished = map[ZoneName]bool{}
		b.ended = map[ZoneName]keyPollEnd{}
		b.polling = map[ZoneName]map[keyPollEnd]int{}
		b.owed = map[ZoneName]bool{}
		b.logged = map[ZoneName]time.Time{}
		b.offered = map[ZoneName]time.Time{}
		b.lost = map[ZoneName]uint16{}
		b.sent = map[ZoneName]keySent{}
	}
}

func canonZone(zone ZoneName) ZoneName { return ZoneName(canonicalName(string(zone))) }

// keyPollToken is one count of a zone in running: taken before a key is made
// or taken, and handed to the poll that the set-up starts, or given back.
type keyPollToken struct {
	b      *keyPollBook
	zone   ZoneName
	once   sync.Once
	handed bool
}

// begin counts a set-up of the zone's key that may start a poll.
func (b *keyPollBook) begin(zone ZoneName) *keyPollToken {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.init()
	zone = canonZone(zone)
	b.running[zone]++
	return &keyPollToken{b: b, zone: zone}
}

// end gives the count back, unless a poll took it. With unpublished, the key
// made or taken was not published: the zone stays held.
func (tk *keyPollToken) end(unpublished bool) int {
	if tk == nil {
		return 0
	}
	left := -1
	tk.once.Do(func() {
		if tk.handed {
			return
		}
		b := tk.b
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.running[tk.zone] > 0 {
			b.running[tk.zone]--
		}
		if unpublished {
			b.unpublished[tk.zone] = true
		}
		left = b.running[tk.zone]
	})
	return left
}

// published notes that the zone's key is published: an earlier failure no
// longer holds the zone.
func (b *keyPollBook) published(zone ZoneName) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.init()
	delete(b.unpublished, canonZone(zone))
}

// pollEnded ends a poll, and says how many still run. A poll that ran to its
// end in the lead it started in notes the key and that lead (finished): a
// renewal of the lead keeps the key. One that returned because the lead
// moved notes nothing: the poll did not run to its end, and a later lead,
// or the same one taking the zone up again, polls anew. The poll no longer
// runs (polling): a renewal reads the one or the other (renewalPoll).
func (b *keyPollBook) pollEnded(zone ZoneName, keyid uint16, leadStart uint64, finished bool) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.init()
	zone = canonZone(zone)
	if b.running[zone] > 0 {
		b.running[zone]--
	}
	if polls, poll := b.polling[zone], (keyPollEnd{keyid, leadStart}); polls[poll] > 0 {
		if polls[poll]--; polls[poll] == 0 {
			delete(polls, poll)
		}
		if len(polls) == 0 {
			delete(b.polling, zone)
		}
	}
	if finished {
		b.ended[zone] = keyPollEnd{keyid: keyid, leadStart: leadStart}
	}
	return b.running[zone]
}

// renewalPoll is what a set-up in the lead leadStart reads of the zone's
// key keyid, in one read: the poll that ran to its end last (ended),
// whether a poll of the key that started in the lead is counted as running
// with the key sent in that lead (runs), and whether a publication failed
// since (unpublished). A poll that offers the key again with no send in the
// lead (reofferZoneKey) does not count: the set-up still sends the KEY.
// pollEnded moves a poll from running to ended under the same lock, so a
// poll that ends meanwhile is seen as the one or the other.
func (b *keyPollBook) renewalPoll(zone ZoneName, keyid uint16, leadStart uint64) (ended keyPollEnd, runs, unpublished bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.init()
	zone = canonZone(zone)
	sent := b.sent[zone]
	runs = leadStart != 0 && b.polling[zone][keyPollEnd{keyid, leadStart}] > 0 &&
		sent.keyid == keyid && sent.leadStart == leadStart
	return b.ended[zone], runs, b.unpublished[zone]
}

// sentTo notes where the zone's KEY keyid went, in the lead leadStart.
func (b *keyPollBook) sentTo(zone ZoneName, keyid uint16, leadStart uint64, locations []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.init()
	b.sent[canonZone(zone)] = keySent{keyid: keyid, leadStart: leadStart, locations: slices.Clone(locations)}
}

// lastSent is where the zone's KEY last went, and in which lead.
func (b *keyPollBook) lastSent(zone ZoneName) keySent {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.init()
	return b.sent[canonZone(zone)]
}

// lastOffer is when the zone's key was last offered to the parent.
func (b *keyPollBook) lastOffer(zone ZoneName) time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.init()
	return b.offered[canonZone(zone)]
}

// setLost notes whether the zone's published KEY keyid is lost: no agent
// asked holds it.
func (b *keyPollBook) setLost(zone ZoneName, lost bool, keyid uint16) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.init()
	if lost {
		b.lost[canonZone(zone)] = keyid
	} else {
		delete(b.lost, canonZone(zone))
	}
}

// lostKey is the zone's published KEY that no agent asked holds, if the
// leader's last round found one.
func (b *keyPollBook) lostKey(zone ZoneName) (uint16, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.init()
	keyid, ok := b.lost[canonZone(zone)]
	return keyid, ok
}

// state is what the hold reads of the zone.
func (b *keyPollBook) state(zone ZoneName) (running int, unpublished bool, ended keyPollEnd) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.init()
	zone = canonZone(zone)
	return b.running[zone], b.unpublished[zone], b.ended[zone]
}

// renewalKeepsKey: the lead is the one the zone's key was polled in, in
// this process (polled: the poll that ended last, or one that runs in this
// lead), and the key is the zone's, published, and its only active key. A
// renewal then neither publishes the key again nor starts a poll, whatever
// that poll's outcome: a parent that has lost trust in the key shows as
// BADKEY at the next sync. A new lead (leadStart differs), a new or taken
// key, and a restart (nothing ended in this process) publish and poll. So
// does a renewal while another key is active: the set-up retires it, and
// the hold waits for that.
func renewalKeepsKey(zk *zoneKey, polled keyPollEnd, leadStart uint64) bool {
	return zk != nil && zk.held != nil && leadStart != 0 && polled.leadStart == leadStart &&
		polled.keyid == zk.held.keyid && len(zk.active) == 1 &&
		len(zk.published) == 1 && sameKey(zk.published[0], zk.held.key)
}

// zoneUsesKey: the zone syncs with its parent through its agents
// (parentsync=agent) and the parent advertises the DSYNC UPDATE scheme, or
// the parent's DSYNC records cannot be read yet (no resolver, a failed
// look-up). For the hold and the leader's set-up a parent not read is one
// that may take UPDATE: the sync waits, and the set-up publishes the key
// and polls, until a read says otherwise. Read as "no key", the set-up was
// skipped and the sync went out on whatever key was active (plan, step 7b).
// A parent known to take NOTIFY only needs no SIG(0) key.
func (conf *Config) zoneUsesKey(ctx context.Context, zone ZoneName) bool {
	uses, known := conf.zoneKeyUse(ctx, zone)
	return uses || !known
}

// zoneKeyUse says whether the parent takes UPDATE (uses), and whether that
// is known. known is false when the parent's DSYNC records could not be
// read (no resolver yet, a failed look-up). The key rounds then go on
// asking, and make no key; the hold and the set-up take the zone as one
// that uses a key (zoneUsesKey).
func (conf *Config) zoneKeyUse(ctx context.Context, zone ZoneName) (uses, known bool) {
	mpzd, ok := Zones.Get(string(zone))
	if !ok || mpzd == nil || mpzd.ZoneData == nil || !mpzd.Options[tdns.OptParentSync] {
		return false, true
	}
	if conf.Config == nil || conf.Config.Internal.ImrEngine == nil {
		return false, false
	}
	imr := &Imr{conf.Config.Internal.ImrEngine}
	res, err := imr.DsyncDiscovery(ctx, string(zone), false)
	if err != nil {
		return false, false
	}
	for _, d := range res.Rdata {
		if d != nil && d.Scheme == core.SchemeUpdate && d.Type == dns.TypeANY && d.Usable() {
			return true, true
		}
	}
	return false, true
}

// keyHoldReason says why the leader's sync of the zone waits for the zone's
// key, or "" when it does not. It reads the keystore and asks the resolver:
// never called under a lock of the catch-up tracker. It does not read tdns's
// cache of the keys it signs with (KeystoreSig0Cache), a map tdns keeps no
// lock around: only the syncher's own goroutine, where tdns signs, reads it
// (signingKeyCached).
func (conf *Config) keyHoldReason(ctx context.Context, zone ZoneName) string {
	_, why := conf.keyHold(ctx, zone)
	return why
}

// keyHold is keyHoldReason, and whether the zone uses a key at all.
func (conf *Config) keyHold(ctx context.Context, zone ZoneName) (uses bool, why string) {
	if !conf.zoneUsesKey(ctx, zone) {
		return false, ""
	}
	kdb := conf.zoneKeyDB(zone)
	if kdb == nil {
		return true, "not held"
	}
	zk, err := readZoneKey(kdb, zone)
	if err != nil || zk.held == nil {
		return true, "not held"
	}
	if len(zk.active) != 1 {
		return true, "signing key differs"
	}
	running, unpublished, ended := conf.InternalMp.keyPolls.state(zone)
	if running > 0 {
		return true, "poll running"
	}
	if unpublished {
		return true, "not published"
	}
	if parentHoldsKey(zk.held.parentState, conf.keyPolledInLead(zone, zk.held.keyid, ended)) {
		return true, "the parent has not taken the key"
	}
	return true, ""
}

// parentHoldsKey: tdns's record of the zone's key (parent_state) holds the
// leader's sync. The parent trusts the key: no hold. Any verdict the parent
// gave that is not trusted holds, as it did.
//
// The parent never gave a verdict on the key (0, or tdns's uninitialised
// sentinel): it holds until a poll of the key has run to its end in this
// lead (polledInLead), and then no longer. A parent that does not answer
// KeyState never gives a verdict, so after that poll the next sync tests the
// key (tdns-mp #404, ruling (a)): tdns records the key trusted when the
// parent answers that UPDATE with NOERROR, and a BADKEY starts tdns's
// re-bootstrap, which waits for the key to be served. The cost: that one
// sync may be signed with a key the parent has not verified yet, and only
// where the parent never says.
//
// Until that poll ends, a key with no verdict is one the parent has not been
// asked about yet: a key just made or taken up and published before its poll
// starts, or one whose poll a freeze held. A sync signed with it gets BADKEY
// (keys-k3).
func parentHoldsKey(state uint8, polledInLead bool) bool {
	switch state {
	case edns0.KeyStateTrusted:
		return false
	case 0, edns0.KeyStateUninitialized:
		return !polledInLead
	}
	return true
}

// keyPolledInLead: a poll of the zone's key keyid ran to its end in this
// process, in the lead this agent holds now (keyPolls' ended, as pollEnded
// notes it). A new lead, a restart, a poll the freeze held and a poll of
// another key do not count.
func (conf *Config) keyPolledInLead(zone ZoneName, keyid uint16, ended keyPollEnd) bool {
	lem := conf.InternalMp.LeaderElectionManager
	if lem == nil {
		return false
	}
	leadStart := lem.LeadStart(zone)
	return leadStart != 0 && ended.leadStart == leadStart && ended.keyid == keyid
}

// keyPending: this agent leads the zone, the zone uses a key, and this agent
// holds no key, or holds one whose last verdict from the parent, as tdns
// recorded it (parent_state), holds the sync (parentHoldsKey). While it is
// true every sync the leader asks for is held (keyHold), and the key rounds
// offer the key again (reofferZoneKey). Nothing is pending for a parent known
// to take no UPDATE (plan S14), or for a key the parent never gave a verdict
// on once a poll of it has run to its end in this lead (#404).
func (conf *Config) keyPending(ctx context.Context, zone ZoneName) bool {
	if lem := conf.InternalMp.LeaderElectionManager; lem == nil || !lem.IsLeader(zone) {
		return false
	}
	if !conf.zoneUsesKey(ctx, zone) {
		return false
	}
	kdb := conf.zoneKeyDB(zone)
	if kdb == nil {
		return true
	}
	zk, err := readZoneKey(kdb, zone)
	if err != nil || zk.held == nil {
		return true
	}
	_, _, ended := conf.InternalMp.keyPolls.state(zone)
	return parentHoldsKey(zk.held.parentState, conf.keyPolledInLead(zone, zk.held.keyid, ended))
}

// rolloverInZone: a key rollover is under way in the zone, at this provider
// or by the latest first-hand telling of a voting member, heard within the
// time a telling counts (S5a's predicate, as the thaw reads it).
func (conf *Config) rolloverInZone(zone string) bool {
	tm := conf.InternalMp.MPTransport
	if tm == nil {
		return false
	}
	if tm.rolloverAt(zone) {
		return true
	}
	voting := conf.InternalMp.Instructions.activeVoters(zone)
	timeout := leavingTimeoutFor(conf.MpConfig())
	for _, st := range tm.stamps.firstHand(canonicalName(zone)) {
		if st.Rollover && isAmong(voting, AgentId(st.identity)) && time.Since(st.heard) <= timeout {
			return true
		}
	}
	return false
}

// offerHeld holds the publication of the zone's key and its offers to the
// parent (the poll, and the bootstrap in it) while the zone is frozen, as
// syncHeld holds every other change (plan S6), except while a key rollover
// under way in the zone waits for the parent to trust the key (keyPending):
// the rollover's DS sync waits for the key, so holding its offers would
// leave the rollover and the thaw waiting for each other (design 3.1, 6;
// plan S14).
func (conf *Config) offerHeld(ctx context.Context, zone ZoneName) (held bool, why string) {
	if len(conf.zoneFrozen(string(zone))) > 0 && conf.rolloverInZone(string(zone)) && conf.keyPending(ctx, zone) {
		lgAgent.Info("the zone's SIG(0) key is offered during the transition: a rollover under way waits for the parent to trust it", "zone", zone)
		return false, ""
	}
	return conf.syncHeld(string(zone), syncOther)
}

// zoneKeyLine is the status of the zone's SIG(0) key at the leader, for
// `agent parentsync status`: LOST when its last round found the published
// KEY held by no agent asked, and while the parent does not trust the key
// held, that it was offered and not taken, or that the parent refuses it
// (decision 99). "" otherwise.
func (conf *Config) zoneKeyLine(ctx context.Context, zone ZoneName) string {
	if lem := conf.InternalMp.LeaderElectionManager; lem == nil || !lem.IsLeader(zone) {
		return ""
	}
	kdb := conf.zoneKeyDB(zone)
	if kdb == nil {
		return ""
	}
	zk, err := readZoneKey(kdb, zone)
	if err != nil {
		return ""
	}
	if zk.held == nil {
		if keyid, lost := conf.InternalMp.keyPolls.lostKey(zone); lost && len(zk.published) == 1 && zk.published[0].KeyTag() == keyid {
			return "LOST"
		}
		return ""
	}
	if !conf.keyPending(ctx, zone) {
		return ""
	}
	switch zk.held.parentState {
	case edns0.KeyStateRefused, edns0.KeyStateInvalid:
		return fmt.Sprintf("key %d: the parent refuses it (%s)", zk.held.keyid, edns0.KeyStateToString(zk.held.parentState))
	}
	if zk.held.creator == "leader-election" {
		return fmt.Sprintf("new key %d made and offered; the parent has not taken it yet", zk.held.keyid)
	}
	return fmt.Sprintf("key %d offered; the parent has not taken it yet", zk.held.keyid)
}

// holdForZoneKey holds the leader's sync of a multi-provider zone while the
// zone's key is not held, not the one tdns signs with, or still being
// bootstrapped: it marks the sync owed for the key, logs why (the first time
// and then once an hour), and reports that nothing is to be sent. The
// syncher calls it after the hold for the catch-up, in both arms; the
// explicit arm answers its caller at once. Never waits.
func (conf *Config) holdForZoneKey(ctx context.Context, ds tdns.DelegationSyncRequest) (held bool, why string) {
	if !mpLeaderSync(conf, ds) {
		return false, ""
	}
	zone := ZoneName(ds.ZoneName)
	uses, why := conf.keyHold(ctx, zone)
	if uses && why == "" && !conf.signingKeyCached(zone) {
		why = "signing key differs"
	}
	if why == "" {
		return false, ""
	}
	if t := conf.InternalMp.CatchUp; t != nil {
		t.oweForKey(zone)
	} else {
		b := &conf.InternalMp.keyPolls
		b.mu.Lock()
		b.init()
		b.owed[canonZone(zone)] = true
		b.mu.Unlock()
	}
	b := &conf.InternalMp.keyPolls
	b.mu.Lock()
	b.init()
	last := b.logged[canonZone(zone)]
	now := time.Now()
	logIt := now.Sub(last) >= time.Hour
	if logIt {
		b.logged[canonZone(zone)] = now
	}
	b.mu.Unlock()
	if logIt {
		lgAgent.Info("the sync with the parent waits for the zone's SIG(0) key", "zone", zone, "reason", why)
	}
	return true, why
}

// signingKeyCached: the key tdns signs the zone's UPDATE with, read through
// its cache as tdns reads it (GetSig0Keys), is the zone's only active key. A
// cache that still holds a retired key (tdns #943) is cleared once, and read
// again. Called on the syncher's goroutine only, where tdns signs: the cache
// is a map tdns keeps no lock around.
func (conf *Config) signingKeyCached(zone ZoneName) bool {
	kdb := conf.zoneKeyDB(zone)
	if kdb == nil {
		return false
	}
	active, err := activeSig0Rows(kdb, zone)
	if err != nil || len(active) != 1 {
		return false
	}
	for try := 0; try < 2; try++ {
		sak, err := kdb.GetSig0Keys(dns.Fqdn(string(zone)), tdns.Sig0StateActive)
		if err == nil && sak != nil && len(sak.Keys) > 0 && sak.Keys[0].KeyId == active[0].keyid {
			return true
		}
		delete(kdb.KeystoreSig0Cache, dns.Fqdn(string(zone))+"+"+tdns.Sig0StateActive)
	}
	return false
}

// releaseKeyHold asks for the sync held for the zone's key, when the key's
// hold is over. The catch-up's hold, if any, keeps it owed. Called outside
// every lock of the tracker's.
func (conf *Config) releaseKeyHold(ctx context.Context, zone ZoneName) {
	if why := conf.keyHoldReason(ctx, zone); why != "" {
		return
	}
	if t := conf.InternalMp.CatchUp; t != nil {
		if t.releaseKeyOwed(zone) {
			lgAgent.Info("the zone's SIG(0) key is held and bootstrapped, asking for the sync that waited", "zone", zone)
			t.askOwed(ctx, zone)
		}
		return
	}
	b := &conf.InternalMp.keyPolls
	b.mu.Lock()
	b.init()
	owed := b.owed[canonZone(zone)]
	delete(b.owed, canonZone(zone))
	b.mu.Unlock()
	if owed {
		lgAgent.Info("the zone's SIG(0) key is held and bootstrapped, asking for the sync that waited", "zone", zone)
		conf.askOwedDelegationSync(ctx, zone)
	}
}

// retestKeyHolds releases every key hold that is over: the backstop, from
// the 30 s ticker.
func (conf *Config) retestKeyHolds(ctx context.Context) {
	zones := conf.InternalMp.CatchUp.keyOwedZones()
	b := &conf.InternalMp.keyPolls
	b.mu.Lock()
	b.init()
	for zone := range b.owed {
		zones = append(zones, zone)
	}
	b.mu.Unlock()
	for _, zone := range zones {
		conf.releaseKeyHold(ctx, zone)
	}
}

// retestKeyHoldsInBackground runs retestKeyHolds on a goroutine of its own,
// one at a time.
func (conf *Config) retestKeyHoldsInBackground(ctx context.Context) {
	b := &conf.InternalMp.keyPolls
	if !b.retesting.CompareAndSwap(false, true) {
		return
	}
	b.goroutines.Add(1)
	go func() {
		defer b.goroutines.Done()
		defer b.retesting.Store(false)
		conf.retestKeyHolds(ctx)
	}()
}

// launchKeyPoll starts the poll of the zone's key with its parent, counted in
// keyPolls until it returns; a token, when given, is the count the set-up
// took before it made or took the key. The sync of the zone waits while the
// poll runs, and when the last poll of the zone ends the sync that waited is
// asked for. The operator's parentsync-bootstrap starts its poll here too.
func (conf *Config) launchKeyPoll(ctx context.Context, tk *keyPollToken, zone ZoneName, keyName string, keyid uint16, algorithm uint8) {
	b := &conf.InternalMp.keyPolls
	if tk == nil {
		tk = b.begin(zone)
	}
	tk.handed = true
	var leadStart uint64
	if lem := conf.InternalMp.LeaderElectionManager; lem != nil {
		leadStart = lem.LeadStart(zone)
	}
	b.mu.Lock()
	b.init()
	b.offered[canonZone(zone)] = time.Now()
	polls := b.polling[canonZone(zone)]
	if polls == nil {
		polls = map[keyPollEnd]int{}
		b.polling[canonZone(zone)] = polls
	}
	polls[keyPollEnd{keyid, leadStart}]++
	b.mu.Unlock()
	b.goroutines.Add(1)
	go func() {
		defer b.goroutines.Done()
		held := false
		defer func() {
			// finished: this agent still leads the zone in the lead the
			// poll started in, and the poll ran: one the freeze held is
			// polled at the take-up (plan S6)
			finished := !held
			if lem := conf.InternalMp.LeaderElectionManager; lem != nil {
				finished = finished && leadStart != 0 && lem.LeadStart(zone) == leadStart
			}
			if left := b.pollEnded(zone, keyid, leadStart, finished); left == 0 {
				conf.releaseKeyHold(ctx, zone)
			}
		}()
		held = conf.ParentSyncAfterKeyPublication(ctx, zone, keyName, keyid, algorithm)
	}()
}
