/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdnsmp

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/johanix/tdns-transport/v2/transport"
	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// The leader's roll of the zone's SIG(0) key (plan S17a).
//
// tdns's RolloverSig0KeyWithParent makes a new key at each call, so its
// phases cannot be resumed, and it publishes the KEY itself, not through the
// combiner. The roll is built here from tdns's exported pieces instead, one
// phase at a time, each kept on disk (MPSig0Rolls):
//
//  1. made: the new key is made at the leader and kept published, not
//     active. The leader keeps one active key (step 7b), and tdns signs with
//     the first active one.
//  2. added: the parent took an UPDATE adding the new key, signed with the
//     old one.
//  3. published: a KeyState inquiry says the parent trusts the new key; its
//     KEY is published as the leader's replace (S14). From here the
//     leader's zone key is the new one (readZoneKey), which the leader hands
//     over, while the old key still signs.
//  4. The voting members ask for the key (keyCheck) and import it, which
//     retires the old one there. The leader waits for the KEY's
//     confirmations, members with no role with S12's time-out.
//  5. activated: the new key active and the old one retired at the leader;
//     then the parent takes an UPDATE deleting the old key, signed with the
//     new one, and the roll is done.
//
// A failed phase is tried again after multi-provider.transitions.roll-retry,
// and the status says so. A failed add leaves the old key in use; until a
// failed delete goes through, the parent trusts both keys. The roll is held
// while the zone is frozen, except as a step of the reconciliation.
//
// It is finished from what is in place, as S12 plans. A roll whose agent
// another one now leads ends there as a member's keys would (endRollHere),
// and any leader deletes at the parent the zone's retired keys it holds
// that the parent still trusts (sweepRetiredKeys): step 5's delete, by
// whichever leader holds the old key retired.

const (
	rollOwed      = "owed" // a removal owes it (S17b): the new key is not made yet
	rollMade      = "made"
	rollAdded     = "added"
	rollPublished = "published"
	rollActivated = "activated"
	rollDone      = "done"
	// the take-up's new key (plan S20, takeUpKey): made published at the
	// step that takes the parent sync up, made active once it is served,
	// then offered; the record goes when the step is no longer taken
	rollTakeUp = "take-up"
)

// sig0Roll is one roll, as MPSig0Rolls holds it.
type sig0Roll struct {
	zone     ZoneName
	phase    string
	oldKeyid uint16
	newKeyid uint16
	started  time.Time
	nextTry  time.Time
	failures int
	lastErr  string
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func timeOrZero(s int64) time.Time {
	if s == 0 {
		return time.Time{}
	}
	return time.Unix(s, 0)
}

// loadRoll is the zone's roll, nil when none runs. A keystore with no table
// of rolls holds none.
func loadRoll(kdb *tdns.KeyDB, zone ZoneName) (*sig0Roll, error) {
	row := kdb.QueryRow(`SELECT phase, oldkeyid, newkeyid, started, nexttry, failures, lasterr FROM MPSig0Rolls WHERE zonename = ?`,
		canonicalName(string(zone)))
	r := &sig0Roll{zone: canonZone(zone)}
	var oldKeyid, newKeyid int
	var started, nextTry int64
	err := row.Scan(&r.phase, &oldKeyid, &newKeyid, &started, &nextTry, &r.failures, &r.lastErr)
	switch {
	case errors.Is(err, sql.ErrNoRows), err != nil && strings.Contains(err.Error(), "no such table"):
		return nil, nil
	case err != nil:
		return nil, err
	}
	r.oldKeyid, r.newKeyid = uint16(oldKeyid), uint16(newKeyid)
	r.started, r.nextTry = timeOrZero(started), timeOrZero(nextTry)
	return r, nil
}

// saveRoll writes the roll, creating the table on first use.
func saveRoll(kdb *tdns.KeyDB, r *sig0Roll) error {
	hdb := NewHsyncDB(kdb)
	hdb.Lock()
	defer hdb.Unlock()
	if _, err := hdb.DB.Exec(HsyncTables["MPSig0Rolls"]); err != nil {
		return fmt.Errorf("the table of SIG(0) key rolls: %w", err)
	}
	_, err := hdb.DB.Exec(`INSERT OR REPLACE INTO MPSig0Rolls (zonename, phase, oldkeyid, newkeyid, started, nexttry, failures, lasterr) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		canonicalName(string(r.zone)), r.phase, r.oldKeyid, r.newKeyid, unixOrZero(r.started), unixOrZero(r.nextTry), r.failures, r.lastErr)
	if err != nil {
		return fmt.Errorf("keeping the roll of %s's SIG(0) key: %w", r.zone, err)
	}
	return nil
}

func deleteRoll(kdb *tdns.KeyDB, zone ZoneName) error {
	hdb := NewHsyncDB(kdb)
	hdb.Lock()
	defer hdb.Unlock()
	_, err := hdb.DB.Exec(`DELETE FROM MPSig0Rolls WHERE zonename = ?`, canonicalName(string(zone)))
	return err
}

// rollZones are the zones with a roll in kdb.
func rollZones(kdb *tdns.KeyDB) []ZoneName {
	rows, err := kdb.Query(`SELECT zonename FROM MPSig0Rolls`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []ZoneName
	for rows.Next() {
		var z string
		if rows.Scan(&z) == nil {
			out = append(out, ZoneName(z))
		}
	}
	return out
}

// rollingKey is the new key of the zone's roll, kept published at the
// leader, while the roll is "added" or "published"; sent: its KEY has gone
// out ("published"). In "added" the KEY may have gone out before the phase
// was written, which the zone's copy shows. A roll that cannot be read is an
// error: it says nothing of which key is the zone's.
func rollingKey(kdb *tdns.KeyDB, zone ZoneName) (key *sig0Row, sent bool, err error) {
	r, err := loadRoll(kdb, zone)
	if err != nil || r == nil || (r.phase != rollAdded && r.phase != rollPublished && r.phase != rollTakeUp) {
		return nil, false, err
	}
	return sig0RowByID(kdb, zone, tdns.Sig0StatePublished, r.newKeyid), r.phase == rollPublished || r.phase == rollTakeUp, nil
}

func sig0RowByID(kdb *tdns.KeyDB, zone ZoneName, state string, keyid uint16) *sig0Row {
	k, _ := sig0RowByIDErr(kdb, zone, state, keyid)
	return k
}

// sig0RowByIDErr is sig0RowByID with the error of a read that failed, which
// says nothing of whether the key is there.
func sig0RowByIDErr(kdb *tdns.KeyDB, zone ZoneName, state string, keyid uint16) (*sig0Row, error) {
	rows, err := sig0Rows(kdb, zone, state)
	if err != nil {
		return nil, err
	}
	for i := range rows {
		if rows[i].keyid == keyid && rows[i].key != nil {
			return &rows[i], nil
		}
	}
	return nil, nil
}

// rollBook: the rolls a pass runs for, one at a time per zone, and their
// goroutines. A leaf lock.
type rollBook struct {
	mu      sync.Mutex
	running map[ZoneName]bool
	swept   map[ZoneName]time.Time // the last sweep of retired keys
	// sweepOwed: the zones whose last sweep left a retired key to ask
	// about or delete, which the tick sweeps again (rollsDue)
	sweepOwed  map[ZoneName]bool
	goroutines sync.WaitGroup
}

// sweepDue notes a sweep of the zone's retired keys now, unless one ran
// within every.
func (b *rollBook) sweepDue(zone ZoneName, every time.Duration) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.swept == nil {
		b.swept = map[ZoneName]time.Time{}
	}
	zone = canonZone(zone)
	if last, ok := b.swept[zone]; ok && time.Since(last) < every {
		return false
	}
	b.swept[zone] = time.Now()
	return true
}

// oweSweep notes whether the zone's retired keys are left to sweep again.
func (b *rollBook) oweSweep(zone ZoneName, owed bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sweepOwed == nil {
		b.sweepOwed = map[ZoneName]bool{}
	}
	if owed {
		b.sweepOwed[canonZone(zone)] = true
	} else {
		delete(b.sweepOwed, canonZone(zone))
	}
}

// sweepsOwed are the zones left to sweep again.
func (b *rollBook) sweepsOwed() []ZoneName {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []ZoneName
	for zone := range b.sweepOwed {
		out = append(out, zone)
	}
	return out
}

func (b *rollBook) claim(zone ZoneName) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.running == nil {
		b.running = map[ZoneName]bool{}
	}
	zone = canonZone(zone)
	if b.running[zone] {
		return false
	}
	b.running[zone] = true
	return true
}

func (b *rollBook) release(zone ZoneName) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.running, canonZone(zone))
}

// wait returns when every pass started has ended.
func (b *rollBook) wait() { b.goroutines.Wait() }

// rollKEYBook: the distribution of each roll's new KEY, and the final word
// of each of its recipients (the transport's confirmations). A leaf lock.
type rollKEYBook struct {
	mu    sync.Mutex
	zones map[ZoneName]*rollKEY
}

type rollKEY struct {
	distID   string
	expected []string
	since    time.Time
	heard    map[string]rollWord
}

type rollWord struct {
	status  string
	message string
}

// expect books a KEY sent to these recipients under distID.
func (b *rollKEYBook) expect(zone ZoneName, distID string, expected []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.zones == nil {
		b.zones = map[ZoneName]*rollKEY{}
	}
	b.zones[canonZone(zone)] = &rollKEY{distID: distID, expected: expected, since: time.Now(), heard: map[string]rollWord{}}
}

// heard notes a recipient's final word on a roll's KEY; a PENDING, and a
// word from a recipient at another active serial (rule 6), are no final
// word.
func (b *rollKEYBook) heard(distID, sender, status, message string, notYet bool) {
	if status == "PENDING" || notYet {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, k := range b.zones {
		if k.distID == distID {
			k.heard[canonicalName(sender)] = rollWord{status: status, message: message}
		}
	}
}

// state is a copy of the zone's booked KEY.
func (b *rollKEYBook) state(zone ZoneName) (rollKEY, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k, ok := b.zones[canonZone(zone)]
	if !ok {
		return rollKEY{}, false
	}
	c := *k
	c.heard = map[string]rollWord{}
	for r, w := range k.heard {
		c.heard[r] = w
	}
	return c, true
}

func (b *rollKEYBook) forget(zone ZoneName) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.zones, canonZone(zone))
}

// rollParent is what the roll asks of the zone's parent; a test stands in
// for it (InternalMp.rollParent).
type rollParent interface {
	// update sends an UPDATE of the zone's KEY at the parent, signed with
	// signer, and returns the parent's rcode
	update(ctx context.Context, zone ZoneName, adds, removes []dns.RR, signer *tdns.PrivateKeyCache) (int, error)
	// keyState is the parent's word on the key, by a KeyState inquiry
	keyState(ctx context.Context, zone ZoneName, keyid uint16) (uint8, error)
}

// tdnsParent asks the parent through tdns, under the zone's parent context
// (S7).
type tdnsParent struct{ conf *Config }

func (p tdnsParent) update(ctx context.Context, zone ZoneName, adds, removes []dns.RR, signer *tdns.PrivateKeyCache) (int, error) {
	mpzd, ok := Zones.Get(string(zone))
	if !ok || mpzd == nil || mpzd.ZoneData == nil {
		return 0, fmt.Errorf("zone %s not found", zone)
	}
	if p.conf.Config == nil || p.conf.Config.Internal.ImrEngine == nil {
		return 0, fmt.Errorf("no resolver to find the parent's UPDATE target")
	}
	parent, err := mpzd.ZoneData.ResolveParent()
	if err != nil {
		return 0, err
	}
	runCtx, done := p.conf.delegationSyncRun(ctx, string(zone))
	defer done()
	target, err := p.conf.Config.Internal.ImrEngine.LookupDSYNCTarget(runCtx, string(zone), dns.TypeANY, core.SchemeUpdate)
	if err != nil {
		return 0, fmt.Errorf("the parent's DSYNC UPDATE target: %w", err)
	}
	m, err := tdns.CreateUpdate(parent, adds, removes)
	if err != nil {
		return 0, err
	}
	m, err = tdns.SignMsg(*m, string(zone), &tdns.Sig0ActiveKeys{Keys: []*tdns.PrivateKeyCache{signer}})
	if err != nil {
		return 0, err
	}
	rcode, _, err := tdns.SendUpdate(runCtx, m, parent, target.Addresses)
	return rcode, err
}

func (p tdnsParent) keyState(ctx context.Context, zone ZoneName, keyid uint16) (uint8, error) {
	if p.conf.Config == nil || p.conf.Config.Internal.ImrEngine == nil {
		return 0, fmt.Errorf("no resolver to ask the parent")
	}
	runCtx, done := p.conf.delegationSyncRun(ctx, string(zone))
	defer done()
	state, _, _, err := queryParentKeyStateDetailed(runCtx, NewHsyncDB(p.conf.zoneKeyDB(zone)), &Imr{p.conf.Config.Internal.ImrEngine}, string(zone), keyid)
	return state, err
}

func (conf *Config) rollParentOf() rollParent {
	if p := conf.InternalMp.rollParent; p != nil {
		return p
	}
	return tdnsParent{conf: conf}
}

// keyCache is the row's key, to sign with.
func keyCache(r *sig0Row) (*tdns.PrivateKeyCache, error) {
	if r == nil {
		return nil, fmt.Errorf("no such key")
	}
	return tdns.PrepareKeyCache(r.privatekey, r.keyrr)
}

// addKeyAtParent asks the parent to add newKey, signed with signer.
func (conf *Config) addKeyAtParent(ctx context.Context, zone ZoneName, newKey *dns.KEY, signer *sig0Row) error {
	return conf.keyUpdateAtParent(ctx, zone, []dns.RR{newKey}, nil, signer, "add", newKey.KeyTag())
}

// deleteKeyAtParent asks the parent to delete oldKey, signed with signer: a
// function of its own, which S20 uses too.
func (conf *Config) deleteKeyAtParent(ctx context.Context, zone ZoneName, oldKey *dns.KEY, signer *sig0Row) error {
	return conf.keyUpdateAtParent(ctx, zone, nil, []dns.RR{oldKey}, signer, "delete", oldKey.KeyTag())
}

func (conf *Config) keyUpdateAtParent(ctx context.Context, zone ZoneName, adds, removes []dns.RR, signer *sig0Row, what string, keyid uint16) error {
	pkc, err := keyCache(signer)
	if err != nil {
		return fmt.Errorf("the key to sign the %s of key %d with: %w", what, keyid, err)
	}
	rcode, err := conf.rollParentOf().update(ctx, zone, adds, removes, pkc)
	if err != nil {
		return fmt.Errorf("the %s of key %d at the parent: %w", what, keyid, err)
	}
	if rcode != dns.RcodeSuccess {
		return fmt.Errorf("the parent refused the %s of key %d: %s", what, keyid, dns.RcodeToString[rcode])
	}
	return nil
}

// startSig0Roll starts the roll of the zone's key at this agent, which leads
// the zone and holds the key the parent trusts: the new key is made, and the
// first pass runs in the background. It returns the new key's id.
func (conf *Config) startSig0Roll(ctx context.Context, zone ZoneName, alg uint8) (uint16, error) {
	if !votesIn(instructionsFor(zone), conf.localAgentID()) {
		return 0, fmt.Errorf("this agent does not vote in zone %s", zone)
	}
	if lem := conf.InternalMp.LeaderElectionManager; lem == nil || !lem.IsLeader(zone) {
		return 0, fmt.Errorf("this agent does not lead zone %s", zone)
	}
	if uses, known := conf.zoneKeyUse(ctx, zone); !known {
		return 0, fmt.Errorf("whether the parent of %s takes UPDATE is not known yet", zone)
	} else if !uses {
		return 0, fmt.Errorf("the parent of %s takes no UPDATE: the zone has no SIG(0) key to roll", zone)
	}
	kdb := conf.zoneKeyDB(zone)
	if kdb == nil {
		return 0, fmt.Errorf("no keystore for zone %s", zone)
	}
	if alg == 0 {
		alg = parentSyncKeygenAlgorithm()
	}
	var newKeyid, oldKeyid uint16
	err := conf.keySetupLocked(zone, func() error {
		r, err := loadRoll(kdb, zone)
		switch {
		case err != nil:
			return fmt.Errorf("the roll of the SIG(0) key of %s cannot be read: %w", zone, err)
		case r != nil:
			return fmt.Errorf("a roll of the SIG(0) key of %s is under way (%s, new key %d)", zone, r.phase, r.newKeyid)
		}
		if oldKeyid, newKeyid, err = makeRolledKey(kdb, zone, alg); err != nil {
			return err
		}
		return saveRoll(kdb, &sig0Roll{zone: zone, phase: rollMade, oldKeyid: oldKeyid, newKeyid: newKeyid, started: time.Now()})
	})
	if err != nil {
		return 0, err
	}
	lgAgent.Info("rolling the zone's SIG(0) key", "zone", zone, "phase", rollMade, "old", oldKeyid, "new", newKeyid)
	conf.rollInBackground(ctx, zone)
	return newKeyid, nil
}

// makeRolledKey makes the roll's new key at this agent, which must hold the
// zone's one active key, trusted by the parent; under the zone's key-setup
// lock. It returns the old key's id and the new one's.
func makeRolledKey(kdb *tdns.KeyDB, zone ZoneName, alg uint8) (oldKeyid, newKeyid uint16, err error) {
	zk, err := readZoneKey(kdb, zone)
	switch {
	case err != nil:
		return 0, 0, fmt.Errorf("the SIG(0) keys of %s cannot be read: %w", zone, err)
	case zk.several():
		return 0, 0, fmt.Errorf("zone %s publishes several SIG(0) KEYs; an operator has to leave one", zone)
	case zk.held == nil || zk.held.key == nil:
		return 0, 0, fmt.Errorf("this agent does not hold the SIG(0) key of zone %s", zone)
	case len(zk.active) != 1:
		return 0, 0, fmt.Errorf("zone %s has %d active SIG(0) keys", zone, len(zk.active))
	case zk.held.parentState != edns0.KeyStateTrusted:
		return 0, 0, fmt.Errorf("this agent has no record that the parent trusts the SIG(0) key %d of zone %s", zk.held.keyid, zone)
	}
	newKeyid, err = makePublishedKey(kdb, zone, alg, "sig0-roll")
	if err != nil {
		return 0, 0, err
	}
	return zk.held.keyid, newKeyid, nil
}

// makePublishedKey makes a new SIG(0) key for the zone, kept published, not
// active: tdns signs with the first active key.
func makePublishedKey(kdb *tdns.KeyDB, zone ZoneName, alg uint8, creator string) (uint16, error) {
	resp, err := sig0KeyMgmtRetried(kdb, tdns.KeystorePost{
		Command:    "sig0-mgmt",
		SubCommand: "generate",
		Zone:       string(zone),
		Keyname:    string(zone),
		Algorithm:  alg,
		State:      tdns.Sig0StatePublished,
		Creator:    creator,
	})
	if err == nil && resp != nil && resp.Error {
		err = fmt.Errorf("%s", resp.ErrorMsg)
	}
	if err == nil && (resp == nil || resp.GeneratedSig0Key == nil) {
		err = fmt.Errorf("the keystore returned no key")
	}
	if err != nil {
		return 0, fmt.Errorf("the new SIG(0) key of %s: %w", zone, err)
	}
	return resp.GeneratedSig0Key.KeyRR.KeyTag(), nil
}

// oweRoll keeps the roll of the zone's key as owed, on disk, unless a roll is
// under way: a removal's obligation, not a gate (design 5.2, plan S17b). The
// passes make the new key, on the roll's own schedule, and find whether the
// zone uses a key at all. An agent that loses the lead ends it (endRollHere),
// and the new leader owes its own. It reports whether the debt is kept: one
// that is not is owed again at the next turn.
func (conf *Config) oweRoll(zone ZoneName) bool {
	// the debt first: it outlives this agent's lead and its roll
	kept := true
	if err := conf.InternalMp.Instructions.noteRollDebt(string(zone), time.Now(), time.Time{}); err != nil {
		lgAgent.Error("the roll owed could not be kept with the zone's serials", "zone", zone, "err", err)
		kept = false
	}
	kdb := conf.zoneKeyDB(zone)
	if kdb == nil {
		return kept
	}
	err := conf.keySetupLocked(zone, func() error {
		if r, err := loadRoll(kdb, zone); err != nil || r != nil {
			return err
		}
		return saveRoll(kdb, &sig0Roll{zone: zone, phase: rollOwed, started: time.Now()})
	})
	if err != nil {
		lgAgent.Error("the roll a removal owes could not be kept", "zone", zone, "err", err)
		return kept
	}
	lgAgent.Info("rolling the zone's SIG(0) key", "zone", zone, "phase", rollOwed)
	return kept
}

// rollDebtTurn is the zone's owed roll at this agent's turn (plan S17b; the
// project owner, 2026-11-05): an owed roll outlives the removal and the lead
// until it is done. Each voting member's first-hand telling of a roll owed or
// done is kept (noteRollDebt); a leader with a roll owed and none on its disk
// owes it itself; and a roll owed for more than twice roll-retry is warned of,
// once an hour.
func (conf *Config) rollDebtTurn(zone string) {
	s := conf.InternalMp.Instructions
	if s == nil {
		return
	}
	if tm := conf.InternalMp.MPTransport; tm != nil && tm.stamps != nil {
		voters := s.activeVoters(zone)
		told := tm.stamps.firstHand(canonicalName(zone))
		// the newest roll done told first: a roll owed after it stands
		// whichever member tells which, and in whatever order they are read
		var newest time.Time
		for _, st := range told {
			if st.RollDone.After(newest) && isAmong(voters, AgentId(st.identity)) {
				newest = st.RollDone
			}
		}
		if err := s.noteRollDebt(zone, time.Time{}, newest); err != nil {
			lgAgent.Error("a member's roll done could not be kept", "zone", zone, "err", err)
		}
		for _, st := range told {
			if st.RollOwed.IsZero() && st.RollDone.IsZero() || !isAmong(voters, AgentId(st.identity)) {
				continue
			}
			if err := s.noteRollDebt(zone, st.RollOwed, st.RollDone); err != nil {
				lgAgent.Error("a member's roll owed or done could not be kept", "zone", zone, "member", st.identity, "err", err)
			}
		}
	}
	owed, _ := s.rollDebt(zone)
	if owed.IsZero() {
		return
	}
	z := ZoneName(zone)
	if lem := conf.InternalMp.LeaderElectionManager; lem != nil && lem.IsLeader(z) {
		conf.resumeOwedRoll(z)
	}
	if time.Since(owed) > 2*rollRetryFor(conf.MpConfig()) && conf.InternalMp.keyLogs.due("roll owed "+zone) {
		lgAgent.Warn("the roll of the zone's SIG(0) key has been owed for more than twice roll-retry", "zone", zone,
			"since", owed.UTC().Format(time.RFC3339))
	}
}

// resumeOwedRoll has a leader owe the roll that the zone's debt holds, with
// none on its disk. It looks under the zone's key setup, where a pass that
// ends the roll notes it done and forgets it (rollPass): a roll ended as the
// turn looks is not owed again.
func (conf *Config) resumeOwedRoll(zone ZoneName) {
	kdb := conf.zoneKeyDB(zone)
	if kdb == nil {
		return
	}
	owes := false
	err := conf.keySetupLocked(zone, func() error {
		if owed, _ := conf.InternalMp.Instructions.rollDebt(string(zone)); owed.IsZero() {
			return nil
		}
		if r, err := loadRoll(kdb, zone); err != nil || r != nil {
			return err
		}
		owes = true
		return saveRoll(kdb, &sig0Roll{zone: zone, phase: rollOwed, started: time.Now()})
	})
	if err != nil {
		lgAgent.Error("the roll owed could not be kept", "zone", zone, "err", err)
		return
	}
	if owes {
		lgAgent.Info("rolling the zone's SIG(0) key", "zone", zone, "phase", rollOwed)
	}
}

// rollCause is why a pass of the zone's roll runs: a step's own while a
// removal is under way (plan S17b), and otherwise held by a freeze.
func (conf *Config) rollCause(zone ZoneName) syncCause {
	if len(conf.InternalMp.Instructions.removalIdentities(string(zone))) > 0 {
		return syncStep
	}
	return syncOther
}

// rollInBackground runs a pass of the zone's roll on a goroutine of its own,
// unless one runs.
func (conf *Config) rollInBackground(ctx context.Context, zone ZoneName) {
	b := &conf.InternalMp.sig0Rolls
	if !b.claim(zone) {
		return
	}
	b.goroutines.Add(1)
	go func() {
		defer b.goroutines.Done()
		defer b.release(zone)
		conf.rollPass(ctx, zone, conf.rollCause(zone))
	}()
}

// rollOnce runs a pass of the zone's roll here, unless one runs: it reports
// whether it ran.
func (conf *Config) rollOnce(ctx context.Context, zone ZoneName, cause syncCause) bool {
	b := &conf.InternalMp.sig0Rolls
	if !b.claim(zone) {
		return false
	}
	defer b.release(zone)
	conf.rollPass(ctx, zone, cause)
	return true
}

// rollsDue runs a pass of every roll in the agent's keystores, its own and
// each zone's (zoneKeyDB): the backstop, from the 30 s ticker, which carries
// a roll waiting for its members and one whose retry is due. It sweeps again
// each zone whose last sweep left a retired key (sweepRetiredKeys), at most
// every roll-retry.
func (conf *Config) rollsDue(ctx context.Context) {
	for _, zone := range conf.InternalMp.sig0Rolls.sweepsOwed() {
		conf.sweepInBackground(ctx, zone)
	}
	seen := map[*tdns.KeyDB]bool{}
	var kdbs []*tdns.KeyDB
	add := func(kdb *tdns.KeyDB) {
		if kdb != nil && !seen[kdb] {
			seen[kdb] = true
			kdbs = append(kdbs, kdb)
		}
	}
	if conf.Config != nil {
		add(conf.Config.Internal.KeyDB)
	}
	for _, zd := range tdns.Zones.Items() {
		if zd != nil {
			add(zd.KeyDB)
		}
	}
	for _, kdb := range kdbs {
		for _, zone := range rollZones(kdb) {
			conf.rollInBackground(ctx, zone)
		}
	}
}

// rollPass takes the zone's roll as far as it goes now: phase by phase,
// until one waits or fails. Held while the zone is frozen, unless cause is
// a step of the reconciliation (S17b), and while this agent does not lead
// the zone.
func (conf *Config) rollPass(ctx context.Context, zone ZoneName, cause syncCause) {
	kdb := conf.zoneKeyDB(zone)
	if kdb == nil {
		return
	}
	for ctx.Err() == nil {
		r, err := loadRoll(kdb, zone)
		if err != nil || r == nil {
			return
		}
		if lem := conf.InternalMp.LeaderElectionManager; lem == nil || !lem.IsLeader(zone) {
			// another agent leads, by the group's election or the zone's:
			// the roll ends here; with no leader known yet it waits
			if lem != nil {
				if leader, ok := lem.ZoneLeader(zone); ok && !sameName(string(leader), string(conf.localAgentID())) {
					conf.endRollHere(kdb, r, "another agent leads the zone, "+string(leader))
				}
			}
			return
		}
		// the take-up's key is the step's to carry, and its record ends
		// with the step
		if r.phase == rollTakeUp {
			if !conf.parentSyncTakenUp(string(zone)) {
				conf.endRollHere(kdb, r, "the step that took the parent sync up is over")
			}
			return
		}
		if cause != syncStep && len(conf.zoneFrozen(string(zone))) > 0 {
			return
		}
		if time.Now().Before(r.nextTry) {
			return
		}
		rollBeforeKeySetup(zone)
		var next string
		_ = conf.keySetupLocked(zone, func() error {
			// a freeze or a lead move while the pass waited for the lock
			// holds the step too; the next pass takes it up. That narrows
			// the window, and does not close it: a freeze is not taken
			// under this lock
			if lem := conf.InternalMp.LeaderElectionManager; lem == nil || !lem.IsLeader(zone) {
				return nil
			}
			if cause != syncStep && len(conf.zoneFrozen(string(zone))) > 0 {
				return nil
			}
			next, err = conf.rollStep(ctx, kdb, r)
			return nil
		})
		if err != nil {
			retry := rollRetryFor(conf.MpConfig())
			r.failures++
			r.lastErr = err.Error()
			r.nextTry = time.Now().Add(retry)
			if serr := saveRoll(kdb, r); serr != nil {
				lgAgent.Error("the roll of the zone's SIG(0) key could not be kept", "zone", zone, "err", serr)
			}
			lgAgent.Warn("the roll of the zone's SIG(0) key failed, trying again", "zone", zone, "phase", r.phase, "in", retry, "err", err)
			return
		}
		switch next {
		case "":
			return // waiting
		case rollDone:
			// under the zone's key setup, as resumeOwedRoll looks: it finds
			// the roll on disk or the debt ended
			var nerr, derr error
			_ = conf.keySetupLocked(zone, func() error {
				nerr = conf.InternalMp.Instructions.noteRollDebt(string(zone), time.Time{}, time.Now())
				derr = deleteRoll(kdb, zone)
				return nil
			})
			if derr != nil {
				lgAgent.Error("the roll of the zone's SIG(0) key is done but could not be forgotten", "zone", zone, "err", derr)
			}
			if nerr != nil {
				lgAgent.Error("the roll done could not be kept with the zone's serials", "zone", zone, "err", nerr)
			}
			lgAgent.Info("rolling the zone's SIG(0) key", "zone", zone, "phase", rollDone, "old", r.oldKeyid, "new", r.newKeyid)
			return
		}
		r.phase, r.failures, r.lastErr, r.nextTry = next, 0, "", time.Time{}
		if err := saveRoll(kdb, r); err != nil {
			lgAgent.Error("the roll of the zone's SIG(0) key could not be kept", "zone", zone, "err", err)
			return
		}
		lgAgent.Info("rolling the zone's SIG(0) key", "zone", zone, "phase", next, "old", r.oldKeyid, "new", r.newKeyid)
	}
}

// rollBeforeKeySetup runs in a pass after its checks and before it waits for
// the key-setup lock: the window a freeze or a lead move can land in. A test
// puts one there.
var rollBeforeKeySetup = func(zone ZoneName) {}

// rollStep does the roll's next phase, under the zone's key-setup lock. It
// returns the phase reached, "" while it waits, or an error for a retry.
func (conf *Config) rollStep(ctx context.Context, kdb *tdns.KeyDB, r *sig0Roll) (string, error) {
	zone := r.zone
	switch r.phase {
	case rollOwed:
		switch uses, known := conf.zoneKeyUse(ctx, zone); {
		case !known:
			return "", fmt.Errorf("whether the parent of %s takes UPDATE is not known yet", zone)
		case !uses:
			lgAgent.Info("the zone has no SIG(0) key to roll: its parent takes no UPDATE", "zone", zone)
			return rollDone, nil
		}
		// A leader whose key has no recorded word from the parent yet (one it
		// imported, say) waits for it, with no try counted: its offers in this
		// lead ask the parent, and the ticker passes the roll again (rollsDue)
		if conf.keyPending(ctx, zone) {
			return "", nil
		}
		oldKeyid, newKeyid, err := makeRolledKey(kdb, zone, parentSyncKeygenAlgorithm())
		if err != nil {
			return "", err
		}
		r.oldKeyid, r.newKeyid = oldKeyid, newKeyid
		return rollMade, nil

	case rollMade:
		oldKey := sig0RowByID(kdb, zone, tdns.Sig0StateActive, r.oldKeyid)
		newKey := sig0RowByID(kdb, zone, tdns.Sig0StatePublished, r.newKeyid)
		if oldKey == nil || newKey == nil {
			return "", fmt.Errorf("the keystore holds key %d active and key %d published no more", r.oldKeyid, r.newKeyid)
		}
		if err := conf.addKeyAtParent(ctx, zone, newKey.key, oldKey); err != nil {
			return "", err
		}
		return rollAdded, nil

	case rollAdded:
		newKey := sig0RowByID(kdb, zone, tdns.Sig0StatePublished, r.newKeyid)
		if newKey == nil {
			return "", fmt.Errorf("the keystore holds key %d published no more", r.newKeyid)
		}
		state, err := conf.rollParentOf().keyState(ctx, zone, r.newKeyid)
		if err != nil {
			return "", fmt.Errorf("the KeyState inquiry for key %d: %w", r.newKeyid, err)
		}
		tdns.UpdateParentState(kdb, string(zone), r.newKeyid, state)
		if state != edns0.KeyStateTrusted {
			return "", fmt.Errorf("the parent does not trust key %d yet (%s)", r.newKeyid, edns0.KeyStateToString(state))
		}
		if lem := conf.InternalMp.LeaderElectionManager; lem != nil {
			conf.noteTrustHeard(zone, r.newKeyid, lem.LeadStart(zone))
		}
		if err := conf.publishRolledKEY(zone, newKey); err != nil {
			return "", err
		}
		return rollPublished, nil

	case rollPublished:
		// step 5 made in the keystore, its phase not written (a restart
		// between the two)
		if sig0RowByID(kdb, zone, tdns.Sig0StateActive, r.newKeyid) != nil && sig0RowByID(kdb, zone, tdns.Sig0StateRetired, r.oldKeyid) != nil {
			return rollActivated, nil
		}
		return conf.rollMembers(kdb, r)

	case rollActivated:
		newKey := sig0RowByID(kdb, zone, tdns.Sig0StateActive, r.newKeyid)
		oldKey := sig0RowByID(kdb, zone, tdns.Sig0StateRetired, r.oldKeyid)
		if newKey == nil || oldKey == nil {
			return "", fmt.Errorf("the keystore holds key %d active and key %d retired no more", r.newKeyid, r.oldKeyid)
		}
		if err := conf.deleteKeyAtParent(ctx, zone, oldKey.key, newKey); err != nil {
			return "", err
		}
		return rollDone, nil
	}
	return "", fmt.Errorf("unknown phase %q", r.phase)
}

// publishRolledKEY publishes the new key's KEY as the leader's replace, and
// books its recipients: the combiner and the zone's agents.
func (conf *Config) publishRolledKEY(zone ZoneName, newKey *sig0Row) error {
	tm := conf.InternalMp.MPTransport
	if tm == nil {
		return fmt.Errorf("no transport to publish the KEY with")
	}
	// booked before it is sent: a confirmation can come back at once
	agents, _ := tm.getAllAgentsForZone(zone)
	var expected []string
	if tm.combinerID != "" {
		expected = append(expected, canonicalName(string(tm.combinerID)))
	}
	for _, a := range agents {
		expected = append(expected, canonicalName(string(a)))
	}
	distID := transport.GenerateDistributionID()
	tm.rollKEYs.expect(zone, distID, expected)
	var lead uint64
	if lem := conf.InternalMp.LeaderElectionManager; lem != nil {
		lead = lem.LeadStart(zone)
	}
	locations := publishLocations(zone)
	// an agent the KEY is not queued for would never answer: the try fails
	_, _, agentsErr, err := sendZoneKEYAt(tm, zone, newKey.key, distID, locations)
	if err == nil {
		err = agentsErr
	}
	if err != nil {
		tm.rollKEYs.forget(zone)
		return fmt.Errorf("the new KEY could not be sent: %w", err)
	}
	conf.noteKeySent(zone, newKey.keyid, lead, locations)
	// the zone's key is published: an earlier publication that failed, or
	// was held, no longer holds the zone. No set-up runs during the roll
	conf.InternalMp.keyPolls.published(zone)
	return nil
}

// rollKEYAgain sends the roll's new KEY again to a peer that answered its
// distribution "not yet" and is in step now (resendInStep), and reports
// whether n was the roll's. It goes as the roll sent it (publishRolledKEY),
// the KEY with its publish instruction, under the distribution's own ID, so
// that the peer's word on it is its word on the new KEY (rollKEYs). The
// complete replace sent again in its place names the zone's KEY only while
// the leader's own copy serves it alone, and a SUCCESS to one without it
// counted as the peer having taken the new KEY: the old key could be
// deleted at the parent before the peer had the new one. The take-up books
// its KEY here too (publishZoneKey), and a take-up's key kept under no roll
// record, one made for the lead or since the hand-back (pickTakeUpKey), goes
// again as the take-up's key (MPSig0TakeUp), which it kept before the KEY
// went out. A roll whose new key is no longer the rolling one sends nothing,
// nor does a take-up's key once the step that took the parent sync up is
// no longer taken. A roll, or a key, that cannot be read sends nothing and
// keeps n booked: the engine's tick tries again.
func (conf *Config) rollKEYAgain(zone ZoneName, n *notYet) bool {
	tm := conf.InternalMp.MPTransport
	if st, ok := tm.rollKEYs.state(zone); !ok || st.distID != n.distID {
		return false
	}
	var key *sig0Row
	what := "the roll's new KEY"
	if kdb := conf.zoneKeyDB(zone); kdb != nil {
		// the roll's new key, as rollingKey has it, with the error of a
		// key that cannot be read: that says nothing of whether there is one
		r, err := loadRoll(kdb, zone)
		if err == nil && r != nil && (r.phase == rollAdded || r.phase == rollPublished || r.phase == rollTakeUp) {
			key, err = sig0RowByIDErr(kdb, zone, tdns.Sig0StatePublished, r.newKeyid)
		}
		if err == nil && key == nil && conf.parentSyncTakenUp(string(zone)) {
			var keyid uint16
			var ok bool
			if keyid, _, ok, err = readTakeUpKey(kdb, zone); ok {
				what = "the take-up's KEY"
				for _, state := range []string{tdns.Sig0StatePublished, tdns.Sig0StateActive} {
					if key, err = sig0RowByIDErr(kdb, zone, state, keyid); key != nil || err != nil {
						break
					}
				}
			}
		}
		if err != nil {
			lgEngine.Warn("the roll or the key of a KEY a peer answered \"not yet\" cannot be read: not sent again yet; the engine's tick tries again", "zone", zone, "peer", n.peer, "distrib", n.distID, "err", err)
			return true
		}
	}
	tm.notYets.drop(zone, n.peer, n.distID)
	if key == nil || key.key == nil {
		lgEngine.Info("a KEY a peer answered \"not yet\" is neither the roll's new key nor the take-up's key now: not sent again", "zone", zone, "peer", n.peer, "distrib", n.distID)
		return true
	}
	if err := tm.EnqueueForSpecificAgent(zone, n.peer, zoneKEYUpdate(zone, key.key, publishLocations(zone)), n.distID); err != nil {
		tm.notYets.add(n)
		lgEngine.Warn("sending a KEY again to a peer now in step failed; the engine's tick tries again", "zone", zone, "peer", n.peer, "distrib", n.distID, "what", what, "err", err)
		return true
	}
	lgEngine.Info("sent a KEY again to a peer now in step", "zone", zone, "peer", n.peer, "distrib", n.distID, "what", what, "keyid", key.keyid)
	return true
}

// rollKEYAwaited is whom the booked KEY still waits for: none once every
// recipient has taken it (SUCCESS or IGNORED), members with no role after
// S12's time-out; an error names a recipient that gave any other final word.
func (conf *Config) rollKEYAwaited(zone ZoneName, st rollKEY) ([]string, error) {
	var awaited []string
	for _, rcpt := range st.expected {
		w, heard := st.heard[rcpt]
		switch {
		case !heard:
			awaited = append(awaited, rcpt)
		case w.status != "SUCCESS" && w.status != "IGNORED":
			return nil, fmt.Errorf("%s did not take the new KEY (%s: %s)", rcpt, w.status, w.message)
		}
	}
	if len(awaited) > 0 {
		only, wait := nonVotingOnly(zone, awaited, st.since, time.Now(), noRoleTimeoutFor(conf.MpConfig()))
		if !only || wait > 0 {
			return awaited, nil
		}
		for _, a := range awaited {
			lgEngine.Warn("a member with no role did not confirm in time, going on", "zone", zone, "member", a, "what", "the zone's new KEY")
		}
	}
	return nil, nil
}

// rollMembers is step 4: once every recipient has confirmed the new KEY
// (members with no role after the time-out), the new key is made active and
// the old one retired at the leader, in one transaction. A recipient that
// applied the KEY (SUCCESS), or keeps it and does not apply it by its role
// (IGNORED: a combiner that signs nothing publishes no KEY), has taken it;
// any other final word has not. A KEY booked in no earlier pass of this process (a restart), or
// refused, is published again.
func (conf *Config) rollMembers(kdb *tdns.KeyDB, r *sig0Roll) (string, error) {
	zone := r.zone
	tm := conf.InternalMp.MPTransport
	if tm == nil {
		return "", fmt.Errorf("no transport to hear the members with")
	}
	st, ok := tm.rollKEYs.state(zone)
	if !ok {
		newKey := sig0RowByID(kdb, zone, tdns.Sig0StatePublished, r.newKeyid)
		if newKey == nil {
			return "", fmt.Errorf("the keystore holds key %d published no more", r.newKeyid)
		}
		return "", conf.publishRolledKEY(zone, newKey)
	}
	awaited, err := conf.rollKEYAwaited(zone, st)
	if err != nil {
		tm.rollKEYs.forget(zone)
		return "", err
	}
	if len(awaited) > 0 {
		return "", nil
	}
	if err := activateRolledKey(kdb, zone, r.newKeyid, r.oldKeyid); err != nil {
		return "", fmt.Errorf("making key %d active and retiring key %d: %w", r.newKeyid, r.oldKeyid, err)
	}
	tm.rollKEYs.forget(zone)
	return rollActivated, nil
}

// activateRolledKey makes the new key active and retires the old one, in one
// transaction of the keystore.
func activateRolledKey(kdb *tdns.KeyDB, zone ZoneName, newKeyid, oldKeyid uint16) error {
	var err error
	for try := 0; try < keystoreRetries; try++ {
		var tx *tdns.Tx
		tx, err = kdb.Begin("sig0-roll")
		if keystoreBusy(err) {
			time.Sleep(time.Duration(try+1) * keystoreRetryStep)
			continue
		}
		if err != nil {
			return err
		}
		for _, kp := range []tdns.KeystorePost{
			{Command: "sig0-mgmt", SubCommand: "setstate", Keyname: dns.Fqdn(string(zone)), Keyid: newKeyid, State: tdns.Sig0StateActive},
			{Command: "sig0-mgmt", SubCommand: "setstate", Keyname: dns.Fqdn(string(zone)), Keyid: oldKeyid, State: tdns.Sig0StateRetired},
		} {
			resp, kerr := kdb.Sig0KeyMgmt(tx, kp)
			if kerr == nil && resp != nil && resp.Error {
				kerr = fmt.Errorf("%s", resp.ErrorMsg)
			}
			if kerr != nil {
				tx.Rollback()
				return kerr
			}
		}
		return tx.Commit()
	}
	return err
}

// endRollHere ends the roll of an agent that another one now leads, as a
// member's keys follow the zone (plan S17a, a reading for the project
// owner): when the zone publishes the new KEY the new key is made active and
// the old one retired, as an import would; otherwise a new key made here
// alone is deleted, and one the parent took is retired: the parent trusts
// it until this agent, leading, deletes it there (sweepRetiredKeys). The hand-over
// of the parent sync to the owner ends a roll at the leader itself the same way,
// and then deletes what the parent still trusts (deleteAgentsKey); why says which.
func (conf *Config) endRollHere(kdb *tdns.KeyDB, r *sig0Roll, why string) {
	zone := r.zone
	var err error
	_ = conf.keySetupLocked(zone, func() error {
		err = endRollLocked(kdb, r)
		return nil
	})
	conf.rollEnded(r, why, err)
}

// endRollLocked is endRollHere's work in the keystore, under the zone's
// key-setup lock. A take-up's new key, never offered before it is active,
// goes as a roll's new key not yet added does.
func endRollLocked(kdb *tdns.KeyDB, r *sig0Roll) error {
	zone := r.zone
	var err error
	newKey := sig0RowByID(kdb, zone, tdns.Sig0StatePublished, r.newKeyid)
	pub := publishedKeys(zone)
	switch {
	case newKey == nil:
	case len(pub) == 1 && sameKey(pub[0], newKey.key):
		err = activateRolledKey(kdb, zone, r.newKeyid, r.oldKeyid)
	case r.phase == rollMade || r.phase == rollTakeUp:
		err = sig0KeyChange(kdb, tdns.KeystorePost{Command: "sig0-mgmt", SubCommand: "delete", Zone: string(zone), Keyname: string(zone), Keyid: r.newKeyid})
	default:
		err = sig0KeyChange(kdb, tdns.KeystorePost{Command: "sig0-mgmt", SubCommand: "setstate", Keyname: dns.Fqdn(string(zone)), Keyid: r.newKeyid, State: tdns.Sig0StateRetired})
	}
	if err == nil {
		err = deleteRoll(kdb, zone)
	}
	return err
}

// rollEnded logs a roll ended here and forgets its KEY's booking.
func (conf *Config) rollEnded(r *sig0Roll, why string, err error) {
	zone := r.zone
	if err != nil {
		lgAgent.Error("the roll of the zone's SIG(0) key could not be ended here", "zone", zone, "phase", r.phase, "err", err)
		return
	}
	if tm := conf.InternalMp.MPTransport; tm != nil {
		tm.rollKEYs.forget(zone)
	}
	lgAgent.Info("the roll of the zone's SIG(0) key ends here: "+why, "zone", zone, "phase", r.phase,
		"old", r.oldKeyid, "new", r.newKeyid)
	// An abandoned take-up's key is gone here, and its KEY, under this
	// agent's name, goes from every agent's combiner, not only from this
	// agent's own (plan S20)
	if r.phase == rollTakeUp && conf.keyGone(zone, r.newKeyid) {
		conf.takeKEYBack(zone)
	}
}

// keyGone: this agent's keystore holds keyid neither published nor active.
func (conf *Config) keyGone(zone ZoneName, keyid uint16) bool {
	kdb := conf.zoneKeyDB(zone)
	return kdb != nil && sig0RowByID(kdb, zone, tdns.Sig0StatePublished, keyid) == nil &&
		sig0RowByID(kdb, zone, tdns.Sig0StateActive, keyid) == nil
}

// takeKEYBack takes this agent's own KEY back at its combiner and every
// agent's (keyTakeBack).
func (conf *Config) takeKEYBack(zone ZoneName) {
	tm := conf.InternalMp.MPTransport
	if tm == nil {
		return
	}
	if err := sendKEYTakeBack(tm, zone); err != nil {
		lgAgent.Warn("the abandoned take-up's KEY could not be taken back at every agent", "zone", zone, "err", err)
		return
	}
	lgAgent.Info("the abandoned take-up's KEY is taken back at this agent's combiner and every agent's", "zone", zone)
}

// keyTakeBack is the take-back of the sender's own KEY, sendZoneKEY's
// undoing: an empty replace, and a publish instruction with no location,
// which takes the KEY's instruction back with it. Every agent takes it from
// its sender, whoever leads (keyTakenBack).
func keyTakeBack(zone ZoneName) *ZoneUpdate {
	return &ZoneUpdate{
		Zone:       zone,
		Operations: []core.RROperation{{Operation: "replace", RRtype: "KEY"}},
		Publish:    &core.PublishInstruction{},
	}
}

// sendKEYTakeBack sends the take-back to this agent's combiner and to the
// zone's agents, as sendZoneKEY sends the KEY; a test stands in for it.
var sendKEYTakeBack = func(tm *MPTransportBridge, zone ZoneName) error {
	distID, err := tm.EnqueueForCombiner(zone, keyTakeBack(zone), "")
	if err != nil {
		return err
	}
	return tm.EnqueueForZoneAgents(zone, keyTakeBack(zone), distID)
}

// keyTakenBack: u is its sender's take-back of its own KEY (keyTakeBack):
// every CSYNC or KEY it carries is an empty replace of KEY, and its publish
// instruction, if any, publishes nothing.
func keyTakenBack(u *SynchedDataUpdate) bool {
	if u == nil || u.Update == nil || u.DeliveredBy == "" || !sameName(string(u.DeliveredBy), string(u.AgentId)) {
		return false
	}
	if p := u.Update.Publish; p != nil && (len(p.KEYRRs) > 0 || len(p.CDSRRs) > 0 || len(p.Locations) > 0) {
		return false
	}
	takenBack := false
	for _, op := range u.Update.Operations {
		if !leaderOnlyOp(op) {
			continue
		}
		if !strings.EqualFold(op.RRtype, dns.TypeToString[dns.TypeKEY]) || op.Operation != "replace" || len(op.Records) > 0 { // not-a-name: an RR type
			return false
		}
		takenBack = true
	}
	return takenBack
}

func sig0KeyChange(kdb *tdns.KeyDB, kp tdns.KeystorePost) error {
	resp, err := sig0KeyMgmtRetried(kdb, kp)
	if err == nil && resp != nil && resp.Error {
		err = fmt.Errorf("%s", resp.ErrorMsg)
	}
	return err
}

// sweepInBackground runs sweepRetiredKeys on a goroutine of its own, at
// most every roll-retry for a zone.
func (conf *Config) sweepInBackground(ctx context.Context, zone ZoneName) {
	b := &conf.InternalMp.sig0Rolls
	b.goroutines.Add(1)
	go func() {
		defer b.goroutines.Done()
		conf.sweepRetiredKeys(ctx, zone)
	}()
}

// sweepRetiredKeys: at the zone's leader, which holds the zone's key and the
// parent trusts it, and runs no roll, each retired key of the zone it holds
// that the parent may still trust (by what was last recorded of it) is asked
// about, and deleted at the parent, signed with the zone's key. A key the
// parent does not trust is not asked about again. At most every roll-retry
// while one is left to ask about: a sweep that leaves one (an inquiry or a
// delete that failed) is owed, and the tick sweeps again (rollsDue), with
// these checks made again. One that finds none to sweep, or no sweep to
// make here, owes none: the end of a set-up or a key poll sweeps then.
func (conf *Config) sweepRetiredKeys(ctx context.Context, zone ZoneName) {
	b := &conf.InternalMp.sig0Rolls
	lem := conf.InternalMp.LeaderElectionManager
	kdb := conf.zoneKeyDB(zone)
	if lem == nil || !lem.IsLeader(zone) || kdb == nil {
		b.oweSweep(zone, false)
		return
	}
	if r, err := loadRoll(kdb, zone); err != nil || r != nil {
		if r != nil {
			b.oweSweep(zone, false)
		}
		return
	}
	zk, err := readZoneKey(kdb, zone)
	if err != nil {
		return
	}
	if zk.held == nil || zk.rolling || len(zk.active) != 1 || zk.held.parentState != edns0.KeyStateTrusted {
		b.oweSweep(zone, false)
		return
	}
	retired, err := sig0Rows(kdb, zone, tdns.Sig0StateRetired)
	if err != nil {
		return
	}
	retired = slices.DeleteFunc(retired, func(old sig0Row) bool {
		return old.key == nil || old.keyid == zk.held.keyid || (old.parentState != 0 && old.parentState != edns0.KeyStateTrusted)
	})
	if len(retired) == 0 {
		b.oweSweep(zone, false)
		return
	}
	if !b.sweepDue(zone, rollRetryFor(conf.MpConfig())) {
		return
	}
	left := false
	defer func() { b.oweSweep(zone, left) }()
	for _, old := range retired {
		state, err := conf.rollParentOf().keyState(ctx, zone, old.keyid)
		if err != nil {
			lgAgent.Warn("the parent could not be asked about a retired SIG(0) key of the zone, trying again", "zone", zone, "keyid", old.keyid, "err", err)
			left = true
			continue
		}
		if state == edns0.KeyStateTrusted {
			if err := conf.deleteKeyAtParent(ctx, zone, old.key, zk.held); err != nil {
				lgAgent.Warn("the parent still trusts a retired SIG(0) key of the zone, and its delete failed, trying again", "zone", zone, "keyid", old.keyid, "err", err)
				left = true
				continue
			}
			lgAgent.Info("a retired SIG(0) key of the zone the parent still trusted is deleted there", "zone", zone, "keyid", old.keyid, "signer", zk.held.keyid)
			state = edns0.KeyStateUnknown
		}
		tdns.UpdateParentState(kdb, string(zone), old.keyid, state)
	}
}

// rollLine is the zone's roll for `agent parentsync status`, "" when none
// runs.
func (conf *Config) rollLine(kdb *tdns.KeyDB, zone ZoneName) string {
	r, err := loadRoll(kdb, zone)
	if err != nil || r == nil {
		return ""
	}
	if r.phase == rollTakeUp {
		return fmt.Sprintf("taking the parent sync up: new key %d in place of key %d", r.newKeyid, r.oldKeyid)
	}
	// since when it is owed: the zone's debt, which may be older than this
	// agent's roll (an earlier leader's)
	since := r.started
	if owed, _ := conf.InternalMp.Instructions.rollDebt(string(zone)); !owed.IsZero() {
		since = owed
	}
	owed := "roll owed since " + removalTime(since)
	switch {
	case r.failures > 0 && time.Now().Before(r.nextTry):
		return fmt.Sprintf("%s, next try at %s", owed, r.nextTry.UTC().Format("15:04")+" UTC")
	case len(conf.zoneFrozen(string(zone))) > 0 && conf.rollCause(zone) != syncStep:
		return owed + ", held until the zone's transition is done"
	case r.phase == rollOwed:
		return owed + ", the new key is not made yet"
	case r.phase == rollMade:
		return fmt.Sprintf("rolling: new key %d made, not yet added at the parent", r.newKeyid)
	case r.phase == rollActivated:
		return fmt.Sprintf("rolling: new key %d in use, key %d not yet deleted at the parent", r.newKeyid, r.oldKeyid)
	}
	return fmt.Sprintf("rolling: new key %d added at the parent, waiting for the members", r.newKeyid)
}

// dropOtherKEYs is a member's word on taking the leader's KEY: it keeps the
// leader's KEY and no other (plan S17a, the third KEY item of the membership
// plan's step 9). The combiner is asked to drop a KEY held under another
// name, and the KEY leaves this agent's data once it has: until then the data
// is the record of what is owed, and the tick asks again (retryKEYPurges).
// After a restart the combiner's own read gives such a KEY back, so nothing
// else is kept on disk. This agent's own name is dropOwnKEY's, and at the
// leader the KEYs under other names are dropLeftoverKEYs'. On the engine's
// goroutine, which owns the repo.
func (conf *Config) dropOtherKEYs(ctx context.Context, zdr *ZoneDataRepo, zone ZoneName, leader AgentId) {
	tm := conf.InternalMp.MPTransport
	if zdr == nil || tm == nil {
		return
	}
	ar, ok := zdr.Repo.Get(zone)
	if !ok || ar == nil {
		return
	}
	every := rollRetryFor(conf.MpConfig())
	self := conf.localAgentID()
	if self != "" && sameName(string(self), string(leader)) {
		// a drop of its own KEY belongs to a lead it lost: leading, it
		// holds that KEY again (noteKeySent forgets it too)
		tm.keyPurges.forget(zone, self)
		conf.dropLeftoverKEYs(ctx, zdr, ar, zone, self, every)
		return
	}
	// only once the leader's own KEY is here
	theirs, ok := ar.Data.Get(leader)
	if !ok || theirs == nil || theirs.RRtypes == nil || len(theirs.RRtypes.GetOnlyRRSet(dns.TypeKEY).RRs) == 0 {
		return
	}
	conf.dropOwnKEY(ctx, zdr, zone, self, leader, theirs.RRtypes.GetOnlyRRSet(dns.TypeKEY).RRs, every)
	// and a drop is asked for only once this agent's combiner holds the
	// leader's KEY: one that came first would leave the zone with no KEY
	// until it did (leaderKEYConfirmed)
	held := zdr.combinerHoldsSet(zone, leader, dns.TypeKEY)
	for _, id := range ar.Data.Keys() {
		if sameName(string(id), string(leader)) {
			tm.keyPurges.forget(zone, id)
			continue
		}
		if sameName(string(id), string(self)) {
			continue
		}
		od, ok := ar.Data.Get(id)
		if !ok || od == nil || od.RRtypes == nil {
			continue
		}
		if _, has := od.RRtypes.Get(dns.TypeKEY); !has {
			tm.keyPurges.forget(zone, id)
			continue
		}
		keys := keyRRIDs(od.RRtypes.GetOnlyRRSet(dns.TypeKEY).RRs)
		if tm.keyPurges.taken(zone, id, keys) {
			od.RRtypes.Delete(dns.TypeKEY)
			zdr.removeTracking(zone, id, dns.TypeKEY)
			tm.keyPurges.forget(zone, id)
			lgEngine.Info("a KEY held under another name than the leader's is dropped", "zone", zone, "origin", id, "leader", leader)
			continue
		}
		if !held {
			continue
		}
		distID, due := tm.keyPurges.due(zone, id, keys, every)
		if !due {
			continue
		}
		if err := sendKEYPurge(tm, zone, id, distID); err != nil {
			lgEngine.Warn("the combiner could not be asked to drop a KEY held under another name, trying again", "zone", zone, "origin", id, "in", every, "err", err)
			continue
		}
		lgEngine.Info("the combiner is asked to drop a KEY held under another name than the leader's", "zone", zone, "origin", id, "leader", leader)
	}
}

// dropOwnKEY is dropOtherKEYs for the KEY under this agent's own name, from
// when it led. That KEY went straight to the combiner (sendZoneKEY), so the
// data need not hold it, and the apex says what is owed: the zone publishes
// the leader's KEY and another. Until the new leader rolls, the zone publishes
// the one KEY, and this agent's name may be all that holds it, so nothing is
// asked. A combiner that publishes no KEY shows nothing to drop here. And it
// is asked only once the parent trusts the leader's KEY (the project owner,
// 2026-11-06): a take-up's or a roll's new KEY is published beside the old
// one before the parent trusts it, and until then this agent's own may be the
// key the parent trusts, and the one it holds if the lead comes back.
func (conf *Config) dropOwnKEY(ctx context.Context, zdr *ZoneDataRepo, zone ZoneName, self, leader AgentId, leaderKEY []dns.RR, every time.Duration) {
	tm := conf.InternalMp.MPTransport
	if self == "" {
		return
	}
	if sameName(string(self), string(leader)) || !publishesBeside(zone, leaderKEY) {
		tm.keyPurges.forget(zone, self)
		return
	}
	keys := keysBeside(zone, leaderKEY)
	if tm.keyPurges.taken(zone, self, keys) {
		if ar, ok := zdr.Repo.Get(zone); ok && ar != nil {
			if od, ok := ar.Data.Get(self); ok && od != nil && od.RRtypes != nil {
				od.RRtypes.Delete(dns.TypeKEY)
				zdr.removeTracking(zone, self, dns.TypeKEY)
			}
		}
		return
	}
	w := conf.keyTrustWord(ctx, zone, leaderKEY)
	if !w.trusted {
		return
	}
	distID, due := tm.keyPurges.due(zone, self, keys, every)
	if !due {
		return
	}
	if err := sendKEYPurge(tm, zone, self, distID); err != nil {
		lgEngine.Warn("the combiner could not be asked to drop this agent's own KEY, trying again", "zone", zone, "in", every, "err", err)
		return
	}
	lgEngine.Info("the zone publishes the leader's KEY, which the parent trusts, and another: the combiner is asked to drop this agent's own KEY",
		"zone", zone, "origin", self, "leader", leader, "keyids", w.keys)
}

// dropLeftoverKEYs is dropOtherKEYs at the leader (the project owner,
// 2026-11-06): a KEY under another agent's name that is no key this agent
// holds is a leftover, a former leader's or one of a take-up or a roll that
// ended elsewhere, and its combiner is asked to drop it once the parent
// trusts the leader's own key, a key it holds that its copy of the zone
// publishes. A KEY it holds stays under whatever name. Until the drop the
// apex shows several KEYs, and the leader holds no zone's key to hand over
// (readZoneKey). What it holds and the parent's word come off this goroutine
// (keyTrustWord).
func (conf *Config) dropLeftoverKEYs(ctx context.Context, zdr *ZoneDataRepo, ar *AgentRepo, zone ZoneName, self AgentId, every time.Duration) {
	tm := conf.InternalMp.MPTransport
	var others []AgentId
	for _, id := range ar.Data.Keys() {
		if sameName(string(id), string(self)) {
			continue
		}
		if od, ok := ar.Data.Get(id); !ok || od == nil || od.RRtypes == nil || len(od.RRtypes.GetOnlyRRSet(dns.TypeKEY).RRs) == 0 {
			tm.keyPurges.forget(zone, id)
			continue
		}
		others = append(others, id)
	}
	if len(others) == 0 {
		return
	}
	w := conf.keyTrustWord(ctx, zone, nil)
	for _, id := range others {
		od, _ := ar.Data.Get(id)
		keys := keyRRIDs(od.RRtypes.GetOnlyRRSet(dns.TypeKEY).RRs)
		if tm.keyPurges.taken(zone, id, keys) {
			od.RRtypes.Delete(dns.TypeKEY)
			zdr.removeTracking(zone, id, dns.TypeKEY)
			tm.keyPurges.forget(zone, id)
			lgEngine.Info("a leftover KEY under another agent's name is dropped", "zone", zone, "origin", id)
			continue
		}
		if !w.answered() {
			continue
		}
		if holdsOneOf(w.held, od.RRtypes.GetOnlyRRSet(dns.TypeKEY).RRs) {
			tm.keyPurges.forget(zone, id)
			continue
		}
		if !w.trusted {
			continue
		}
		distID, due := tm.keyPurges.due(zone, id, keys, every)
		if !due {
			continue
		}
		if err := sendKEYPurge(tm, zone, id, distID); err != nil {
			lgEngine.Warn("the combiner could not be asked to drop a leftover KEY, trying again", "zone", zone, "origin", id, "in", every, "err", err)
			continue
		}
		lgEngine.Info("the parent trusts the leader's key: the combiner is asked to drop a leftover KEY under another agent's name",
			"zone", zone, "origin", id, "keyids", w.keys)
	}
}

// keyTrustBook is the parent's word a KEY drop waits for (the project owner,
// 2026-11-06), per zone: on the leader's KEY at a member, and at the leader on
// its own key, with the keys it holds. The engine reads it and never waits: a
// word not heard yet, or older than keyTrustAskEvery, is asked for off its
// goroutine, and a later pass reads it. A leaf lock.
type keyTrustBook struct {
	mu    sync.Mutex
	words map[ZoneName]*keyTrust
	asks  sync.WaitGroup
}

// keyTrust is one word: whether the parent trusts one of keys. At the leader
// keys are those it holds that its copy publishes, and held every key it
// holds, active or published.
type keyTrust struct {
	leader  bool
	keys    []uint16
	held    []*dns.KEY
	trusted bool
	at      time.Time // when it was heard; zero until then
	asking  bool
}

func (w keyTrust) answered() bool { return !w.at.IsZero() }

// keyTrustWord is the book's word for the zone, on the leader's KEY at a
// member (leaderKEY), or at the leader (nil). A word on other keys is a new
// one; a word not heard yet or old is asked for again, and what was heard so
// far is returned.
func (conf *Config) keyTrustWord(ctx context.Context, zone ZoneName, leaderKEY []dns.RR) keyTrust {
	b := &conf.InternalMp.keyTrust
	leader := leaderKEY == nil
	keys := keyRRIDs(leaderKEY)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.words == nil {
		b.words = map[ZoneName]*keyTrust{}
	}
	w := b.words[zone]
	if w == nil || w.leader != leader || !leader && !slices.Equal(w.keys, keys) {
		w = &keyTrust{leader: leader, keys: keys}
		b.words[zone] = w
	}
	if !w.asking && (!w.answered() || time.Since(w.at) >= keyTrustAskEvery) {
		w.asking = true
		b.asks.Add(1)
		go conf.askKeyTrust(ctx, zone, w, leader, keys)
	}
	return *w
}

// askKeyTrust asks the parent's KeyState for keys, the way the roll does
// (rollParent); at the leader it first reads the keys it holds and asks for
// those its copy publishes. An inquiry that fails keeps the earlier word, and
// is asked again keyTrustAskEvery on.
func (conf *Config) askKeyTrust(ctx context.Context, zone ZoneName, w *keyTrust, leader bool, keys []uint16) {
	b := &conf.InternalMp.keyTrust
	defer b.asks.Done()
	var held []*dns.KEY
	var err error
	if leader {
		held, keys, err = conf.leaderKeys(zone)
	}
	trusted := false
	for _, id := range keys {
		if err != nil {
			break
		}
		var state uint8
		if state, err = conf.rollParentOf().keyState(ctx, zone, id); err == nil && state == edns0.KeyStateTrusted {
			trusted = true
			break
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	w.asking, w.at = false, time.Now()
	if err != nil && !trusted {
		if conf.InternalMp.keyLogs.due("key trust " + string(zone)) {
			lgEngine.Warn("the parent's KeyState for a KEY drop could not be asked, trying again", "zone", zone, "keyids", keys, "in", keyTrustAskEvery, "err", err)
		}
		return
	}
	w.trusted = trusted
	if leader {
		w.held, w.keys = held, keys
	}
}

// leaderKeys is what this agent holds of the zone's SIG(0) keys, active or
// published (a roll's or a take-up's new key), and the ids of those its copy
// of the zone publishes: its own keys as the leader.
func (conf *Config) leaderKeys(zone ZoneName) ([]*dns.KEY, []uint16, error) {
	kdb := conf.zoneKeyDB(zone)
	if kdb == nil {
		return nil, nil, fmt.Errorf("no keystore for zone %s", zone)
	}
	published := publishedKeys(zone)
	var held []*dns.KEY
	var own []uint16
	for _, state := range []string{tdns.Sig0StateActive, tdns.Sig0StatePublished} {
		rows, err := sig0Rows(kdb, zone, state)
		if err != nil {
			return nil, nil, err
		}
		for _, r := range rows {
			if r.key == nil {
				continue
			}
			held = append(held, r.key)
			if slices.ContainsFunc(published, func(k *dns.KEY) bool { return sameKey(k, r.key) }) {
				own = append(own, r.keyid)
			}
		}
	}
	return held, own, nil
}

// keyRRIDs are the key tags of the KEYs among rrs, in order.
func keyRRIDs(rrs []dns.RR) []uint16 {
	var out []uint16
	for _, rr := range rrs {
		if k, ok := rr.(*dns.KEY); ok {
			out = append(out, k.KeyTag())
		}
	}
	slices.Sort(out)
	return out
}

// holdsOneOf: one of the KEYs among rrs is one of held.
func holdsOneOf(held []*dns.KEY, rrs []dns.RR) bool {
	return slices.ContainsFunc(rrs, func(rr dns.RR) bool {
		k, ok := rr.(*dns.KEY)
		return ok && slices.ContainsFunc(held, func(h *dns.KEY) bool { return sameKey(h, k) })
	})
}

// publishesBeside: the apex of this agent's copy of the zone publishes one of
// keys and another KEY.
func publishesBeside(zone ZoneName, keys []dns.RR) bool {
	published := publishedKeys(zone)
	return len(published) > 1 && slices.ContainsFunc(published, func(k *dns.KEY) bool {
		return slices.ContainsFunc(keys, func(rr dns.RR) bool {
			held, ok := rr.(*dns.KEY)
			return ok && sameKey(held, k)
		})
	})
}

// keysBeside are the key tags of the KEYs the apex of this agent's copy of
// the zone publishes beside keys, in order: this agent's own, at a member
// whose former lead's KEY stayed (dropOwnKEY).
func keysBeside(zone ZoneName, keys []dns.RR) []uint16 {
	var out []uint16
	for _, k := range publishedKeys(zone) {
		if !slices.ContainsFunc(keys, func(rr dns.RR) bool {
			held, ok := rr.(*dns.KEY)
			return ok && sameKey(held, k)
		}) {
			out = append(out, k.KeyTag())
		}
	}
	slices.Sort(out)
	return out
}

// retryKEYPurges: the tick's word on the KEYs held under another name than
// the zone's leader's: those the combiner has dropped go from the data, and
// the others are asked for again when due. On the engine's goroutine.
func (conf *Config) retryKEYPurges(ctx context.Context, zdr *ZoneDataRepo) {
	lem := conf.InternalMp.LeaderElectionManager
	if zdr == nil || lem == nil {
		return
	}
	for _, zone := range zdr.Repo.Keys() {
		ar, ok := zdr.Repo.Get(zone)
		if !ok || ar == nil {
			continue
		}
		holders := 0
		for _, od := range ar.Data.Items() {
			if od != nil && od.RRtypes != nil && len(od.RRtypes.GetOnlyRRSet(dns.TypeKEY).RRs) > 0 {
				holders++
			}
		}
		// the leader's alone is enough: this agent's own may be at its
		// combiner and not here (dropOwnKEY)
		if holders == 0 {
			continue
		}
		if leader, ok := lem.ZoneLeader(zone); ok {
			conf.dropOtherKEYs(ctx, zdr, zone, leader)
		}
	}
}

// leaderKEYConfirmed is the combiner's final confirmation of distID: when it
// is the hand-over of the zone's leader's KEY, the KEYs held under another
// name are asked to be dropped now, not at the next tick (dropOtherKEYs). On
// the engine's goroutine.
func (conf *Config) leaderKEYConfirmed(ctx context.Context, zdr *ZoneDataRepo, zone ZoneName, distID string) {
	lem := conf.InternalMp.LeaderElectionManager
	if zdr == nil || lem == nil || distID == "" {
		return
	}
	leader, ok := lem.ZoneLeader(zone)
	if !ok {
		return
	}
	if n := zdr.notes[zone][leader][dns.TypeKEY]; n == nil || n.distID != distID {
		return
	}
	conf.dropOtherKEYs(ctx, zdr, zone, leader)
}

// keyPurge is the drop of origin's KEY at this agent's combiner: an empty
// replace of KEY in origin's name with the withdrawal's flag, a removal the
// combiner takes from its own agent only, whether or not origin votes
// (combinerTakesRemoval, S16). An instruction with no location takes origin's
// instruction back with it: stored, it would publish the KEY again at a reapply.
func keyPurge(zone ZoneName, origin AgentId) *ZoneUpdate {
	zu := (&Withdraw{Provider: string(origin), RRtype: "KEY"}).update(zone)
	zu.Publish = &core.PublishInstruction{}
	return zu
}

// sendKEYPurge sends the combiner the drop of origin's KEY under distID; a
// test stands in for it.
var sendKEYPurge = func(tm *MPTransportBridge, zone ZoneName, origin AgentId, distID string) error {
	_, err := tm.EnqueueForCombiner(zone, keyPurge(zone, origin), distID)
	return err
}

// keyPurgeBook: the drops of KEYs held under another name this agent asked
// its combiner for, of which KEY (its key tags), and whether it has made
// them. A leaf lock.
type keyPurgeBook struct {
	mu   sync.Mutex
	sent map[keyPurgeKey]*keyPurgeSent
}

type keyPurgeKey struct {
	zone   ZoneName
	origin string
}

type keyPurgeSent struct {
	distID  string
	at      time.Time
	dropped bool
	keys    []uint16 // the key tags of the KEY the drop was asked for
}

func purgeKey(zone ZoneName, origin AgentId) keyPurgeKey {
	return keyPurgeKey{zone: canonZone(zone), origin: canonicalName(string(origin))}
}

// due books a new request for the drop of origin's KEY, keys, under a new
// distribution ID, unless the combiner has made it or one went within every.
func (b *keyPurgeBook) due(zone ZoneName, origin AgentId, keys []uint16, every time.Duration) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sent == nil {
		b.sent = map[keyPurgeKey]*keyPurgeSent{}
	}
	k := purgeKey(zone, origin)
	if s := b.sent[k]; s != nil && (s.dropped || time.Since(s.at) < every) {
		return "", false
	}
	distID := transport.GenerateDistributionID()
	b.sent[k] = &keyPurgeSent{distID: distID, at: time.Now(), keys: slices.Clone(keys)}
	return distID, true
}

// heard notes the combiner's word on a drop it was asked for. SUCCESS, or
// IGNORED (a combiner that signs nothing publishes no KEY): it is dropped.
// Any other final word makes the request due again at the next tick.
func (b *keyPurgeBook) heard(distID, status, message string, notYet bool) {
	if status == "PENDING" || notYet {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, s := range b.sent {
		if s.distID != distID {
			continue
		}
		if status == "SUCCESS" || status == "IGNORED" {
			s.dropped = true
		} else {
			s.at = time.Time{}
			lgEngine.Warn("the combiner did not drop a KEY held under another name, trying again", "zone", k.zone, "origin", k.origin, "status", status, "msg", message)
		}
	}
}

// taken: the combiner has made the drop of origin's KEY keys. A drop it
// made of another KEY, one origin held before this one reached this agent,
// is forgotten, and this KEY is judged anew: else a newer KEY would go from
// the data on the word on the older, while the combiner may hold it.
func (b *keyPurgeBook) taken(zone ZoneName, origin AgentId, keys []uint16) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := purgeKey(zone, origin)
	s := b.sent[k]
	if s == nil || !s.dropped {
		return false
	}
	if !slices.Equal(s.keys, keys) {
		delete(b.sent, k)
		return false
	}
	return true
}

func (b *keyPurgeBook) forget(zone ZoneName, origin AgentId) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.sent, purgeKey(zone, origin))
}

// apiZoneParentSync is tdns's /zone/parentsync, but its roll-key for a
// multi-provider zone is the leader's roll (plan S17a): `agent zone dsync
// roll-sig0-key` at the agent that leads the zone. The roll runs whole, in
// the background; the answer names the new key.
func (conf *Config) apiZoneParentSync(ctx context.Context, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		r.Body.Close()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var req tdns.ZoneParentSyncPost
		if json.Unmarshal(body, &req) != nil || req.Command != "roll-key" || !hasHSYNC3(instructionsFor(ZoneName(dns.Fqdn(req.Zone)))) {
			r.Body = io.NopCloser(bytes.NewReader(body))
			next(w, r)
			return
		}
		zone := ZoneName(dns.Fqdn(req.Zone))
		resp := tdns.ZoneParentSyncResponse{AppName: tdns.Globals.App.Name, Time: time.Now(), Zone: string(zone)}
		if req.Action != "" && req.Action != "complete" {
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("zone %s is a multi-provider zone: its SIG(0) key is rolled whole by the leader, not by phase (%q)", zone, req.Action)
		} else if keyid, err := conf.startSig0Roll(ctx, zone, req.Algorithm); err != nil {
			resp.Error = true
			resp.ErrorMsg = err.Error()
		} else {
			resp.NewKeyID = keyid
			resp.Msg = fmt.Sprintf("roll of %s's SIG(0) key started: new key %d", zone, keyid)
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			lgAgent.Error("json encode failed", "handler", "zoneParentSync", "err", err)
		}
	}
}
