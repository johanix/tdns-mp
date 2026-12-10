/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdnsmp

import (
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

const (
	srUpstream = "a.role.example."
	srNewcomer = "n.role.example."
)

var srNameservers = []string{"ns1.n.example.", "ns2.n.example."}

// servingRig is an agent of a zone whose servers are a, b and n, n's
// upstream a, the zone's signer, whose key this agent holds as a's agent
// distributed it.
type servingRig struct {
	conf *Config
	zone string
	key  *dns.DNSKEY
	priv crypto.Signer
}

func newServingRig(t *testing.T, zone, identity string) *servingRig {
	t.Helper()
	asMPAgent(t)
	instrTestZone(t, zone, `3600 IN HSYNC3 ON a `+srUpstream+` .`, `3600 IN HSYNC3 ON b b.role.example. .`,
		`3600 IN HSYNC3 ON n `+srNewcomer+` a`, `3600 IN HSYNCPARAM `+numberedText(`servers="a,b,n" signers="a"`))
	conf := &Config{Config: &tdns.Config{}}
	mp := &MultiProviderConf{Role: "agent", Identity: identity}
	mp.Local.Nameservers = srNameservers
	conf.SetMpConfig(mp)
	conf.InternalMp.transfers.start = func(check func()) { check() }
	r := &servingRig{conf: conf, zone: zone}
	r.key, r.priv = signingKey(t, zone)
	zdr, err := NewZoneDataRepo()
	if err != nil {
		t.Fatal(err)
	}
	ar, _ := NewAgentRepo()
	nod := tdns.NewOwnerData(zone)
	nod.RRtypes.Set(dns.TypeDNSKEY, core.RRset{RRs: []dns.RR{r.key}})
	ar.Set(srUpstream, nod)
	zdr.Repo.Set(ZoneName(zone), ar)
	conf.InternalMp.ZoneDataRepo = zdr
	return r
}

func signingKey(t *testing.T, zone string) (*dns.DNSKEY, crypto.Signer) {
	t.Helper()
	key := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: 256, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
	priv, err := key.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	return key, priv.(crypto.Signer)
}

// soa is the zone's SOA at serial, signed by key, or unsigned with no key.
func soa(t *testing.T, zone string, serial uint32, key *dns.DNSKEY, priv crypto.Signer) *core.RRset {
	t.Helper()
	s := &dns.SOA{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
		Ns: "ns1." + zone, Mbox: "hostmaster." + zone, Serial: serial, Refresh: 7200, Retry: 1800, Expire: 604800, Minttl: 7200}
	rrset := &core.RRset{RRs: []dns.RR{s}}
	if key == nil {
		return rrset
	}
	now := time.Now()
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 3600},
		KeyTag: key.KeyTag(), SignerName: zone, Algorithm: key.Algorithm,
		Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(time.Hour).Unix())}
	if err := sig.Sign(priv, rrset.RRs); err != nil {
		t.Fatal(err)
	}
	rrset.RRSIGs = []dns.RR{sig}
	return rrset
}

// serving has every nameserver answer with rrset, and asked collect the
// nameservers asked.
func serving(t *testing.T, rrset *core.RRset, asked *[]string) {
	t.Helper()
	saved := servingLookup
	servingLookup = func(_ context.Context, _ string, ns string) ([]servedAnswer, error) {
		if asked != nil {
			*asked = append(*asked, ns)
		}
		if rrset == nil {
			return nil, errors.New("no answer")
		}
		return []servedAnswer{{RRset: rrset}}, nil
	}
	t.Cleanup(func() { servingLookup = saved })
}

// nodata has every nameserver answer with no RRset and no error.
func nodata(t *testing.T) {
	t.Helper()
	saved := servingLookup
	servingLookup = func(context.Context, string, string) ([]servedAnswer, error) { return []servedAnswer{{}}, nil }
	t.Cleanup(func() { servingLookup = saved })
}

// Every address of a nameserver is asked, and each must pass: one that
// serves an older copy, or an unsigned one, fails the check, though the
// other address of the same name serves the zone as it should.
func TestTheServingCheckAsksEveryAddressOfANameserver(t *testing.T) {
	const zone = "addrs.serving.example."
	const v4, v6 = "192.0.2.53:53", "[2001:db8::53]:53"
	key, priv := signingKey(t, zone)
	keys, ns, now := []dns.RR{key}, []string{"ns1." + zone}, time.Now()
	answering := func(answers ...servedAnswer) {
		saved := servingLookup
		servingLookup = func(context.Context, string, string) ([]servedAnswer, error) { return answers, nil }
		t.Cleanup(func() { servingLookup = saved })
	}

	answering(servedAnswer{Addr: v4, RRset: soa(t, zone, 40, key, priv)}, servedAnswer{Addr: v6, RRset: soa(t, zone, 39, key, priv)})
	if _, err := servingChainOK(context.Background(), zone, ns, keys, 40, now); err == nil || !strings.Contains(err.Error(), v6) {
		t.Errorf("an address that lags at 39, with the other at 40: %v", err)
	}
	answering(servedAnswer{Addr: v4, RRset: soa(t, zone, 40, key, priv)}, servedAnswer{Addr: v6, RRset: soa(t, zone, 40, nil, nil)})
	if _, err := servingChainOK(context.Background(), zone, ns, keys, 40, now); err == nil || !strings.Contains(err.Error(), v6) {
		t.Errorf("an address that serves the zone unsigned: %v", err)
	}
	answering(servedAnswer{Addr: v4, RRset: soa(t, zone, 41, key, priv)}, servedAnswer{Addr: v6, RRset: soa(t, zone, 40, key, priv)})
	if served, err := servingChainOK(context.Background(), zone, ns, keys, 40, now); err != nil || served != 40 {
		t.Errorf("both addresses at 40 or later: served %d, %v", served, err)
	}
}

func serverRoleStep(id string) InstrStep {
	return InstrStep{Number: 1, Of: 2, Digest: "d1", Taken: []string{serverRoleKey + id}}
}

// The record: a provider whose HSYNC3 record is added, with no role, has
// nothing to carry out (design 5.1): the judge agrees, and the transition
// is its last step alone, done once the parts hold the serial.
func TestARecordIsDoneWhenThePartsHoldIt(t *testing.T) {
	from := jAt(t, 41, `servers="a,b" suffix="n"`, freezeRecords[:2]...)
	to := jAt(t, 42, `servers="a,b" suffix="n"`, freezeRecords...)
	if rs := judgeTransition(from, to); len(rs) > 0 {
		t.Fatalf("the record is refused: %v", rs)
	}
	plan := planSteps(planView{from: from, to: to, held: rolesFor(from, from, 0)})
	if len(plan) != 1 || plan[0].key != lastStepKey {
		t.Fatalf("the steps: %v, want the last alone", plan)
	}
}

// A server role (design 5.1): the judge agrees it once the provider has a
// record; its step comes before the last and changes no set; at the
// provider's own agent it is held only once its nameservers serve the zone
// from its upstream, at the zone's serial or later, signed by the
// upstream's key. Another agent's part of it is its parts alone.
func TestAServerRoleStepWaitsUntilTheProvidersServersServeTheUpstreamsCopy(t *testing.T) {
	from := jAt(t, 42, `servers="a,b" signers="a"`, freezeRecords...)
	to := jAt(t, 43, `servers="a,b,n" signers="a"`, freezeRecords...)
	if rs := judgeTransition(from, to); len(rs) > 0 {
		t.Fatalf("the server role is refused: %v", rs)
	}
	held := rolesFor(from, from, 0)
	plan := planSteps(planView{from: from, to: to, held: held})
	if len(plan) != 2 || plan[0].key != serverRoleKey+srNewcomer || plan[0].kind != stepAddition || plan[0].sets != nil {
		t.Fatalf("the steps: %+v", plan)
	}
	if plan := planSteps(planView{from: from, to: to, held: rolesFor(to, to, 0)}); len(plan) != 1 {
		t.Fatalf("a step for a provider the sets held serve: %+v", plan)
	}

	r := newServingRig(t, "role.serving.example.", srNewcomer)
	step := serverRoleStep(srNewcomer)
	serving(t, soa(t, r.zone, 0, r.key, r.priv), nil)
	if serverRoleHolds(r.conf, r.zone, step) {
		t.Error("held while the nameservers serve serial 0, below the zone's 1")
	}
	// the next check waits for transferRecheck
	r.conf.InternalMp.transfers.zones[canonicalName(r.zone)].at = time.Now().Add(-transferRecheck)
	var asked []string
	serving(t, soa(t, r.zone, 7, r.key, r.priv), &asked)
	if !serverRoleHolds(r.conf, r.zone, step) {
		t.Error("not held once the nameservers serve the upstream's copy")
	}
	if !slices.Equal(asked, srNameservers) {
		t.Errorf("asked %v, want each of the provider's own nameservers", asked)
	}

	other := newServingRig(t, "other.serving.example.", "b.role.example.")
	serving(t, nil, nil)
	if !serverRoleHolds(other.conf, other.zone, step) {
		t.Error("another agent's part of the step waits for the newcomer's nameservers")
	}
}

// The floor is the serial the agent's copy came in at from its upstream, not
// the agent's own: a first load that lifted the agent's serial past the
// highest it published before (a zone added back, a restart) leaves the
// upstream's copy, which the provider's nameservers serve, below it for good.
// The status says the same floor; a nameserver that lags it still holds the
// step.
func TestALiftedCopyDoesNotStallTheServerRoleStep(t *testing.T) {
	r := newServingRig(t, "lifted.serving.example.", srNewcomer)
	mpzd, _ := Zones.Get(r.zone)
	mpzd.Lock()
	mpzd.IncomingSerial, mpzd.CurrentSerial = 40, 48
	mpzd.Unlock()
	step := serverRoleStep(srNewcomer)
	want := "waiting for n.role.example.'s nameservers to serve the zone from its upstream at serial 40 or later"
	now := time.Now()
	if got := serverRoleStatus(r.conf, r.zone, heldStep{InstrStep: step, at: now}, instructionsFor(ZoneName(r.zone)), now); got != want {
		t.Errorf("the status: %q, want %q", got, want)
	}
	serving(t, soa(t, r.zone, 39, r.key, r.priv), nil)
	if serverRoleHolds(r.conf, r.zone, step) {
		t.Error("held while the nameservers serve 39, below the copy's 40")
	}
	r.conf.InternalMp.transfers.zones[canonicalName(r.zone)].at = time.Now().Add(-transferRecheck)
	serving(t, soa(t, r.zone, 40, r.key, r.priv), nil)
	if !serverRoleHolds(r.conf, r.zone, step) {
		t.Error("not held at the upstream's serial, with the agent's own lifted to 48")
	}
}

// A reload with no multi-provider block stores no MP config. A transfer
// check started before it read the config again, found none, and panicked
// the agent. It now ends with nothing checked, and once the config is back
// the step's next look starts a check that holds.
func TestATransferCheckWithNoMPConfigEndsWithNothingChecked(t *testing.T) {
	r := newServingRig(t, "reload.serving.example.", srNewcomer)
	step := serverRoleStep(srNewcomer)
	serving(t, soa(t, r.zone, 7, r.key, r.priv), nil)
	var checks []func()
	r.conf.InternalMp.transfers.start = func(check func()) { checks = append(checks, check) }
	if serverRoleHolds(r.conf, r.zone, step) || len(checks) != 1 {
		t.Fatalf("held before a check, or %d checks started, want 1", len(checks))
	}
	mp := r.conf.MpConfig()
	r.conf.SetMpConfig(nil)
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("the check with no MP config panicked: %v", p)
			}
		}()
		checks[0]()
	}()
	r.conf.SetMpConfig(mp)
	if serverRoleHolds(r.conf, r.zone, step) || len(checks) != 2 {
		t.Fatalf("held with nothing checked, or %d checks started, want a second", len(checks))
	}
	checks[1]()
	if !serverRoleHolds(r.conf, r.zone, step) {
		t.Error("not held once a check with the config back passed")
	}
}

// The zone's first server role, with no signer role and no upstream on the
// newcomer's record (the walk into HSYNCPARAM management, its step 3). No
// provider's key signs the copy its nameservers serve, and the confirmation
// asked for one: the step never held, and the transition hung. With no
// provider to sign it, the confirmation is the serial alone; a signer named
// whose keys have not reached this agent is still waited for.
func TestAServerRoleWithNoSignerHoldsAtTheSerialAlone(t *testing.T) {
	step := serverRoleStep(srNewcomer)
	record := `3600 IN HSYNC3 ON n ` + srNewcomer + ` .`
	newcomer := func(zone, param string, records ...string) *Config {
		t.Helper()
		asMPAgent(t)
		instrTestZone(t, zone, append(records, `3600 IN HSYNCPARAM `+numberedText(param))...)
		conf := &Config{Config: &tdns.Config{}}
		mp := &MultiProviderConf{Role: "agent", Identity: srNewcomer}
		mp.Local.Nameservers = srNameservers
		conf.SetMpConfig(mp)
		conf.InternalMp.transfers.start = func(check func()) { check() }
		return conf
	}

	zone := "nosigner.serving.example."
	conf := newcomer(zone, `servers="n"`, record)
	serving(t, soa(t, zone, 0, nil, nil), nil)
	if serverRoleHolds(conf, zone, step) {
		t.Error("no signer: held while the nameservers serve serial 0, below the zone's 1")
	}
	// the status names no upstream, and tells no operator to point at one
	now := time.Now()
	if got, want := serverRoleStatus(conf, zone, heldStep{InstrStep: step, at: now.Add(-transferHelpAfter)}, instructionsFor(ZoneName(zone)), now), "waiting for n.role.example.'s nameservers to serve the zone at serial 1 or later"; got != want {
		t.Errorf("no signer: the status %q, want %q", got, want)
	}
	conf.InternalMp.transfers.zones[canonicalName(zone)].at = time.Now().Add(-transferRecheck)
	var asked []string
	serving(t, soa(t, zone, 7, nil, nil), &asked)
	if !serverRoleHolds(conf, zone, step) {
		t.Error("no signer: not held once the nameservers serve the zone's serial")
	}
	if !slices.Equal(asked, srNameservers) {
		t.Errorf("no signer: asked %v, want each of the provider's own nameservers", asked)
	}

	signed := "signer.serving.example."
	conf = newcomer(signed, `servers="a,n" signers="a"`, `3600 IN HSYNC3 ON a `+srUpstream+` .`, record)
	serving(t, soa(t, signed, 7, nil, nil), nil)
	if serverRoleHolds(conf, signed, step) {
		t.Error("a signer named, its keys not here: held at the serial alone")
	}
}

// The serving check reads the SOA of each nameserver: its serial at least
// the zone's by RFC 1982, and each RRSIG over it by a key of the expected
// signers, valid, verifying.
func TestTheServingCheckReadsTheSOAAndTheSigners(t *testing.T) {
	zone := "check.serving.example."
	key, priv := signingKey(t, zone)
	stranger, strangerPriv := signingKey(t, zone)
	keys := []dns.RR{key}
	for _, c := range []struct {
		name  string
		rrset *core.RRset
		min   uint32
		ok    bool
	}{
		{"the upstream's copy", soa(t, zone, 10, key, priv), 10, true},
		{"a serial past the wrap", soa(t, zone, 3, key, priv), 0xfffffff0, true},
		{"a serial below the zone's", soa(t, zone, 9, key, priv), 10, false},
		{"unsigned", soa(t, zone, 10, nil, nil), 10, false},
		{"signed by another key", soa(t, zone, 10, stranger, strangerPriv), 10, false},
		{"no RRset and no error (NODATA)", nil, 10, false},
	} {
		if c.rrset == nil {
			nodata(t)
		} else {
			serving(t, c.rrset, nil)
		}
		served, err := servingChainOK(context.Background(), zone, srNameservers, keys, c.min, time.Now())
		if (err == nil) != c.ok {
			t.Errorf("%s: %v, want ok %v", c.name, err, c.ok)
		}
		if c.ok && served != c.rrset.RRs[0].(*dns.SOA).Serial {
			t.Errorf("%s: served %d", c.name, served)
		}
	}
	serving(t, soa(t, zone, 10, key, priv), nil)
	if _, err := servingChainOK(context.Background(), zone, nil, keys, 1, time.Now()); err == nil {
		t.Error("ok with no nameserver named")
	}
	if _, err := servingChainOK(context.Background(), zone, srNameservers, nil, 1, time.Now()); err == nil {
		t.Error("ok with no key of the expected signers")
	}
}

// The status: every agent says whose nameservers the step waits for, at
// what serial; the provider's own, past transferHelpAfter, what its
// operator must point where; nothing once held.
func TestTheStatusSaysWhatTheOperatorMustPoint(t *testing.T) {
	r := newServingRig(t, "status.serving.example.", srNewcomer)
	step := serverRoleStep(srNewcomer)
	want := "waiting for n.role.example.'s nameservers to serve the zone from its upstream at serial 1 or later"
	point := "its operator must point ns1.n.example., ns2.n.example. at a.role.example. for the zone's transfer"
	now := time.Now()
	if got := serverRoleStatus(r.conf, r.zone, heldStep{InstrStep: step, at: now}, instructionsFor(ZoneName(r.zone)), now); got != want {
		t.Errorf("the status: %q, want %q", got, want)
	}
	got := serverRoleStatus(r.conf, r.zone, heldStep{InstrStep: step, at: now.Add(-transferHelpAfter)}, instructionsFor(ZoneName(r.zone)), now)
	if !strings.HasPrefix(got, want) || !strings.HasSuffix(got, point) {
		t.Errorf("the status after a while: %q, want what to point where", got)
	}
	other := newServingRig(t, "status.other.serving.example.", "b.role.example.")
	if got := serverRoleStatus(other.conf, other.zone, heldStep{InstrStep: step, at: now.Add(-transferHelpAfter)}, instructionsFor(ZoneName(other.zone)), now); !strings.HasPrefix(got, "waiting for n.role.example.'s") || strings.Contains(got, "point") {
		t.Errorf("another agent's status: %q", got)
	}
	serving(t, soa(t, r.zone, 1, r.key, r.priv), nil)
	if !serverRoleHolds(r.conf, r.zone, step) {
		t.Fatal("not held")
	}
	if got := serverRoleStatus(r.conf, r.zone, heldStep{InstrStep: step, at: now}, instructionsFor(ZoneName(r.zone)), now); got != "" {
		t.Errorf("the status once held: %q", got)
	}
}

// What the operator must point at is the upstream of the reading the rest of
// the status is made from (cubic on #365). Looked up again, one status line
// could mix two readings of the zone: its wait by one, the upstream by the
// next. The zone's own reading has the newcomer's upstream a; the reading
// handed, b.
func TestWhatTheOperatorMustPointAtIsByTheStatussReading(t *testing.T) {
	r := newServingRig(t, "reading.serving.example.", srNewcomer)
	const later = "later.reading.serving.example."
	instrTestZone(t, later, `3600 IN HSYNC3 ON a `+srUpstream+` .`, `3600 IN HSYNC3 ON b b.role.example. .`,
		`3600 IN HSYNC3 ON n `+srNewcomer+` b`, `3600 IN HSYNCPARAM `+numberedText(`servers="a,b,n" signers="a,b"`))
	in := instructionsFor(ZoneName(later))
	if in == nil {
		t.Fatal("no reading of the later instructions")
	}
	want := "; its operator must point ns1.n.example., ns2.n.example. at b.role.example. for the zone's transfer"
	if got := operatorMustPoint(r.conf, r.conf.MpConfig(), in, r.zone, srNewcomer); got != want {
		t.Errorf("by the reading handed: %q, want %q", got, want)
	}
}

// The status runners go by the reading handed, the active reading the step
// was read with (CodeRabbit on #365). Read again, an activation meanwhile
// had one line tell one serial's step by the next one's reading: its wait,
// and the upstream to point at. The zone's own reading has the newcomer's
// upstream a; one reading handed has b, another no upstream and no signer.
func TestTheStatusRunnersGoByTheReadingHanded(t *testing.T) {
	r := newServingRig(t, "handed.serving.example.", srNewcomer)
	reading := func(zone string, records ...string) *Instructions {
		t.Helper()
		instrTestZone(t, zone, records...)
		in := instructionsFor(ZoneName(zone))
		if in == nil {
			t.Fatalf("no reading of %s", zone)
		}
		return in
	}
	toB := reading("b.handed.serving.example.", `3600 IN HSYNC3 ON a `+srUpstream+` .`, `3600 IN HSYNC3 ON b b.role.example. .`,
		`3600 IN HSYNC3 ON n `+srNewcomer+` b`, `3600 IN HSYNCPARAM `+numberedText(`servers="a,b,n" signers="a,b"`))
	unsigned := reading("unsigned.handed.serving.example.", `3600 IN HSYNC3 ON n `+srNewcomer+` .`, `3600 IN HSYNCPARAM `+numberedText(`servers="n"`))
	const atB = "at b.role.example. for the zone's transfer"
	now := time.Now()
	waited := heldStep{InstrStep: serverRoleStep(srNewcomer), at: now.Add(-transferHelpAfter)}
	if got := serverRoleStatus(r.conf, r.zone, waited, toB, now); !strings.HasSuffix(got, atB) {
		t.Errorf("a server role's status by a reading with the upstream b: %q", got)
	}
	if got, want := serverRoleStatus(r.conf, r.zone, waited, unsigned, now), "waiting for n.role.example.'s nameservers to serve the zone at serial 1 or later"; got != want {
		t.Errorf("a server role's status by a reading where no provider signs: %q, want %q", got, want)
	}
	step := r.holdingUpstreamStep(t)
	if got := upstreamStatus(r.conf, r.zone, heldStep{InstrStep: step, at: now}, toB, now); !strings.HasSuffix(got, atB) {
		t.Errorf("an upstream's status by a reading with the upstream b: %q", got)
	}
	// the status line hands its runners the active reading it read the step
	// with: the store's, b, where the zone's own copy says a
	store := loadStore(t, nil)
	knownAs(t, store, r.zone, toB)
	if err := store.setStep(r.zone, sd(toB), step, nil); err != nil {
		t.Fatal(err)
	}
	r.conf.InternalMp.Instructions = store
	if line := r.conf.reconcileLine(r.zone, now); !strings.Contains(line, atB) {
		t.Errorf("the status line by the store's reading, with the upstream b: %q", line)
	}
}

// A provider that a thaw's activation puts in servers= or signers=, a list
// it was not in, is asked for the zone's state by every agent: peer-role
// (design 5.1), as at a refresh.
func TestAProviderThatEntersAListIsAskedForItsState(t *testing.T) {
	r := newRefreshRig(t, "entered.serving.example.")
	recs := []h3rec{{usAgent, true}, {otherAgent, true}, {thirdAgent, true}}
	r.serve(t, recs, []string{usAgent, otherAgent})
	from := r.mpzd.instructions()
	r.serve(t, recs, []string{usAgent, otherAgent, thirdAgent})
	r.t.peersEntered(ZoneName(r.mpzd.ZoneName), from, r.mpzd.instructions())
	if got := r.asked(); len(got) != 1 || got[thirdAgent] != catchUpPeerRole {
		t.Errorf("asked %v, want the provider that entered servers= with peer-role", got)
	}
}

// putBackRig is an answer rig ("us", p2, p3) whose zone lists servers= and
// signers= as given.
func newPutBackRig(t *testing.T, zone, param string) *answerRig {
	t.Helper()
	asMPAgent(t)
	mpzd := instrTestZone(t, zone, `3600 IN HSYNC3 ON us `+usAgent+` .`, `3600 IN HSYNC3 ON p2 agent.p2.example. .`,
		`3600 IN HSYNC3 ON p3 agent.p3.example. .`, `3600 IN HSYNCPARAM `+numberedText(param))
	return answerRigOn(t, mpzd, nil)
}

// sentTo are the recipients of what is queued, sorted.
func (r *answerRig) sentTo() []string {
	var out []string
	for _, m := range r.queue.GetPendingMessages() {
		out = append(out, m.RecipientID)
	}
	slices.Sort(out)
	return out
}

// A provider put back into servers= (design 5.1): its own agent sends a
// complete replace of what it may now contribute, NS, in the catch-up
// answer's form, to every other member and to its combiner; a provider
// that did not enter a list sends nothing.
func TestAProviderPutBackSendsItsContributionsAgain(t *testing.T) {
	r := newPutBackRig(t, "putback.serving.example.", `servers="us,p2" signers="p2"`)
	from := readOf(t, `3600 IN HSYNC3 ON us `+usAgent+` .`, `3600 IN HSYNC3 ON p2 agent.p2.example. .`, `3600 IN HSYNCPARAM `+numberedText(`servers="p2" signers="p2"`))
	if !enteredAList(from, instructionsFor(r.zone), usAgent) || enteredAList(from, instructionsFor(r.zone), "agent.p2.example.") {
		t.Fatal("enteredAList: us entered servers=, p2 entered nothing")
	}
	r.holds(t, r.ns("ns.us.example."))
	members, combiner, _ := r.conf.putBackOps(r.zdr, r.zone)
	for _, o := range [][]core.RROperation{members, combiner} {
		if len(o) != 1 || o[0].Operation != "replace" || o[0].RRtype != "NS" || len(o[0].Records) != 1 {
			t.Errorf("the put-back: %+v, want a complete replace of its NS", o)
		}
	}
	r.conf.putBack(r.zdr, r.zone)
	if got := r.sentTo(); !slices.Equal(got, []string{"agent.p2.example.", "agent.p3.example.", answerCombiner}) {
		t.Errorf("sent to %v, want the two other members and the combiner", got)
	}
	// p2 entered no list: nothing goes
	r.conf.SetMpConfig(&MultiProviderConf{Role: "agent", Identity: "agent.p3.example."})
	if members, _, _ := r.conf.putBackOps(r.zdr, r.zone); members != nil {
		t.Errorf("a provider in no list sends %+v", members)
	}
}

// A server put back gets no NS until its operator adds them: the replace
// carries the NS its own data holds, none after its records were
// withdrawn, and its operator's once added.
func TestAServerPutBackGetsNoNSUntilItsOperatorAddsThem(t *testing.T) {
	r := newPutBackRig(t, "nons.serving.example.", `servers="us,p2" signers="p2"`)
	if members, _, _ := r.conf.putBackOps(r.zdr, r.zone); len(members) != 1 || members[0].RRtype != "NS" || len(members[0].Records) != 0 {
		t.Fatalf("the put-back: %+v, want an empty replace of its NS", members)
	}
	r.holds(t, r.ns("ns.us.example."))
	if op := ops(r.answer(t))["NS"]; len(op.Records) != 1 {
		t.Errorf("the NS its operator added: %+v", op)
	}
}

// The record's newcomer: every agent's status shows whether each member has
// caught up, from the member's own stamp (design 5.1).
func TestEveryAgentsStatusShowsWhetherAMemberHasCaughtUp(t *testing.T) {
	r := newThawRig(t, "caughtup.serving.example.", roleA)
	caughtUp := false
	tbl := newStampTable(roleA, r.store, 1, true, nil)
	tbl.caughtUp = func(string) bool { return caughtUp }
	if st, ok := tbl.ownStamp(r.zone); !ok || st.CaughtUp {
		t.Fatalf("the stamp says caught up before it has: %+v", st)
	}
	caughtUp = true
	if st, _ := tbl.ownStamp(r.zone); !st.CaughtUp || !memberRow(roleN, st).CaughtUp {
		t.Error("the stamp or the status row does not say caught up")
	}
}

// A put-back's replace wins over the leader's withdrawal by the serial each
// was sent under, whatever the clocks (S16's order, design 5.2): the
// withdrawal made under 42, the put-back under 43 with an earlier clock.
func TestAPutBackWinsOverTheLeadersWithdrawalBySerial(t *testing.T) {
	zdr, err := NewZoneDataRepo()
	if err != nil {
		t.Fatal(err)
	}
	under := func(serial uint32) *MsgStamp {
		return &MsgStamp{InstrStamp: InstrStamp{Known: true, Active: serial, ActiveDigest: "d"}}
	}
	now := time.Now()
	withdrawal := &SynchedDataUpdate{Zone: "order.serving.example.", AgentId: srNewcomer, OriginatingTime: now, OriginatingDistID: "w1", OriginatingInstr: under(42)}
	putBack := &SynchedDataUpdate{Zone: "order.serving.example.", AgentId: srNewcomer, OriginatingTime: now.Add(-time.Minute), OriginatingDistID: "p1", OriginatingInstr: under(43)}
	if older, _ := zdr.noteReplaceOrigin(withdrawal, dns.TypeNS); older {
		t.Fatal("the withdrawal is older than nothing")
	}
	if older, _ := zdr.noteReplaceOrigin(putBack, dns.TypeNS); older {
		t.Error("the put-back under 43 is taken as older than the withdrawal under 42")
	}
}

// A server role given again by a later transition, with the same sets, is
// another step to the book: an earlier confirmation does not hold it.
func TestAServerRoleGivenAgainIsCheckedAgain(t *testing.T) {
	r := newServingRig(t, "again.serving.example.", srNewcomer)
	s := newStore(t)
	withStore(t, s)
	r.conf.InternalMp.Instructions = s
	step := serverRoleStep(srNewcomer)
	activeAs(t, s, r.zone, jAt(t, 43, `servers="a,b,n" signers="a"`, freezeRecords...))
	serving(t, soa(t, r.zone, 1, r.key, r.priv), nil)
	if !serverRoleHolds(r.conf, r.zone, step) {
		t.Fatal("not held under 43")
	}
	activeAs(t, s, r.zone, jAt(t, 45, `servers="a,b,n" signers="a"`, freezeRecords...))
	serving(t, soa(t, r.zone, 0, r.key, r.priv), nil)
	if serverRoleHolds(r.conf, r.zone, step) {
		t.Error("held under 45 by the confirmation under 43")
	}
}

// When the transfer confirmation passes, the zone's turn is asked at once:
// an agent that leads the zone counts its own step held there, not at its
// next tick.
func TestAPassingTransferConfirmationAsksTheZonesTurn(t *testing.T) {
	r := newReconcileRig(t, "wake.serving.example.", roleA)
	r.v = jAt(t, 42, `servers="a,b,n" signers="a" suffix="v"`, freezeRecords...)
	r.holdUnjudged(r.v, time.Now())
	r.hear(roleN, tells(r.n, r.v), true)
	r.thawNow()
	key, priv := signingKey(t, r.zone)
	mpzd, _ := Zones.Get(r.zone)
	mpzd.EnsureMP()
	mpzd.Lock()
	mpzd.MP.LocalDNSKEYs = []dns.RR{key}
	mpzd.Unlock()
	r.conf.MpConfig().Local.Nameservers = srNameservers
	r.conf.InternalMp.transfers.start = func(check func()) { check() }
	serving(t, soa(t, r.zone, 100, key, priv), nil)
	b := &r.conf.InternalMp.thaws
	b.mu.Lock()
	b.pending = nil
	b.mu.Unlock()
	if !serverRoleHolds(r.conf, r.zone, serverRoleStep(roleA)) {
		t.Fatal("not held")
	}
	b.mu.Lock()
	asked := b.pending[canonicalName(r.zone)]
	b.mu.Unlock()
	if !asked {
		t.Error("the zone's turn is not asked when the transfer confirmation passes")
	}
}

// An agent with no MP config (a reload that dropped it) cannot tell whose
// server role a step is: it holds none, and a put back sends nothing.
func TestAnAgentWithNoMPConfigHoldsNoServerRoleAndPutsNothingBack(t *testing.T) {
	zone := "nompconf.serving.example."
	conf := &Config{Config: &tdns.Config{}}
	conf.InternalMp.MPTransport = &MPTransportBridge{}
	if serverRoleHolds(conf, zone, serverRoleStep(srNewcomer)) {
		t.Error("held with no MP config")
	}
	conf.putBack(nil, ZoneName(zone))
	if ops, toCombiner, types := conf.putBackOps(nil, ZoneName(zone)); ops != nil || toCombiner != nil || types != nil {
		t.Errorf("a put back with no MP config: %v, %v, %v", ops, toCombiner, types)
	}
}

// A stamp tells that its member holds a step of the transition to the
// active serial only at that serial and digest: one of an earlier
// transition can tell the same step and sets (a server role given again).
func TestAToldStepIsHeldOnlyAtTheActiveSerial(t *testing.T) {
	step := serverRoleStep(srNewcomer)
	active := SerialDigest{Serial: 7, Digest: "d7"}
	told := InstrStamp{Known: true, Active: 7, ActiveDigest: "d7", Reconciling: true, Step: &step, StepHeld: true}
	if !stampHoldsStep(told, active, step) {
		t.Fatal("a stamp at the active serial that holds the step is not read as holding it")
	}
	for name, change := range map[string]func(*InstrStamp){
		"an earlier transition's":      func(s *InstrStamp) { s.Active, s.ActiveDigest = 5, "d5" },
		"another digest at the serial": func(s *InstrStamp) { s.ActiveDigest = "dx" },
		"not known":                    func(s *InstrStamp) { s.Known = false },
		"not held":                     func(s *InstrStamp) { s.StepHeld = false },
	} {
		st := told
		change(&st)
		if stampHoldsStep(st, active, step) {
			t.Errorf("%s stamp is read as holding the step", name)
		}
	}
}

// Keys can share a key tag: an RRSIG holds when one of the keys that match
// its tag, algorithm and signer verifies it, the first of them or not.
func TestTheServingCheckTriesEveryKeyOfTheRRSIGsTag(t *testing.T) {
	zone := "tag.serving.example."
	key, priv := signingKey(t, zone)
	twin := sameTagKey(t, key)
	rrset := soa(t, zone, 10, key, priv)
	if err := signedByOneOf(rrset, []dns.RR{twin, key}, time.Now()); err != nil {
		t.Errorf("a key of the same tag listed first: %v", err)
	}
	if err := signedByOneOf(rrset, []dns.RR{twin}, time.Now()); err == nil {
		t.Error("verified by the key of the same tag alone")
	}
}

// sameTagKey is a DNSKEY other than key with key's tag: its public key with
// two of its 16-bit words swapped, which the tag's sum does not see.
func sameTagKey(t *testing.T, key *dns.DNSKEY) *dns.DNSKEY {
	t.Helper()
	pub, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for j := 2; j+1 < len(pub); j += 2 {
		if pub[0] != pub[j] || pub[1] != pub[j+1] {
			pub[0], pub[1], pub[j], pub[j+1] = pub[j], pub[j+1], pub[0], pub[1]
			break
		}
	}
	twin := *key
	twin.PublicKey = base64.StdEncoding.EncodeToString(pub)
	if twin.PublicKey == key.PublicKey || twin.KeyTag() != key.KeyTag() {
		t.Fatalf("no other key of tag %d", key.KeyTag())
	}
	return &twin
}
