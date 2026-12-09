/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdnsmp

import (
	"context"
	"crypto"
	"encoding/base32"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// dsParent is a signed parent zone for the DS looks (#437), with a validator of
// the test's own that holds the parent's key Secure, as the IMR holds it once it
// has chained the key from the trust anchor. The looks validate with it.
type dsParent struct {
	zone, child string
	key         *dns.DNSKEY
	priv        crypto.Signer
	rrcache     *cache.RRsetCacheT
}

func newDSParent(t *testing.T, parent, child string) *dsParent {
	t.Helper()
	key, priv := signingKey(t, parent)
	rrcache := cache.NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	rrcache.DnskeyCache = cache.NewDnskeyCache() // not the process-wide one
	p := &dsParent{zone: parent, child: child, key: key, priv: priv, rrcache: rrcache}
	p.holdKey(parent, key)
	rrcache.ZoneMap.Set(parent, &cache.Zone{ZoneName: parent, State: cache.ValidationStateSecure})
	prev := parentDSValidator
	parentDSValidator = func() dsValidator { return p.rrcache }
	t.Cleanup(func() { parentDSValidator = prev })
	return p
}

// holdKey has the validator hold key, of zone, Secure.
func (p *dsParent) holdKey(zone string, key *dns.DNSKEY) {
	p.rrcache.DnskeyCache.Set(zone, key.KeyTag(), &cache.CachedDnskeyRRset{Name: zone, Keyid: key.KeyTag(),
		State: cache.ValidationStateSecure, Dnskey: *key, Expiration: time.Now().Add(time.Hour)})
}

// insecure makes the parent provably insecure: the validator holds its zone
// Insecure, as the IMR does for a parent with no secure chain to it.
func (p *dsParent) insecure() *dsParent {
	p.rrcache.ZoneMap.Set(p.zone, &cache.Zone{ZoneName: p.zone, State: cache.ValidationStateInsecure})
	return p
}

func dsTestRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatalf("NewRR %q: %v", s, err)
	}
	return rr
}

// ds is a DS record of the child under tag.
func (p *dsParent) ds(t *testing.T, tag uint16) dns.RR {
	t.Helper()
	return dsTestRR(t, fmt.Sprintf("%s 3600 IN DS %d 13 2 %s", p.child, tag, strings.Repeat(fmt.Sprintf("%02x", tag&0xff), 32)))
}

// record is how a look holds the DS of the child under tag.
func (p *dsParent) record(t *testing.T, tag uint16) parentDSRecord {
	t.Helper()
	ds := p.ds(t, tag).(*dns.DS)
	return parentDSRecord{ds.KeyTag, ds.Algorithm, ds.DigestType, strings.ToLower(ds.Digest)} // not-a-name: a hex digest
}

func (p *dsParent) soa(t *testing.T) dns.RR {
	t.Helper()
	return dsTestRR(t, p.zone+" 3600 IN SOA ns1."+p.zone+" hostmaster."+p.zone+" 1 7200 1800 604800 300")
}

// sign is rrs with an RRSIG over them by the parent's key.
func (p *dsParent) sign(t *testing.T, rrs ...dns.RR) []dns.RR {
	t.Helper()
	return signedBy(t, p.zone, p.key, p.priv, rrs...)
}

// signedBy is rrs with an RRSIG over them by key, of signer.
func signedBy(t *testing.T, signer string, key *dns.DNSKEY, priv crypto.Signer, rrs ...dns.RR) []dns.RR {
	t.Helper()
	now := time.Now()
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Ttl: rrs[0].Header().Ttl}, KeyTag: key.KeyTag(), SignerName: signer, Algorithm: key.Algorithm,
		Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(time.Hour).Unix())}
	if err := sig.Sign(priv, rrs); err != nil {
		t.Fatal(err)
	}
	return append(slices.Clone(rrs), sig)
}

// nsec3Of is an NSEC3 record of zone with no salt and no extra iterations: at
// name's hash when match is set, otherwise covering it, its owner just below the
// hash and its next just above.
func nsec3Of(t *testing.T, zone, name string, match bool, flags uint8, types ...uint16) dns.RR {
	t.Helper()
	b32 := base32.HexEncoding.WithPadding(base32.NoPadding)
	h := dns.HashName(name, dns.SHA1, 0, "")
	raw, err := b32.DecodeString(h)
	if err != nil {
		t.Fatalf("hash of %s: %v", name, err)
	}
	step := func(d byte) string {
		c := slices.Clone(raw)
		for i := len(c) - 1; i >= 0; i-- {
			old := c[i]
			if d == 1 {
				c[i]++
				if old != 0xff {
					break
				}
			} else {
				c[i]--
				if old != 0 {
					break
				}
			}
		}
		return b32.EncodeToString(c)
	}
	owner := h
	if !match {
		owner = step(0)
	}
	return &dns.NSEC3{Hdr: dns.RR_Header{Name: strings.ToLower(owner) + "." + zone, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 3600},
		Hash: dns.SHA1, Flags: flags, HashLength: 20, NextDomain: step(1), TypeBitMap: types}
}

// dsAsked is what a test's parent server was asked.
type dsAsked struct {
	mu       sync.Mutex
	udp, tcp int
	do, rd   bool
}

func (a *dsAsked) get() (udp, tcp int, do, rd bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.udp, a.tcp, a.do, a.rd
}

// dsServer is a parent server that answers with the reply answer makes of a reply
// to the query, over TCP and over UDP at the same port, and counts each.
func dsServer(t *testing.T, answer func(r *dns.Msg)) (string, *dsAsked) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	pc, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		ln.Close()
		t.Fatalf("listen udp on the tcp port: %v", err)
	}
	asked := &dsAsked{}
	serve := func(udp bool) dns.HandlerFunc {
		return func(w dns.ResponseWriter, q *dns.Msg) {
			r := new(dns.Msg)
			r.SetReply(q)
			r.Authoritative = true
			asked.mu.Lock()
			if udp {
				asked.udp++
			} else {
				asked.tcp++
				opt := q.IsEdns0()
				asked.do, asked.rd = opt != nil && opt.Do(), q.RecursionDesired
			}
			asked.mu.Unlock()
			answer(r)
			_ = w.WriteMsg(r)
		}
	}
	var started sync.WaitGroup
	started.Add(2)
	tcpSrv := &dns.Server{Listener: ln, Handler: serve(false), NotifyStartedFunc: started.Done}
	udpSrv := &dns.Server{PacketConn: pc, Handler: serve(true), NotifyStartedFunc: started.Done}
	go func() { _ = tcpSrv.ActivateAndServe() }()
	go func() { _ = udpSrv.ActivateAndServe() }()
	started.Wait()
	t.Cleanup(func() { _ = tcpSrv.Shutdown(); _ = udpSrv.Shutdown() })
	return ln.Addr().String(), asked
}

// The DS is asked over TCP alone, with DNSSEC OK and no recursion: no UDP, so no
// truncation. A reply truncated over TCP as well is no answer (#437).
func TestTheParentIsAskedForTheDSOverTCPAloneWithDNSSECOK(t *testing.T) {
	p := newDSParent(t, "parent.example.", "child.parent.example.")
	server, asked := dsServer(t, func(r *dns.Msg) { r.Answer = p.sign(t, p.ds(t, 1)) })
	got, err := askParentDS(p.child, p.zone, server)
	if err != nil || len(got) != 1 {
		t.Fatalf("the signed DS over TCP: %v, err %v; want the one DS", got, err)
	}
	if udp, tcp, do, rd := asked.get(); udp != 0 || tcp != 1 || !do || rd {
		t.Errorf("asked over UDP %d times and over TCP %d, DO %v, RD %v; want TCP once, DO set, RD clear", udp, tcp, do, rd)
	}
	truncated, _ := dsServer(t, func(r *dns.Msg) { r.Truncated = true })
	if got, err := askParentDS(p.child, p.zone, truncated); err == nil {
		t.Errorf("a reply truncated over TCP: %v, want no answer", got)
	}
}

// Each server's reply is read as it validates against the parent's keys: a
// secure DS RRset tells those records, a secure denial at the delegation tells no
// DS (an NSEC3 opt-out span as well), and a reply that is bogus or indeterminate,
// a referral, or a denial by the child's own zone, is no answer (#437).
func TestAParentServersDSReplyCountsOnlyAsItValidates(t *testing.T) {
	const parent, child = "parent.example.", "child.parent.example."
	p := newDSParent(t, parent, child)
	stray, strayPriv := signingKey(t, parent) // a key of the parent's name the parent does not hold
	childKey, childPriv := signingKey(t, child)
	p.holdKey(child, childKey) // the child is signed, its key chained through the parent's DS

	ds := p.ds(t, 1)
	otherDS := p.sign(t, p.ds(t, 2))
	nsecCut := dsTestRR(t, child+" 3600 IN NSEC zzz."+parent+" NS RRSIG NSEC")
	nsecCutDS := dsTestRR(t, child+" 3600 IN NSEC zzz."+parent+" NS DS RRSIG NSEC")
	nsecApex := dsTestRR(t, parent+" 3600 IN NSEC zzz."+parent+" SOA NS RRSIG NSEC DNSKEY")
	childSOA := dsTestRR(t, child+" 3600 IN SOA ns1."+child+" hostmaster."+child+" 1 7200 1800 604800 300")
	childNSEC := dsTestRR(t, child+" 3600 IN NSEC www."+child+" SOA NS RRSIG NSEC DNSKEY")
	nsec3Cut := nsec3Of(t, parent, child, true, 0, dns.TypeNS)
	nsec3Apex := nsec3Of(t, parent, parent, true, 0, dns.TypeSOA, dns.TypeNS, dns.TypeRRSIG, dns.TypeDNSKEY, dns.TypeNSEC3PARAM)
	nsec3OptOut := nsec3Of(t, parent, child, false, 1)
	referral := dsTestRR(t, child+" 3600 IN NS ns1."+child)
	// a signature over another DS, served over this one
	forged := append([]dns.RR{ds}, otherDS[1])

	join := func(sets ...[]dns.RR) []dns.RR { return slices.Concat(sets...) }
	for _, c := range []struct {
		name     string
		rcode    int
		answer   []dns.RR
		auth     []dns.RR
		records  int
		answered bool
	}{
		{"a secure DS RRset", dns.RcodeSuccess, p.sign(t, ds), nil, 1, true},
		{"a DS RRset signed by a key the parent does not hold", dns.RcodeSuccess, signedBy(t, parent, stray, strayPriv, ds), nil, 0, false},
		{"a DS RRset whose signature is over another", dns.RcodeSuccess, forged, nil, 0, false},
		{"a DS RRset with no signature", dns.RcodeSuccess, []dns.RR{ds}, nil, 0, false},
		{"a secure NSEC denial at the delegation", dns.RcodeSuccess, nil, join(p.sign(t, p.soa(t)), p.sign(t, nsecCut)), 0, true},
		{"an NSEC at the delegation that holds DS", dns.RcodeSuccess, nil, join(p.sign(t, p.soa(t)), p.sign(t, nsecCutDS)), 0, false},
		{"a secure NXDOMAIN", dns.RcodeNameError, nil, join(p.sign(t, p.soa(t)), p.sign(t, nsecApex)), 0, true},
		{"a secure NSEC3 denial at the delegation", dns.RcodeSuccess, nil, join(p.sign(t, p.soa(t)), p.sign(t, nsec3Cut)), 0, true},
		{"an NSEC3 opt-out span", dns.RcodeSuccess, nil, join(p.sign(t, p.soa(t)), p.sign(t, nsec3Apex), p.sign(t, nsec3OptOut)), 0, true},
		{"a denial with no signature", dns.RcodeSuccess, nil, []dns.RR{p.soa(t), nsecCut}, 0, false},
		{"a denial by the parent's SOA alone", dns.RcodeSuccess, nil, p.sign(t, p.soa(t)), 0, false},
		{"the child's own denial, from a server that hosts both", dns.RcodeSuccess, nil,
			join(signedBy(t, child, childKey, childPriv, childSOA), signedBy(t, child, childKey, childPriv, childNSEC)), 0, false},
		{"a referral", dns.RcodeSuccess, nil, []dns.RR{referral}, 0, false},
		{"SERVFAIL", dns.RcodeServerFailure, nil, nil, 0, false},
	} {
		server, _ := dsServer(t, func(r *dns.Msg) { r.Rcode, r.Answer, r.Ns = c.rcode, c.answer, c.auth })
		got, err := askParentDS(child, parent, server)
		if (err == nil) != c.answered || len(got) != c.records {
			t.Errorf("%s: %d records, err %v; want %d records, answered %v", c.name, len(got), err, c.records, c.answered)
		}
	}
}

// A server that hosts both zones and answers the DS from the child's side, at
// every server of the parent, makes nothing known: the zone is not read as
// unsigned at the parent, and no DS step ends on it (#437).
func TestTheChildsOwnDenialAtEveryParentServerTellsNothing(t *testing.T) {
	const parent, child = "parent.example.", "child.parent.example."
	p := newDSParent(t, parent, child)
	childKey, childPriv := signingKey(t, child)
	p.holdKey(child, childKey)
	childSOA := dsTestRR(t, child+" 3600 IN SOA ns1."+child+" hostmaster."+child+" 1 7200 1800 604800 300")
	childNSEC := dsTestRR(t, child+" 3600 IN NSEC www."+child+" SOA NS RRSIG NSEC DNSKEY")
	auth := slices.Concat(signedBy(t, child, childKey, childPriv, childSOA), signedBy(t, child, childKey, childPriv, childNSEC))
	a, _ := dsServer(t, func(r *dns.Msg) { r.Ns = auth })
	b, _ := dsServer(t, func(r *dns.Msg) { r.Ns = auth })
	seen, err := dsAtEveryServer([]string{a, b}, func(s string) ([]dns.RR, error) { return askParentDS(child, parent, s) })
	if err == nil || seen.unsigned {
		t.Errorf("the child's denial at every server: seen %+v, err %v; want nothing known", seen, err)
	}
}

// A provably insecure parent's replies are read as they stand, over TCP: a DS
// RRset tells its records and a denial from the parent no DS, signed or not. A
// denial by the child's own zone is still no answer, and so is a referral (#437).
func TestAProvablyInsecureParentIsReadAsItStands(t *testing.T) {
	const parent, child = "parent.example.", "child.parent.example."
	p := newDSParent(t, parent, child).insecure()
	childSOA := dsTestRR(t, child+" 3600 IN SOA ns1."+child+" hostmaster."+child+" 1 7200 1800 604800 300")
	for _, c := range []struct {
		name     string
		answer   []dns.RR
		auth     []dns.RR
		records  int
		answered bool
	}{
		{"an unsigned DS RRset", []dns.RR{p.ds(t, 1)}, nil, 1, true},
		{"an unsigned denial by the parent", nil, []dns.RR{p.soa(t)}, 0, true},
		{"an unsigned denial by the child", nil, []dns.RR{childSOA}, 0, false},
		{"a referral", nil, []dns.RR{dsTestRR(t, child+" 3600 IN NS ns1."+child)}, 0, false},
	} {
		server, _ := dsServer(t, func(r *dns.Msg) { r.Answer, r.Ns = c.answer, c.auth })
		got, err := askParentDS(child, parent, server)
		if (err == nil) != c.answered || len(got) != c.records {
			t.Errorf("%s: %d records, err %v; want %d records, answered %v", c.name, len(got), err, c.records, c.answered)
		}
	}
}

// Each server's reply is validated on its own, never by the verdict the IMR's
// cache holds for the same name and type: a DS RRset the cache holds Secure is no
// answer from a server once no key of the parent validates it (#437).
func TestEachServersDSReplyIsValidatedOnItsOwn(t *testing.T) {
	const parent, child = "parent.example.", "child.parent.example."
	p := newDSParent(t, parent, child)
	served := p.sign(t, p.ds(t, 1))
	held := &core.RRset{Name: child, Class: dns.ClassINET, RRtype: dns.TypeDS, RRs: served[:1], RRSIGs: served[1:]}
	p.rrcache.Set(child, dns.TypeDS, &cache.CachedRRset{Name: child, RRtype: dns.TypeDS, RRset: held,
		Context: cache.ContextAnswer, State: cache.ValidationStateSecure, Expiration: time.Now().Add(time.Hour)})
	p.rrcache.DnskeyCache = cache.NewDnskeyCache() // the parent's key is no longer held, and nothing fetches it
	if state, _ := p.rrcache.ValidateRRset(context.Background(), held); state != cache.ValidationStateSecure {
		t.Fatalf("the cache's verdict on the DS RRset is %s; the test wants it Secure", cache.ValidationStateToString[state])
	}
	server, _ := dsServer(t, func(r *dns.Msg) { r.Answer = served })
	if got, err := askParentDS(child, parent, server); err == nil {
		t.Errorf("a DS RRset no key validates: %v, want no answer, not the cache's Secure verdict", got)
	}
}

// Validation proves a reply genuine, not current: a lagging server's older DS
// RRset, its signatures valid, is that server's answer, and the joiner's DS that
// it lacks is not served at every server. The look still asks each. The same
// older RRset with a signature that fails is no answer from that server (#437).
func TestAStaleSignedDSRRsetAtOneServerKeepsTheJoinersDSFromCounting(t *testing.T) {
	const parent, child = "parent.example.", "child.parent.example."
	p := newDSParent(t, parent, child)
	freshSet := p.sign(t, p.ds(t, 1), p.ds(t, 2))
	fresh, _ := dsServer(t, func(r *dns.Msg) { r.Answer = freshSet })
	stale, _ := dsServer(t, func(r *dns.Msg) { r.Answer = p.sign(t, p.ds(t, 1)) })
	look := func(servers ...string) (parentDSSeen, error) {
		return dsAtEveryServer(servers, func(s string) ([]dns.RR, error) { return askParentDS(child, parent, s) })
	}
	seen, err := look(fresh, stale)
	switch {
	case err != nil || len(seen.silent) != 0:
		t.Fatalf("both servers answer with a secure DS RRset: silent %v, err %v (%v)", seen.silent, err, seen.why)
	case !seen.records[p.record(t, 1)] || seen.records[p.record(t, 2)] || seen.unsigned:
		t.Errorf("the records at every server %v, unsigned %v; want the old DS alone", seen.records, seen.unsigned)
	}
	// the older RRset under the fresh one's signature
	forged, _ := dsServer(t, func(r *dns.Msg) { r.Answer = []dns.RR{p.ds(t, 1), freshSet[2]} })
	seen, err = look(fresh, forged)
	switch {
	case err != nil || !slices.Equal(seen.silent, []string{forged}):
		t.Fatalf("an older RRset whose signature fails: silent %v, err %v; want that server silent", seen.silent, err)
	case !seen.records[p.record(t, 1)] || !seen.records[p.record(t, 2)]:
		t.Errorf("the records at every server that answered %v; want both DS", seen.records)
	}
}

// A denial counts only by the parent zone's own SOA, the parent the agent's
// resolver finds, never a zone the reply names. An unsigned denial with the SOA
// of a zone above the parent that the validator holds Insecure is no answer from
// a Secure parent, and nor is a DS RRset signed by that zone (CodeRabbit on
// #438).
func TestADenialFromAZoneAboveTheParentIsNoAnswer(t *testing.T) {
	const grand, parent, child = "example.", "parent.example.", "child.parent.example."
	p := newDSParent(t, parent, child)
	p.rrcache.ZoneMap.Set(grand, &cache.Zone{ZoneName: grand, State: cache.ValidationStateInsecure})
	grandKey, grandPriv := signingKey(t, grand)
	grandSOA := dsTestRR(t, grand+" 3600 IN SOA ns1."+grand+" hostmaster."+grand+" 1 7200 1800 604800 300")
	for _, c := range []struct {
		name   string
		answer []dns.RR
		auth   []dns.RR
	}{
		{"an unsigned denial by the SOA above the parent", nil, []dns.RR{grandSOA}},
		{"an unsigned denial by the parent's own SOA", nil, []dns.RR{p.soa(t)}},
		{"a signed denial by the SOA above the parent", nil, signedBy(t, grand, grandKey, grandPriv, grandSOA)},
		{"a DS RRset signed by the zone above the parent", signedBy(t, grand, grandKey, grandPriv, p.ds(t, 1)), nil},
		// the parent's SOA is the first SOA record, and the RRSIG ahead of it
		// makes the zone above's SOA the first SOA RRset the validator reads
		{"the parent's SOA beside the zone above's, its RRSIG first", nil, slices.Concat(
			signedBy(t, grand, grandKey, grandPriv, grandSOA)[1:], []dns.RR{p.soa(t), grandSOA})},
		{"the parent's signed denial beside the zone above's SOA", nil, slices.Concat(
			p.sign(t, p.soa(t)), p.sign(t, dsTestRR(t, child+" 3600 IN NSEC zzz."+parent+" NS RRSIG NSEC")), []dns.RR{grandSOA})},
	} {
		server, _ := dsServer(t, func(r *dns.Msg) { r.Answer, r.Ns = c.answer, c.auth })
		if got, err := askParentDS(child, parent, server); err == nil {
			t.Errorf("%s: %d records, want no answer", c.name, len(got))
		}
	}
	a, _ := dsServer(t, func(r *dns.Msg) { r.Ns = []dns.RR{grandSOA} })
	b, _ := dsServer(t, func(r *dns.Msg) { r.Ns = []dns.RR{grandSOA} })
	seen, err := dsAtEveryServer([]string{a, b}, func(s string) ([]dns.RR, error) { return askParentDS(child, parent, s) })
	if err == nil || seen.unsigned {
		t.Errorf("that denial at every server: seen %+v, err %v; want nothing known", seen, err)
	}
}

// The DS step reads the parent through this reader: a denial by the SOA of a
// zone above a Secure parent, held Insecure, at every server of the parent,
// does not end a signer's DS step as a parent that serves no DS would; the
// parent's own Secure denial does (#437; the external review of #438).
func TestADenialByAZoneAboveTheParentDoesNotEndTheDSStep(t *testing.T) {
	const grand, parent = "example.", "adding.example."
	r := newSignerAddRig(t, "above.adding.example.", "agent")
	knownAs(t, r.store, r.zone, r.v)
	r.keys(KeyStateActive, KeyStateActive)
	p := newDSParent(t, parent, r.zone)
	p.rrcache.ZoneMap.Set(grand, &cache.Zone{ZoneName: grand, State: cache.ValidationStateInsecure})
	grandSOA := dsTestRR(t, grand+" 3600 IN SOA ns1."+grand+" hostmaster."+grand+" 1 7200 1800 604800 300")
	nsecCut := dsTestRR(t, r.zone+" 3600 IN NSEC zzz."+parent+" NS RRSIG NSEC")
	var mu sync.Mutex
	var auth []dns.RR
	serve := func(m *dns.Msg) { mu.Lock(); defer mu.Unlock(); m.Ns = auth }
	a, _ := dsServer(t, serve)
	b, _ := dsServer(t, serve)
	parentDSLook = func(*Config, string) (parentDSSeen, error) {
		return dsAtEveryServer([]string{a, b}, func(s string) ([]dns.RR, error) { return askParentDS(r.zone, parent, s) })
	}
	ds := signerAddStepsOf(Provider{Label: "a", Identity: signerAddSelf}, true)[2]
	look := func(rrs []dns.RR) string {
		mu.Lock()
		auth = rrs
		mu.Unlock()
		r.parentLooks()
		return ds.wait(r.conf, r.zone, heldStep{at: time.Now()})
	}
	if w := look([]dns.RR{grandSOA}); w == "" {
		t.Error("the zone above the parent's unsigned denial at every server, and the DS step ends")
	}
	if w := look(slices.Concat(p.sign(t, p.soa(t)), p.sign(t, nsecCut))); w != "" {
		t.Errorf("the parent's Secure denial at every server, and the DS step waits for %q", w)
	}
}
