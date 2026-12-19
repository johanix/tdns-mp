/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdnsmp

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	imrcore "github.com/johanix/tdns/v2/imr"
	"github.com/miekg/dns"
)

// Where the parent's servers are, found again through the resolver at every
// look (CodeRabbit 4851615305 on #373; the project owner, 2026-12-09: both
// sides). The resolver is a real one that answers from its cache alone: what
// the test put there is its answer, and any other question fails at once, as
// it has no root to start a walk from.

type cachedImr struct {
	imr *tdns.Imr
}

func newCachedImr(t *testing.T) *cachedImr {
	t.Helper()
	return &cachedImr{imr: &tdns.Imr{Imr: &imrcore.Imr{Cache: cache.NewRRsetCache(log.New(io.Discard, "", 0), false, false)}}}
}

// answers has the resolver hold rrs as the answer for name and rrtype, come in
// now with ttl.
func (c *cachedImr) answers(name string, rrtype uint16, ttl uint32, rrs ...dns.RR) {
	for _, rr := range rrs {
		rr.Header().Ttl = ttl
	}
	c.imr.Cache.Set(name, rrtype, &cache.CachedRRset{Name: name, RRtype: rrtype, Context: cache.ContextAnswer,
		State: cache.ValidationStateSecure, Ttl: ttl, Expiration: time.Now().Add(time.Duration(ttl) * time.Second),
		RRset: &core.RRset{Name: name, Class: dns.ClassINET, RRtype: rrtype, RRs: rrs}})
}

// nodata has the resolver hold NODATA for name and rrtype.
func (c *cachedImr) nodata(name string, rrtype uint16) {
	c.imr.Cache.Set(name, rrtype, &cache.CachedRRset{Name: name, RRtype: rrtype, Context: cache.ContextNoErrNoAns,
		State: cache.ValidationStateSecure, Ttl: 300, Expiration: time.Now().Add(5 * time.Minute)})
}

// zoneCut has the resolver find parent as the zone above upone: upone's own
// SOA when it is the parent, else NODATA with the parent's SOA.
func (c *cachedImr) zoneCut(upone, parent string) {
	soa := &dns.SOA{Hdr: dns.RR_Header{Name: parent, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
		Ns: "ns." + parent, Mbox: "hostmaster." + parent, Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 300}
	if upone == parent {
		c.answers(upone, dns.TypeSOA, 3600, soa)
		return
	}
	c.imr.Cache.Set(upone, dns.TypeSOA, &cache.CachedRRset{Name: upone, RRtype: dns.TypeSOA, Context: cache.ContextNoErrNoAns,
		State: cache.ValidationStateSecure, Ttl: 300, Expiration: time.Now().Add(5 * time.Minute),
		NegAuthority: []*core.RRset{{Name: parent, Class: dns.ClassINET, RRtype: dns.TypeSOA, RRs: []dns.RR{soa}}}})
}

// parentNS has the resolver hold parent's NS RRset as names, with ttl.
func (c *cachedImr) parentNS(parent string, ttl uint32, names ...string) {
	var rrs []dns.RR
	for _, n := range names {
		rrs = append(rrs, &dns.NS{Hdr: dns.RR_Header{Name: parent, Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: n})
	}
	c.answers(parent, dns.TypeNS, ttl, rrs...)
}

// addrs has the resolver hold name's A or AAAA RRset, by the addresses' kind.
func (c *cachedImr) addrs(name string, rrtype uint16, ttl uint32, ips ...string) {
	var rrs []dns.RR
	for _, ip := range ips {
		hdr := dns.RR_Header{Name: name, Rrtype: rrtype, Class: dns.ClassINET}
		if rrtype == dns.TypeA {
			rrs = append(rrs, &dns.A{Hdr: hdr, A: net.ParseIP(ip)})
		} else {
			rrs = append(rrs, &dns.AAAA{Hdr: hdr, AAAA: net.ParseIP(ip)})
		}
	}
	c.answers(name, rrtype, ttl, rrs...)
}

// lookConf is an agent with this resolver and the zone here.
func lookConf(t *testing.T, zone string, c *cachedImr) *Config {
	t.Helper()
	signerTestZone(t, zone, newMPTestKeyDB(t))
	conf := &Config{Config: &tdns.Config{}}
	conf.Config.Internal.ImrEngine = c.imr
	return conf
}

func serverAddrs(ps ParentServers) []string {
	var out []string
	for _, s := range ps.Servers {
		out = append(out, s.Addr.String())
	}
	return out
}

// The resolver's answers, each name's apart: a name whose A or AAAA lookup
// fails is Failed, with what the other gave still a server; one with NODATA for
// both is in neither list. Each address runs out with the earlier of its RRset
// and the parent's NS RRset.
func TestParentServersAreTheResolversAnswers(t *testing.T) {
	const zone, parent = "child.parent.example.", "parent.example."
	c := newCachedImr(t)
	c.zoneCut(parent, parent)
	c.parentNS(parent, 3600, "ns1.parent.example.", "NS2.other.example.", "ns3.other.example.", "ns4.unreachable.test.", "ns1.parent.example.")
	c.addrs("ns1.parent.example.", dns.TypeA, 600, "192.0.2.1")
	c.addrs("ns1.parent.example.", dns.TypeAAAA, 7200, "2001:db8::1")
	c.addrs("ns2.other.example.", dns.TypeA, 3600, "192.0.2.2", "192.0.2.1") // the second is ns1's too
	c.nodata("ns2.other.example.", dns.TypeAAAA)
	c.nodata("ns3.other.example.", dns.TypeA) // no address at all
	c.nodata("ns3.other.example.", dns.TypeAAAA)
	c.addrs("ns4.unreachable.test.", dns.TypeAAAA, 3600, "2001:db8::4") // its A not held: its lookup fails

	start := time.Now()
	ps, err := parentServersNow(t.Context(), lookConf(t, zone, c), zone)
	if err != nil {
		t.Fatal(err)
	}
	if ps.Parent != parent {
		t.Errorf("the parent: %q", ps.Parent)
	}
	if got, want := serverAddrs(ps), []string{"192.0.2.1", "2001:db8::1", "192.0.2.2", "2001:db8::4"}; !slices.Equal(got, want) {
		t.Errorf("the servers: %v, want %v", got, want)
	}
	if !slices.Equal(ps.Failed, []string{"ns4.unreachable.test."}) {
		t.Errorf("the names not found: %v", ps.Failed)
	}
	if got, want := ps.hostPorts(), []string{"192.0.2.1:53", "[2001:db8::1]:53", "192.0.2.2:53", "[2001:db8::4]:53"}; !slices.Equal(got, want) {
		t.Errorf("as asked: %v, want %v", got, want)
	}
	near := func(at time.Time, d time.Duration) bool {
		return !at.Before(start.Add(d-time.Second)) && !at.After(time.Now().Add(d+time.Second))
	}
	if !near(ps.ExpireAt, time.Hour) {
		t.Errorf("the NS RRset runs out at %s", ps.ExpireAt)
	}
	for i, d := range []time.Duration{10 * time.Minute, time.Hour, time.Hour, time.Hour} {
		if !near(ps.Servers[i].ExpireAt, d) {
			t.Errorf("%s runs out at %s, want in %s", ps.Servers[i].Addr, ps.Servers[i].ExpireAt, d)
		}
	}
	if ps.Servers[2].NSName != "ns2.other.example." || ps.Servers[0].NSName != "ns1.parent.example." {
		t.Errorf("the names of the addresses: %+v", ps.Servers)
	}
}

// stubResolver answers a look's questions as the test says.
type stubResolver struct {
	parent  string
	answers map[string]func() (*tdns.ImrResponse, error) // by "<name> <type>"
}

func (s stubResolver) ParentZone(string) (string, error) { return s.parent, nil }

func (s stubResolver) ImrQuery(_ context.Context, qname string, qtype, _ uint16) (*tdns.ImrResponse, error) {
	if f, ok := s.answers[qname+" "+dns.TypeToString[qtype]]; ok {
		return f()
	}
	return &tdns.ImrResponse{Denial: cache.ContextNoErrNoAns}, nil
}

// Every way an address lookup can fail puts the name in Failed: an error, an
// error response with no error (the resolver gives that when no server of a
// zone on the way has an address, and FetchParentData skipped the name without
// a word), a bogus answer, and an answer with no record of the type. A denial is
// no address. The parent's own lookups failing are errors.
func TestEveryFailedAddressLookupIsFailed(t *testing.T) {
	const parent = "parent.example."
	a := func(name, ip string) func() (*tdns.ImrResponse, error) {
		return func() (*tdns.ImrResponse, error) {
			return &tdns.ImrResponse{RRset: &core.RRset{Name: name, RRtype: dns.TypeA, RRs: []dns.RR{
				&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip)}}}}, nil
		}
	}
	ns := func() (*tdns.ImrResponse, error) {
		var rrs []dns.RR
		for _, n := range []string{"ok.", "erred.", "errresp.", "bogus.", "cname.", "nxdomain."} {
			rrs = append(rrs, &dns.NS{Hdr: dns.RR_Header{Name: parent, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 600}, Ns: n})
		}
		return &tdns.ImrResponse{RRset: &core.RRset{Name: parent, RRtype: dns.TypeNS, RRs: rrs}}, nil
	}
	s := stubResolver{parent: parent, answers: map[string]func() (*tdns.ImrResponse, error){
		parent + " NS": ns,
		"ok. A":        a("ok.", "192.0.2.1"),
		"erred. A":     func() (*tdns.ImrResponse, error) { return nil, errors.New("no nameservers") },
		"errresp. A":   func() (*tdns.ImrResponse, error) { return &tdns.ImrResponse{Error: true, ErrorMsg: "no address"}, nil },
		"bogus. A": func() (*tdns.ImrResponse, error) {
			r, _ := a("bogus.", "192.0.2.9")()
			r.ValidationState = cache.ValidationStateBogus
			return r, nil
		},
		"cname. AAAA": func() (*tdns.ImrResponse, error) {
			return &tdns.ImrResponse{RRset: &core.RRset{Name: "cname.", RRtype: dns.TypeCNAME, RRs: []dns.RR{
				&dns.CNAME{Hdr: dns.RR_Header{Name: "cname.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "x."}}}}, nil
		},
		"nxdomain. A":    func() (*tdns.ImrResponse, error) { return &tdns.ImrResponse{Denial: cache.ContextNXDOMAIN}, nil },
		"nxdomain. AAAA": func() (*tdns.ImrResponse, error) { return &tdns.ImrResponse{Denial: cache.ContextNXDOMAIN}, nil },
	}}
	ps, err := parentServersVia(t.Context(), s, "child.parent.example.")
	if err != nil {
		t.Fatal(err)
	}
	if got := serverAddrs(ps); !slices.Equal(got, []string{"192.0.2.1"}) {
		t.Errorf("the servers: %v", got)
	}
	if want := []string{"erred.", "errresp.", "bogus.", "cname."}; !slices.Equal(ps.Failed, want) {
		t.Errorf("the names not found: %v, want %v", ps.Failed, want)
	}

	for name, f := range map[string]func() (*tdns.ImrResponse, error){
		"an error":          func() (*tdns.ImrResponse, error) { return nil, errors.New("timeout") },
		"an error response": func() (*tdns.ImrResponse, error) { return &tdns.ImrResponse{Error: true}, nil },
		"NODATA":            func() (*tdns.ImrResponse, error) { return &tdns.ImrResponse{Denial: cache.ContextNoErrNoAns}, nil },
	} {
		s.answers[parent+" NS"] = f
		if _, err := parentServersVia(t.Context(), s, "child.parent.example."); err == nil {
			t.Errorf("the parent's NS RRset by %s is not an error", name)
		}
	}
	if _, err := parentServersVia(t.Context(), stubResolver{parent: ""}, "child.parent.example."); err == nil {
		t.Error("a parent not found is not an error")
	}
	if _, err := parentServersNow(t.Context(), &Config{Config: &tdns.Config{}}, "child.parent.example."); err == nil {
		t.Error("no resolver is not an error")
	}
}

// askedParent records the servers a look asks, and the parent each DS is asked
// of, and answers for the parent: the NS RRset ns, and a DS of each of tags.
type askedParent struct {
	zone    string
	ns      []string
	tags    []uint16
	asked   []string
	parents []string // the parent each DS ask was handed, as the reader takes it
}

func (p *askedParent) answer(server string, rrtype uint16) []dns.RR {
	if !slices.Contains(p.asked, server) {
		p.asked = append(p.asked, server)
	}
	var rrs []dns.RR
	switch rrtype {
	case dns.TypeNS:
		for _, n := range p.ns {
			rrs = append(rrs, &dns.NS{Hdr: dns.RR_Header{Name: p.zone, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 600}, Ns: n})
		}
	case dns.TypeDS:
		for _, tag := range p.tags {
			rrs = append(rrs, &dns.DS{Hdr: dns.RR_Header{Name: p.zone, Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 120}, KeyTag: tag, Algorithm: 15, DigestType: dns.SHA256, Digest: "00AA"})
		}
	}
	return rrs
}

// standIn has the removal's and the joiner's looks ask p, until the test ends.
func (p *askedParent) standIn(t *testing.T) {
	prevAsk, prevDSAsk := parentAsk, parentDSAsk
	t.Cleanup(func() { parentAsk, parentDSAsk = prevAsk, prevDSAsk })
	parentAsk = func(zone, parent, server string, rrtype uint16) ([]dns.RR, error) {
		if canonicalName(zone) != canonicalName(p.zone) {
			return nil, errors.New("another zone asked of")
		}
		if rrtype == dns.TypeDS {
			p.parents = append(p.parents, parent)
		}
		return p.answer(server, rrtype), nil
	}
	parentDSAsk = func(zone, parent, server string) ([]dns.RR, error) {
		return parentAsk(zone, parent, server, dns.TypeDS)
	}
}

// (a) for the removal. A name of the parent's whose address lookup fails is a
// server not asked: the look has not heard every server tell of the DS, and
// the DS step does not end at once on it. It keeps the hour, as for a server
// that does not answer. Once the name is found to have no address at all (c),
// the look is whole, and the step ends at once.
func TestARemovalsLookWithAParentServerNotFoundEndsNoStepAtOnce(t *testing.T) {
	logs := captureLog(t)
	realLook := parentLook
	const zone = "dsnotfound.remove.example."
	r := newSweepRig(t, zone)
	r.toDSStep()
	parentLook = realLook // the rig's own restores it
	c := newCachedImr(t)
	c.zoneCut("remove.example.", "remove.example.")
	c.parentNS("remove.example.", 3600, "ns1.remove.example.", "ns2.unreachable.test.")
	c.addrs("ns1.remove.example.", dns.TypeA, 3600, "192.0.2.1")
	c.nodata("ns1.remove.example.", dns.TypeAAAA)
	r.conf.Config.Internal.ImrEngine = c.imr
	p := &askedParent{zone: zone, ns: r.parent.ns, tags: []uint16{1}} // n's DS (2) never there
	p.standIn(t)

	r.newLook()
	for range 2 { // and again: a name not found is not dropped for good
		r.served(r.parent)
		r.next()
		r.next()
		if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
			t.Fatalf("the step ended at once with a server of the parent not asked: steps %v", r.taken())
		}
	}
	if !slices.Equal(p.asked, []string{"192.0.2.1:53"}) {
		t.Errorf("asked %v", p.asked)
	}
	seen, ok := r.conf.parentNow(zone)
	if !ok || seen.dsTold {
		t.Errorf("the look: read %v, every server told %v", ok, seen.dsTold)
	}
	for _, term := range []string{"outcome=server-silent", "the address of a server of the parent could not be looked up", "ns2.unreachable.test."} {
		if !strings.Contains(logs.String(), term) {
			t.Errorf("no %s in the log", term)
		}
	}
	if strings.Contains(logs.String(), "a removal's DS step ends at once") {
		t.Errorf("it said it ends at once: %s", logs)
	}

	c.nodata("ns2.unreachable.test.", dns.TypeA)
	c.nodata("ns2.unreachable.test.", dns.TypeAAAA)
	r.served(r.parent)
	r.next()
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("the step did not end at once once every server was asked: %v, steps %v", r.withdrawals, r.taken())
	}
	if !strings.Contains(logs.String(), "a removal's DS step ends at once") {
		t.Error("it did not say it ends at once")
	}
}

// (a) for the joiner, and (c). A name of the parent's whose address lookup
// fails leaves the look incomplete: it finds nothing out, so no DS is held by
// every server, and no parent is read as unsigned. A name with NODATA for A
// and AAAA has no address and holds nothing up.
func TestAJoinersLookWithAParentServerNotFoundFindsNothingOut(t *testing.T) {
	const zone = "joinnotfound.add.example."
	c := newCachedImr(t)
	c.zoneCut("add.example.", "add.example.")
	c.parentNS("add.example.", 3600, "ns1.add.example.", "ns2.unreachable.test.")
	c.addrs("ns1.add.example.", dns.TypeA, 3600, "192.0.2.1")
	c.nodata("ns1.add.example.", dns.TypeAAAA)
	conf := lookConf(t, zone, c)
	p := &askedParent{zone: zone, tags: []uint16{7}}
	p.standIn(t)

	if seen, err := parentDSLook(conf, zone); err == nil || !strings.Contains(err.Error(), "ns2.unreachable.test.") {
		t.Errorf("a look with a server not asked: %v, %+v", err, seen)
	}
	p.tags = nil // the server asked serves no DS: not unsigned for that
	if seen, err := parentDSLook(conf, zone); err == nil || seen.unsigned {
		t.Errorf("read as unsigned with a server not asked: %v, %+v", err, seen)
	}

	c.nodata("ns2.unreachable.test.", dns.TypeA)
	c.nodata("ns2.unreachable.test.", dns.TypeAAAA)
	p.tags = []uint16{7}
	seen, err := parentDSLook(conf, zone)
	if err != nil || len(seen.records) != 1 || seen.unsigned {
		t.Errorf("the whole look: %v, %+v", err, seen)
	}
	if !slices.Equal(p.asked, []string{"192.0.2.1:53"}) {
		t.Errorf("asked %v", p.asked)
	}
}

// (b) The parent's NS RRset is read again at every look, on both sides: a
// server it adds is asked, and one it drops is not.
func TestAChangedParentNSSetIsSeenAtTheNextLook(t *testing.T) {
	const zone = "nsmoved.look.example."
	c := newCachedImr(t)
	c.zoneCut("look.example.", "look.example.")
	c.parentNS("look.example.", 3600, "ns1.look.example.")
	c.addrs("ns1.look.example.", dns.TypeA, 3600, "192.0.2.1")
	c.nodata("ns1.look.example.", dns.TypeAAAA)
	c.addrs("ns2.look.example.", dns.TypeA, 3600, "192.0.2.2")
	c.nodata("ns2.look.example.", dns.TypeAAAA)
	conf := lookConf(t, zone, c)
	p := &askedParent{zone: zone, ns: []string{"ns1.look.example."}, tags: []uint16{7}}
	p.standIn(t)

	for _, side := range []struct {
		name string
		look func() error
	}{
		{"the removal's", func() error { _, err := parentLook(conf, zone); return err }},
		{"the joiner's", func() error { _, err := parentDSLook(conf, zone); return err }},
	} {
		c.parentNS("look.example.", 3600, "ns1.look.example.")
		p.asked = nil
		if err := side.look(); err != nil {
			t.Fatalf("%s first look: %v", side.name, err)
		}
		if !slices.Equal(p.asked, []string{"192.0.2.1:53"}) {
			t.Errorf("%s first look asked %v", side.name, p.asked)
		}
		c.parentNS("look.example.", 3600, "ns2.look.example.")
		p.asked = nil
		if err := side.look(); err != nil {
			t.Fatalf("%s next look: %v", side.name, err)
		}
		if !slices.Equal(p.asked, []string{"192.0.2.2:53"}) {
			t.Errorf("%s next look asked %v, want the parent's new server alone", side.name, p.asked)
		}
	}
}

// (d) The parent is the one the resolver finds at the look, not the one the
// zone stored (tdns#1307): a zone cut that moves is followed.
func TestTheParentIsTheResolversAtTheLook(t *testing.T) {
	const zone = "child.cut.example."
	c := newCachedImr(t)
	c.zoneCut("cut.example.", "cut.example.")
	c.parentNS("cut.example.", 3600, "ns.cut.example.")
	c.addrs("ns.cut.example.", dns.TypeA, 3600, "192.0.2.1")
	c.nodata("ns.cut.example.", dns.TypeAAAA)
	c.parentNS("example.", 3600, "ns.example.")
	c.addrs("ns.example.", dns.TypeA, 3600, "192.0.2.53")
	c.nodata("ns.example.", dns.TypeAAAA)
	conf := lookConf(t, zone, c)
	mpzd, _ := Zones.Get(zone)
	mpzd.SetParent("stale.example.")
	p := &askedParent{zone: zone, ns: []string{"ns1.child.cut.example."}}
	p.standIn(t)

	ps, err := parentServersNow(t.Context(), conf, zone)
	if err != nil || ps.Parent != "cut.example." || !slices.Equal(serverAddrs(ps), []string{"192.0.2.1"}) {
		t.Fatalf("the parent at the first look: %v, %+v", err, ps)
	}
	// cut.example. is no zone any more: its name is in example.
	c.zoneCut("cut.example.", "example.")
	ps, err = parentServersNow(t.Context(), conf, zone)
	if err != nil || ps.Parent != "example." || !slices.Equal(serverAddrs(ps), []string{"192.0.2.53"}) {
		t.Fatalf("the parent once the cut moved: %v, %+v", err, ps)
	}
	p.parents = nil
	if _, err := parentLook(conf, zone); err != nil || !slices.Equal(p.asked, []string{"192.0.2.53:53"}) {
		t.Errorf("the removal's look: %v, asked %v", err, p.asked)
	}
	// and the DS reader is handed that parent, by both looks: a denial counts
	// only by that parent's SOA (#437)
	if _, err := parentDSLook(conf, zone); err != nil {
		t.Errorf("the joiner's look: %v", err)
	}
	if !slices.Equal(p.parents, []string{"example.", "example."}) {
		t.Errorf("the parent each look handed the DS reader: %v, want the resolver's, example., at both", p.parents)
	}
	if got := mpzd.GetParent(); got != "stale.example." {
		t.Errorf("the zone's stored parent changed: %q", got)
	}
}

// A removal's look reads each server's DS through the reader of #437, handed
// the parent its resolver found. A server whose reply the reader does not
// read, here a DS RRset under a signature over another, has not told its DS,
// as one that does not answer: the step keeps the hour (server-silent), and
// its status does not say which server, nor why. So the look names that
// server in a warning, once, with the reader's reason, as the joiner's look
// names a server it did not hear.
func TestARemovalsLookNamesTheServerWhoseDSReplyItDidNotRead(t *testing.T) {
	logs := captureLog(t)
	const parent, zone = "remove.example.", "dsbogus.remove.example."
	c := newCachedImr(t)
	c.zoneCut(parent, parent)
	c.parentNS(parent, 3600, "ns1.remove.example.", "ns2.remove.example.")
	c.addrs("ns1.remove.example.", dns.TypeA, 3600, "192.0.2.1")
	c.nodata("ns1.remove.example.", dns.TypeAAAA)
	c.addrs("ns2.remove.example.", dns.TypeA, 3600, "192.0.2.2")
	c.nodata("ns2.remove.example.", dns.TypeAAAA)
	conf := lookConf(t, zone, c)
	p := newDSParent(t, parent, zone)
	serving := func(ds []dns.RR) string {
		addr, _ := parentAt(t, func(q, m *dns.Msg) {
			if q.Question[0].Qtype == dns.TypeNS {
				m.Ns = []dns.RR{dsTestRR(t, zone+" 300 IN NS ns1.a.example.")}
				return
			}
			m.Authoritative, m.Answer = true, ds
		})
		return addr
	}
	at := map[string]string{
		"192.0.2.1:53": serving(p.sign(t, p.ds(t, 1))),
		"192.0.2.2:53": serving([]dns.RR{p.ds(t, 1), p.sign(t, p.ds(t, 2))[1]}),
	}
	var parents []string
	prev := parentAsk
	t.Cleanup(func() { parentAsk = prev })
	parentAsk = func(zone, parent, server string, rrtype uint16) ([]dns.RR, error) {
		if rrtype == dns.TypeDS {
			parents = append(parents, parent)
		}
		return askParent(zone, parent, at[server], rrtype)
	}

	seen, err := parentLook(conf, zone)
	switch {
	case err != nil:
		t.Fatal(err)
	case seen.dsTold || len(seen.each) != 2 || seen.each[0].noDS || !seen.each[1].noDS:
		t.Errorf("told %v, each %+v; want the second server's DS not told", seen.dsTold, seen.each)
	case !slices.Equal(seen.ds, []uint16{1}):
		t.Errorf("the DS read %v, want the first server's alone", seen.ds)
	}
	if !slices.Equal(parents, []string{parent, parent}) {
		t.Errorf("the parent handed the reader %v, want the resolver's, %s, at each server", parents, parent)
	}
	warned := func() []string {
		var lines []string
		for line := range strings.Lines(logs.String()) {
			if strings.Contains(line, "level=WARN") && strings.Contains(line, "told nothing of the zone's DS") {
				lines = append(lines, line)
			}
		}
		return lines
	}
	lines := warned()
	if len(lines) != 1 {
		t.Fatalf("the warnings naming a server whose DS was not read: %q, want one\n%s", lines, logs)
	}
	for _, term := range []string{"zone=" + zone, "parent=" + parent, "192.0.2.2:53", "its DS RRset"} {
		if !strings.Contains(lines[0], term) {
			t.Errorf("no %s in %q", term, lines[0])
		}
	}
	if strings.Contains(lines[0], "192.0.2.1:53") {
		t.Errorf("the server whose DS was read is named: %q", lines[0])
	}
	if _, err := parentLook(conf, zone); err != nil {
		t.Fatal(err)
	}
	if lines := warned(); len(lines) != 1 {
		t.Errorf("said again at the next look: %q", lines)
	}
}

// Each server whose DS reply was not read is named with its own reason: one
// that does not answer and one whose reply is Bogus are told apart, a later
// reason not taking the place of an earlier one (CodeRabbit 4929864350 on
// #373).
func TestARemovalsLookGivesEachUnreadServerItsOwnReason(t *testing.T) {
	logs := captureLog(t)
	const parent, zone = "remove.example.", "dswhy.remove.example."
	c := newCachedImr(t)
	c.zoneCut(parent, parent)
	c.parentNS(parent, 3600, "ns1.remove.example.", "ns2.remove.example.")
	c.addrs("ns1.remove.example.", dns.TypeA, 3600, "192.0.2.1")
	c.nodata("ns1.remove.example.", dns.TypeAAAA)
	c.addrs("ns2.remove.example.", dns.TypeA, 3600, "192.0.2.2")
	c.nodata("ns2.remove.example.", dns.TypeAAAA)
	conf := lookConf(t, zone, c)
	why := map[string]string{
		"192.0.2.1:53": "i/o timeout",
		"192.0.2.2:53": "its DS RRset is Bogus",
	}
	prev := parentAsk
	t.Cleanup(func() { parentAsk = prev })
	parentAsk = func(zone, _, server string, rrtype uint16) ([]dns.RR, error) {
		if rrtype == dns.TypeDS {
			return nil, errors.New(server + ": " + why[server])
		}
		return []dns.RR{dsTestRR(t, zone+" 300 IN NS ns1.a.example.")}, nil
	}
	if _, err := parentLook(conf, zone); err == nil {
		t.Fatal("a look where no server told of its DS gave no error")
	}
	var lines []string
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, "level=WARN") && strings.Contains(line, "told nothing of the zone's DS") {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 {
		t.Fatalf("the warnings naming a server whose DS was not read: %q, want one\n%s", lines, logs)
	}
	for server, reason := range why {
		if !strings.Contains(lines[0], server+": "+reason) {
			t.Errorf("no %q in %q", server+": "+reason, lines[0])
		}
	}
}
