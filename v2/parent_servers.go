/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Where the parent's servers are, found again through the agent's resolver at
 * every look (CodeRabbit on #373; the project owner, 2026-12-09). tdns keeps
 * them with the zone: FetchParentData fills zd.ParentServers once and keeps
 * them, from the parent's name as the zone stored it (zd.GetParent, tdns#1307).
 * A server the parent adds was then never asked, and a name whose address
 * lookup failed was left out without a word, so a look could read as every
 * server telling with one of them never asked. The joining and the leaving
 * sides both look through this, until tdns has its own.
 */
package tdnsmp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"time"

	tdns "github.com/johanix/tdns/v2"
	cache "github.com/johanix/tdns/v2/cache"
	"github.com/miekg/dns"
)

// ParentServer is one address of one of the parent's servers.
type ParentServer struct {
	NSName   string // the name in the parent's NS RRset it is an address of, folded
	Addr     netip.Addr
	ExpireAt time.Time // the earlier of when its A or AAAA RRset and the parent's NS RRset run out
}

// ParentServers is where the parent's servers are, as the agent's resolver
// gave it at one look.
type ParentServers struct {
	Parent   string         // the parent zone, as the resolver found it at this look
	Servers  []ParentServer // one for each address
	Failed   []string       // names in the parent's NS RRset whose A or AAAA lookup failed, folded
	ExpireAt time.Time      // when the parent's NS RRset runs out
}

// parentServersBound bounds a look's lookups of where the parent's servers are,
// all of them together. One that runs out of it has failed.
const parentServersBound = 30 * time.Second

// hostPorts are the servers' addresses as a look asks them: port 53.
func (ps ParentServers) hostPorts() []string {
	out := make([]string, 0, len(ps.Servers))
	for _, s := range ps.Servers {
		out = append(out, net.JoinHostPort(s.Addr.String(), "53"))
	}
	return out
}

// parentResolver is what a look asks the agent's resolver: *tdns.Imr.
type parentResolver interface {
	ParentZone(zone string) (string, error)
	ImrQuery(ctx context.Context, qname string, qtype, qclass uint16) (*tdns.ImrResponse, error)
}

// parentServersNow is where the zone's parent's servers are, from the agent's
// resolver at this call, nothing kept from an earlier one: the parent's name
// (ParentZone, not the zone's stored parent), its NS RRset, and the A and
// AAAA RRsets of each of its names. A name whose A or AAAA lookup fails is in
// Failed: not every address of it is known, and a look that leaves it out has
// not asked every server. One with NODATA (or NXDOMAIN) for both has no
// address, and is in neither list. A failed lookup of the parent or of its NS
// RRset is an error.
func parentServersNow(ctx context.Context, conf *Config, zone string) (ParentServers, error) {
	if conf == nil || conf.Config == nil || conf.Config.Internal.ImrEngine == nil {
		return ParentServers{}, fmt.Errorf("no resolver to find the parent of %s with yet", zone)
	}
	return parentServersVia(ctx, conf.Config.Internal.ImrEngine, zone)
}

func parentServersVia(ctx context.Context, imr parentResolver, zone string) (ParentServers, error) {
	zone = dns.Fqdn(zone)
	parent, err := imr.ParentZone(zone)
	if err != nil {
		return ParentServers{}, fmt.Errorf("the parent of %s: %w", zone, err)
	}
	if parent == "" || canonicalName(parent) == canonicalName(zone) {
		return ParentServers{}, fmt.Errorf("the parent of %s is not known", zone)
	}
	ps := ParentServers{Parent: dns.Fqdn(parent)}
	nsAnswer, err := askResolver(ctx, imr, ps.Parent, dns.TypeNS)
	if err != nil {
		return ParentServers{}, fmt.Errorf("the NS RRset of %s, the parent of %s: %w", ps.Parent, zone, err)
	}
	var names []string
	for _, rr := range nsAnswer.rrs {
		if ns, ok := rr.(*dns.NS); ok && !slices.Contains(names, canonicalName(ns.Ns)) {
			names = append(names, canonicalName(ns.Ns))
		}
	}
	if len(names) == 0 {
		return ParentServers{}, fmt.Errorf("%s, the parent of %s, has no NS RRset", ps.Parent, zone)
	}
	ps.ExpireAt = nsAnswer.expireAt
	for _, name := range names {
		failed := false
		for _, rrtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			got, err := askResolver(ctx, imr, name, rrtype)
			if err != nil {
				failed = true
				continue
			}
			expireAt := got.expireAt
			if ps.ExpireAt.Before(expireAt) {
				expireAt = ps.ExpireAt
			}
			for _, rr := range got.rrs {
				addr, ok := addrOf(rr)
				if ok && !slices.ContainsFunc(ps.Servers, func(s ParentServer) bool { return s.Addr == addr }) {
					ps.Servers = append(ps.Servers, ParentServer{NSName: name, Addr: addr, ExpireAt: expireAt})
				}
			}
		}
		if failed {
			ps.Failed = append(ps.Failed, name)
		}
	}
	return ps, nil
}

// resolverAnswer is what the resolver answered one question with: the records
// of the type asked, none for a denial, and when they run out.
type resolverAnswer struct {
	rrs      []dns.RR
	expireAt time.Time
}

// askResolver asks the resolver one question of a look. An error, an error
// response, a bogus answer and an answer with no record of the type are a
// lookup that failed; a denial, NODATA or NXDOMAIN, holds none. An answer runs
// out when the resolver's cache stops serving it: when it came in, plus its
// TTL. With that not known, it is now plus its lowest TTL.
func askResolver(ctx context.Context, imr parentResolver, qname string, qtype uint16) (resolverAnswer, error) {
	at := time.Now()
	resp, err := imr.ImrQuery(ctx, qname, qtype, dns.ClassINET)
	q := qname + " " + dns.TypeToString[qtype]
	switch {
	case err != nil:
		return resolverAnswer{}, fmt.Errorf("%s: %w", q, err)
	case resp == nil:
		return resolverAnswer{}, fmt.Errorf("%s: no response", q)
	case resp.Error:
		return resolverAnswer{}, fmt.Errorf("%s: %s", q, resp.ErrorMsg)
	case resp.ValidationState == cache.ValidationStateBogus:
		return resolverAnswer{}, fmt.Errorf("%s: bogus", q)
	case resp.Denial != 0:
		return resolverAnswer{expireAt: resp.Expiration}, nil
	case resp.RRset == nil:
		return resolverAnswer{}, errors.New(q + ": no answer")
	}
	answer := resolverAnswer{expireAt: resp.Expiration}
	ttl := uint32(math.MaxUint32)
	for _, rr := range resp.RRset.RRs {
		if rr.Header().Rrtype == qtype {
			answer.rrs = append(answer.rrs, rr)
			ttl = min(ttl, rr.Header().Ttl)
		}
	}
	if len(answer.rrs) == 0 {
		return resolverAnswer{}, errors.New(q + ": an answer with no record of the type")
	}
	if answer.expireAt.IsZero() {
		answer.expireAt = at.Add(time.Duration(ttl) * time.Second)
	}
	return answer, nil
}

// addrOf is the address of an A or AAAA record.
func addrOf(rr dns.RR) (netip.Addr, bool) {
	var ip net.IP
	switch rr := rr.(type) {
	case *dns.A:
		ip = rr.A
	case *dns.AAAA:
		ip = rr.AAAA
	default:
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	return addr.Unmap(), ok
}
