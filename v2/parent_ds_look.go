/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * What one parent server serves of a zone's DS RRset (#437). Two looks ask each
 * server of the parent: a joining signer's DS step waits until every one serves
 * the joiner's DS (reconcile_add.go), and a removal's DS step until none serves
 * the leaver's. Both read a server's reply here.
 *
 * A server is asked over TCP alone, with DNSSEC OK, so no reply is truncated. Its
 * reply is validated on its own against the parent zone's keys, chained from the
 * trust anchor through the agent's IMR:
 *
 *   - A DS RRset that validates Secure: the server serves those records.
 *   - A denial from the parent zone that validates Secure: it serves no DS. That
 *     is an NSEC or NSEC3 at the delegation with no DS in its bitmap, or an
 *     NSEC3 opt-out span, which validates Insecure.
 *   - Bogus or Indeterminate, a referral, a denial by any SOA but the parent's
 *     (the child's own, from a server that hosts both and answers the DS from
 *     the child's side, or a zone's above the parent), or a server that does
 *     not answer: it has not answered. The parent is the zone the agent's
 *     resolver finds, never the one a reply names.
 *   - A provably insecure parent, with no secure chain to it or an algorithm the
 *     IMR cannot verify, validates Insecure: the reply is read as it stands.
 *     No validator reaches the child's DS through such a parent anyway.
 *
 * Validation proves a reply genuine, not current: a lagging server serves an
 * older DS RRset whose signatures still validate. So the looks still ask every
 * server, and the DS TTL wait stays.
 */
package tdnsmp

import (
	"context"
	"errors"
	"fmt"
	"time"

	tdns "github.com/johanix/tdns/v2"
	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	imrcore "github.com/johanix/tdns/v2/imr"
	"github.com/miekg/dns"
)

// errNoDSValidator: no IMR runs to validate a parent server's DS reply with.
var errNoDSValidator = errors.New("no resolver to validate the parent's DS reply with")

// dsValidator validates one server's reply on its own. The IMR's cache is one:
// its served validations never take a verdict cached for the same name and type,
// which another server's reply, or the IMR's own lookup, left there.
type dsValidator interface {
	ValidateServedRRset(ctx context.Context, rrset *core.RRset) (cache.AnswerVerdict, error)
	ValidateServedDenial(ctx context.Context, qname string, qtype uint16, rcode uint8, negAuthority []*core.RRset) (cache.DenialVerdict, error)
}

// parentDSValidator is what a DS look validates each reply with: the IMR's
// cache, or nil while no IMR runs. A test stands in for it.
var parentDSValidator = func() dsValidator {
	imr := tdns.Globals.Imr()
	if imr == nil || imr.Imr == nil || imr.Cache == nil {
		return nil
	}
	return imr.Cache
}

const (
	// parentDSAskBound bounds one parent server's DS query over TCP.
	parentDSAskBound = 2 * servingAskTimeout
	// parentDSValidateBound bounds the validation of its reply, which may
	// have the IMR fetch the parent's DNSKEY RRset.
	parentDSValidateBound = 10 * time.Second
)

// askParentDS asks one server of the zone's parent for the zone's DS RRset,
// over TCP with DNSSEC OK, and reads its reply as parentDSIn does: the records
// it serves, none for a denial that validates, or an error when it has not
// answered. parent is the parent zone as the agent's resolver finds it, never
// as a reply names it.
func askParentDS(zone, parent, server string) ([]dns.RR, error) {
	v := parentDSValidator()
	switch {
	case v == nil:
		return nil, fmt.Errorf("%s: %w", server, errNoDSValidator)
	case parent == "":
		return nil, fmt.Errorf("%s: the parent of %s is not known", server, zone)
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(zone), dns.TypeDS)
	m.RecursionDesired = false
	m.SetEdns0(dns.DefaultMsgSize, true)
	ctx, cancel := context.WithTimeout(context.Background(), parentDSAskBound)
	defer cancel()
	r, _, err := (&dns.Client{Net: "tcp", Timeout: parentDSAskBound}).ExchangeContext(ctx, m, server)
	switch {
	case err != nil:
		return nil, fmt.Errorf("%s: %w", server, err)
	case r.Truncated:
		return nil, fmt.Errorf("%s: a truncated reply over TCP", server)
	}
	vctx, vcancel := context.WithTimeout(context.Background(), parentDSValidateBound)
	defer vcancel()
	return parentDSIn(vctx, v, r, m, parent, server)
}

// parentDSIn is the zone's DS records in a parent server's reply r to query, as
// v validates them. Only DS records the zone owns count, with the RRSIGs over
// them (readServed). A DS RRset that validates Secure or Insecure is served. A
// denial serves none when it validates Secure or Insecure and its one SOA
// RRset, an RRSIG's counted, is that of parent, the zone the agent's resolver
// finds: the validator judges a denial by the zone its SOA names, so a reply
// that names another, the child or a zone above the parent held Insecure,
// would be judged by that zone.
// Anything else is no answer, not "no DS": a referral, a reply with no SOA, a
// denial with another zone's SOA RRset, alone or beside the parent's, and
// whatever validates Bogus or Indeterminate.
// The TTLs are those served: a validation that lowers them to what is left of
// a signature works on a copy.
func parentDSIn(ctx context.Context, v dsValidator, r, query *dns.Msg, parent, server string) ([]dns.RR, error) {
	zone := query.Question[0].Name
	served, _, err := readServed(r, query, dns.TypeDS)
	switch {
	case err == nil:
		got, verr := v.ValidateServedRRset(ctx, servedDSCopy(zone, served))
		if ok, why := dsVerdictTells(got.State, got.EDEText, verr); !ok {
			return nil, fmt.Errorf("%s: its DS RRset %s", server, why)
		}
		return served.RRs, nil
	case !errors.Is(err, errServesNoRRset):
		return nil, fmt.Errorf("%s: %w", server, err)
	}
	// The RRsets the validator reads, grouped once: it judges the denial by
	// the first SOA RRset among them, which an RRSIG ahead of any SOA record
	// can name.
	auth := imrcore.AuthorityRRsets(r.Ns)
	var soas []string
	for _, set := range auth {
		if set.RRtype == dns.TypeSOA {
			soas = append(soas, set.Name)
		}
	}
	switch {
	case len(soas) == 0:
		return nil, fmt.Errorf("%s: no DS and no SOA in its reply (%s)", server, dns.RcodeToString[r.Rcode])
	case len(soas) > 1:
		return nil, fmt.Errorf("%s: no DS, by the SOA RRsets of %v (%s)", server, soas, dns.RcodeToString[r.Rcode])
	case !sameName(soas[0], parent):
		// the child's own, from a server that hosts both zones and answers
		// the DS from the child's side; or a zone's above the parent, whose
		// verdict would say nothing of the parent's
		return nil, fmt.Errorf("%s: no DS, by the SOA of %s, not of the parent %s (%s)", server, soas[0], parent, dns.RcodeToString[r.Rcode])
	}
	got, verr := v.ValidateServedDenial(ctx, zone, dns.TypeDS, uint8(r.Rcode), auth)
	if ok, why := dsVerdictTells(got.State, got.EDEText, verr); !ok {
		return nil, fmt.Errorf("%s: its denial of the DS (%s) %s", server, dns.RcodeToString[r.Rcode], why)
	}
	return nil, nil
}

// dsVerdictTells: a reply that validates state tells what it holds. Secure does,
// and Insecure does: a provably insecure parent, or an NSEC3 opt-out span, is
// read as it stands. Bogus and Indeterminate do not, nor a validation that
// failed; why says so.
func dsVerdictTells(state cache.ValidationState, ede string, err error) (bool, string) {
	switch {
	case err != nil:
		return false, fmt.Sprintf("does not validate: %v", err)
	case state == cache.ValidationStateSecure, state == cache.ValidationStateInsecure:
		return true, ""
	case ede != "":
		return false, fmt.Sprintf("is %s: %s", cache.ValidationStateToString[state], ede)
	}
	return false, "is " + cache.ValidationStateToString[state]
}

// servedDSCopy is the zone's DS RRset as served, to validate: named, and with
// its records copied, as a Secure validation lowers their TTLs.
func servedDSCopy(zone string, served *core.RRset) *core.RRset {
	c := &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeDS, RRSIGs: served.RRSIGs}
	for _, rr := range served.RRs {
		c.RRs = append(c.RRs, dns.Copy(rr))
	}
	return c
}
