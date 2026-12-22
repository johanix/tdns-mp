/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * The removal (design 5.2, plan S17b): the runner for a transition that takes
 * a provider out of servers=, signers= or both. The leader under V runs it,
 * needing nothing from the leaving provider, one step at a time:
 *
 *  1. Its NS names are named, from its stamp and the parent's NS RRset, and
 *     kept on disk by every agent. The roll of the zone's key is owed: an
 *     obligation, not a gate. A signer that serves nothing leaves
 *     KeyConfirmers here, at the reconciliation's first step.
 *  2. If it leaves servers=: Servers drop it, its NS is withdrawn under
 *     nsmgmt=agent, the leader syncs and watches the parent until no server of
 *     its names the names, and counts the NS TTLs from then. Then it leaves
 *     KeyConfirmers.
 *  3. If it leaves signers=: DSSigners drop it, its CDS is withdrawn, the
 *     leader syncs and watches the parent until no server of its serves its
 *     DS, and waits the DS TTL and parent-publish-delay from then. Its DS never
 *     seen there, and every server telling so, the step ends at once.
 *  4. Its DNSKEY is withdrawn; KeySigners and Signing drop it: it stops
 *     signing.
 *  5. The removal is done: every agent drops it from disk.
 *
 * Steps 3 and 4 wait for an emergency rollover (design 3.3). The plan is made
 * from what is in place: the sets held, the removals on disk and the steps
 * taken, so a new leader plans the same steps from the stamps it took.
 */
package tdnsmp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

func init() {
	registerStepRunner(stepRunner{name: "removal", kind: stepRemoval, steps: removalSteps})
}

const (
	// parentLookEvery is how often the leader looks at what the parent serves
	// while a removal watches it.
	parentLookEvery = 15 * time.Second
	// stepSyncEvery is how often a step that watches the parent asks the sync
	// again: the zone's copy may follow the withdrawal only after the first.
	stepSyncEvery = time.Minute
	// removalTTLUnknown is what a removal's DS step counts for what it cannot
	// read: a TTL it never saw served, a server of the parent that has not told,
	// or a leaver of whose KSKs this agent holds none.
	removalTTLUnknown = time.Hour
)

// leaver is a provider that leaves servers=, signers= or both.
type leaver struct {
	Provider
	servers, signers bool // the lists it leaves
}

func removalKey(label, part string) string { return "remove " + label + " " + part }

// removalKeyParts are the label and the part of a removal's step key; false
// for a key that is no removal's.
func removalKeyParts(key string) (label, part string, ok bool) {
	f := strings.Fields(key)
	if len(f) != 3 || f[0] != "remove" {
		return "", "", false
	}
	return f[1], f[2], true
}

// leaversOf are the zone's leaving providers, by label: those the sets held
// name and V's lists do not, and those whose steps are already taken or whose
// removal is on disk, whom the sets may no longer name. A label with no ON
// record names nobody, and has no removal.
func leaversOf(p planView) []leaver {
	if p.to == nil {
		return nil
	}
	byLabel := map[string]*leaver{}
	note := func(label, identity string, servers, signers bool) {
		label = strings.TrimSuffix(label, ".")
		l := byLabel[label]
		if l == nil {
			l = &leaver{Provider: Provider{Label: label}}
			byLabel[label] = l
		}
		if l.Identity == "" {
			l.Identity = identity
		}
		l.servers, l.signers = l.servers || servers, l.signers || signers
	}
	for _, pr := range p.held.Servers {
		if !slices.Contains(p.to.Servers, strings.TrimSuffix(pr.Label, ".")) {
			note(pr.Label, pr.Identity, true, false)
		}
	}
	for _, set := range [][]Provider{p.held.KeySigners, p.held.DSSigners, p.held.KeyConfirmers, p.held.Signing} {
		for _, pr := range set {
			if !slices.Contains(p.to.Signers, strings.TrimSuffix(pr.Label, ".")) {
				note(pr.Label, pr.Identity, false, true)
			}
		}
	}
	for _, r := range p.removals {
		note(r.Label, r.Identity, false, false)
	}
	for _, key := range p.taken {
		if label, part, ok := removalKeyParts(key); ok {
			note(label, "", part == "ns" || part == "confirmers", part == "ds" || part == "dnskey")
		}
	}
	var out []leaver
	for _, l := range byLabel {
		if l.Identity == "" {
			l.Identity = recordIdentity(l.Label, p.from, p.to)
		}
		if l.Identity != "" {
			out = append(out, *l)
		}
	}
	slices.SortFunc(out, func(a, b leaver) int { return cmp.Compare(a.Label, b.Label) })
	return out
}

// recordIdentity is the identity of the ON record with the label, under the
// first of the readings that has one.
func recordIdentity(label string, readings ...*Instructions) string {
	for _, in := range readings {
		if in == nil {
			continue
		}
		if id := in.identityOf(label); id != "" {
			return id
		}
	}
	return ""
}

// removalSteps is the runner's plan: each leaving provider's steps, one
// provider after the other.
func removalSteps(p planView) []plannedStep {
	var out []plannedStep
	for _, l := range leaversOf(p) {
		out = append(out, l.steps(p)...)
	}
	return out
}

func withoutProvider(set []Provider, label string) []Provider {
	return slices.DeleteFunc(slices.Clone(set), func(pr Provider) bool { return strings.TrimSuffix(pr.Label, ".") == label })
}

func withoutRemoval(rs []Removal, label string) []Removal {
	return slices.DeleteFunc(slices.Clone(rs), func(r Removal) bool { return r.Label == label })
}

func (l leaver) steps(p planView) []plannedStep {
	label, id := l.Label, l.Identity
	head := "removing " + id
	agentNS := p.held.NSmgmt == core.HsyncNSmgmtAGENT
	names := plannedStep{
		key: removalKey(label, "names"), what: head + ", step 1 (its NS names)", provider: id, leaverNS: true,
		first: !l.servers,
		removals: func(held []Removal) []Removal {
			var ns []string
			if l.servers && p.conf != nil {
				ns = p.conf.leavingNSNames(p, id)
			}
			return append(withoutRemoval(held, label), Removal{Label: label, Identity: id, NSNames: ns})
		},
		start: func(conf *Config, zone string) {
			if rb := &conf.InternalMp.reconciles; rb.sayOnce(canonicalName(zone), removalRollOwed) && !oweRemovalRoll(conf, ZoneName(zone)) {
				rb.unsay(canonicalName(zone), removalRollOwed) // owed again at the next turn
			}
			logRemovalStep(zone, id, "1 (its NS names)", "")
		},
	}
	if l.servers {
		names.ready = func(conf *Config, zone string, _ SerialDigest) string {
			if _, ok := conf.parentNow(zone); !ok {
				return "until the parent's NS RRset is known"
			}
			return ""
		}
	} else if l.signers {
		// a signer that serves nothing leaves the confirmers at the first step,
		// excused or not (design 5): every such leaver at the first of their
		// names steps, which is the reconciliation's first
		quiet := []string{label}
		for _, o := range leaversOf(p) {
			if o.signers && !o.servers && o.Label != label {
				quiet = append(quiet, o.Label)
			}
		}
		names.sets = func(held Roles) Roles {
			for _, q := range quiet {
				held.KeyConfirmers = withoutProvider(held.KeyConfirmers, q)
			}
			return held
		}
	}
	out := []plannedStep{names}
	if l.servers {
		what := head + ", step 2 (its NS)"
		if p.excused[canonicalName(id)] {
			what = head + " (excused): its NS first"
		}
		out = append(out, plannedStep{
			key: removalKey(label, "ns"), what: what, provider: id, leaverNS: true,
			sets: func(held Roles) Roles {
				held.Servers = withoutProvider(held.Servers, label)
				return held
			},
			start: func(conf *Config, zone string) {
				if agentNS {
					askWithdrawal(conf, zone, Withdraw{Provider: id, RRtype: "NS"})
				}
				logRemovalStep(zone, id, "2 (its NS)", "")
			},
			wait: func(conf *Config, zone string, h heldStep) string {
				return conf.removalNSWait(zone, label, id, agentNS, h.of)
			},
		})
		if l.signers {
			out = append(out, plannedStep{
				key: removalKey(label, "confirmers"), what: head + ", step 2 (its NS): it leaves the key confirmers", provider: id, leaverNS: true,
				sets: func(held Roles) Roles {
					held.KeyConfirmers = withoutProvider(held.KeyConfirmers, label)
					return held
				},
				start: func(conf *Config, zone string) {
					logRemovalStep(zone, id, "2 (its NS): it leaves the key confirmers", "")
				},
			})
		}
	}
	if l.signers {
		out = append(out, plannedStep{
			key: removalKey(label, "ds"), what: head + ", step 3 (its DS)", provider: id, keys: true,
			sets: func(held Roles) Roles {
				held.DSSigners = withoutProvider(held.DSSigners, label)
				return held
			},
			ready: func(conf *Config, zone string, in SerialDigest) string {
				return conf.removalDSLook(zone, removalKey(label, "ds"), in)
			},
			start: func(conf *Config, zone string) {
				conf.removalDSLookTaken(zone, removalKey(label, "ds"))
				askWithdrawal(conf, zone, Withdraw{Provider: id, RRtype: "CDS"})
				logRemovalStep(zone, id, "3 (its DS)", "")
			},
			wait: func(conf *Config, zone string, h heldStep) string {
				return conf.removalDSWait(zone, label, id, h.of)
			},
		}, plannedStep{
			key: removalKey(label, "dnskey"), what: head + ", step 4 (its DNSKEY)", provider: id, keys: true,
			sets: func(held Roles) Roles {
				held.KeySigners = withoutProvider(held.KeySigners, label)
				held.Signing = withoutProvider(held.Signing, label)
				return held
			},
			start: func(conf *Config, zone string) {
				askWithdrawal(conf, zone, Withdraw{Provider: id, RRtype: "DNSKEY"})
				logRemovalStep(zone, id, "4 (its DNSKEY)", "")
			},
			wait: func(conf *Config, zone string, _ heldStep) string {
				if !conf.removalWithdrawn(zone, id, "DNSKEY") {
					return "for the withdrawal of its DNSKEY to be confirmed"
				}
				return ""
			},
		})
	}
	return append(out, plannedStep{
		key: removalKey(label, "done"), what: head + ", done", provider: id,
		removals: func(held []Removal) []Removal { return withoutRemoval(held, label) },
		start:    func(_ *Config, zone string) { logRemovalStep(zone, id, "5 (done)", "") },
	})
}

// logRemovalStep is the line of a step taken, or of what it waits until.
func logRemovalStep(zone, provider, step, until string) {
	lg.Info("removal step", "zone", zone, "provider", provider, "step", step, "until", until)
}

// removalRollOwed is the book's mark that this agent has owed the roll in this
// transition: once, for all its removals, once its debt is kept.
const removalRollOwed = "the roll is owed"

// oweRemovalRoll keeps the roll of the zone's key as owed at the removal's
// first step (S17a), and reports whether its debt is kept; a test stands in
// for it.
var oweRemovalRoll = func(conf *Config, zone ZoneName) bool { return conf.oweRoll(zone) }

// --- The names ---

// leavingNSNames are the leaving provider's NS names (design 5.2): those it
// tells in its stamp, and those the parent's NS RRset holds at the removal's
// start that no other provider tells or contributes and, under nsmgmt=owner,
// that the owner's NS RRset under V does not name (7.2). They are not taken
// from what this agent's data holds of it. A name given to the wrong provider
// only holds the step, safely, and the status names it.
func (conf *Config) leavingNSNames(p planView, id string) []string {
	var t *stampTable
	if tm := conf.InternalMp.MPTransport; tm != nil {
		t = tm.stamps
	}
	names := t.toldNameservers(id)
	others := map[string]bool{}
	for _, n := range t.othersNameservers(id, canonicalName(p.zone)) {
		others[canonicalName(n)] = true
	}
	if mp := conf.MpConfig(); mp != nil {
		for _, n := range mp.Local.Nameservers {
			others[canonicalName(n)] = true
		}
	}
	if zdr := conf.InternalMp.ZoneDataRepo; zdr != nil {
		if repo, ok := zdr.Get(ZoneName(p.zone)); ok {
			for agent, od := range repo.Data.Items() {
				if od == nil || sameName(string(agent), id) {
					continue
				}
				if rrset, ok := od.RRtypes.Get(dns.TypeNS); ok {
					for _, rr := range rrset.RRs {
						if ns, ok := rr.(*dns.NS); ok {
							others[canonicalName(ns.Ns)] = true
						}
					}
				}
			}
		}
	}
	if p.held.NSmgmt != core.HsyncNSmgmtAGENT {
		ownerNS, _ := zoneNSOf(p.zone)
		for _, n := range ownerNS {
			others[canonicalName(n)] = true
		}
	}
	seen, _ := conf.parentNow(p.zone)
	for _, n := range seen.ns {
		if !others[canonicalName(n)] {
			names = append(names, n)
		}
	}
	for i := range names {
		names[i] = canonicalName(names[i])
	}
	return sortedUnique(names)
}

// zoneNSOf is the zone's own NS RRset, as this agent's copy holds it: its
// names, and its TTL.
func zoneNSOf(zone string) ([]string, uint32) {
	mpzd, ok := Zones.Get(zone)
	if !ok || mpzd == nil || mpzd.ZoneData == nil {
		return nil, 0
	}
	apex, err := mpzd.GetOwner(mpzd.ZoneName)
	if err != nil || apex == nil {
		return nil, 0
	}
	var names []string
	var ttl uint32
	for _, rr := range apex.RRtypes.GetOnlyRRSet(dns.TypeNS).RRs {
		if ns, ok := rr.(*dns.NS); ok {
			names = append(names, canonicalName(ns.Ns))
			ttl = max(ttl, ns.Hdr.Ttl)
		}
	}
	return names, ttl
}

// --- The parent ---

// parentSeen is what the parent serves for the zone, as last looked at. A
// resolver may be handed the answer of any of its servers, so a record is still
// served while one server that answers holds it: the fields read all the answers
// together, and each keeps them apart.
type parentSeen struct {
	at       time.Time
	ns       []string     // the names of its NS RRset, folded
	nsTTL    uint32       // the largest
	nsServer string       // the parent's server that gave it
	ds       []uint16     // the key tags of its DS RRset
	dsRRs    []*dns.DS    // the same RRset, whole
	dsTTL    uint32       // the largest, as last served
	dsServed bool         // a DS was served, so dsTTL is a TTL seen, 0 included (dsTTLKnown)
	noNS     bool         // of one server: its NS query failed, so it tells nothing of them; of a look: no server told them
	noDS     bool         // of one server: it tells nothing of its DS (parentAtEveryServer); of a look: no server told it
	dsTold   bool         // every server asked told of its DS, in this look
	dsEver   []*dns.DS    // every DS this agent has seen served, whole (after)
	each     []parentSeen // what each server that answered serves
	nsHeldTo time.Time    // until when a resolver may hold what a longer NS TTL gave (after)
	dsHeldTo time.Time    // the same of a longer DS TTL
}

// after reads this look in after the last. A TTL lower than the last look's does
// not shorten what is already out: the longer one may have been served right up
// to this look, so what it gave may be held that long from here. That is a time,
// not a TTL, so it runs out by itself.
func (seen *parentSeen) after(last parentSeen) {
	if !seen.dsTTLKnown() {
		seen.dsTTL, seen.dsServed = last.dsTTL, last.dsServed // as last served
	}
	seen.dsEver = last.dsEver
	for _, ds := range seen.dsRRs {
		if !slices.ContainsFunc(seen.dsEver, func(held *dns.DS) bool { return dns.IsDuplicate(held, ds) }) {
			seen.dsEver = append(slices.Clip(seen.dsEver), ds)
		}
	}
	seen.nsHeldTo = heldTo(last.nsHeldTo, seen.at, seen.nsTTL, last.nsTTL)
	seen.dsHeldTo = heldTo(last.dsHeldTo, seen.at, seen.dsTTL, last.dsTTL)
}

func heldTo(held, at time.Time, ttl, lastTTL uint32) time.Time {
	if ttl >= lastTTL {
		return held
	}
	if to := at.Add(time.Duration(lastTTL) * time.Second); to.After(held) {
		return to
	}
	return held
}

// keepUntold has what no server told in this look stay as the last look told it.
func (seen *parentSeen) keepUntold(last parentSeen) {
	if seen.noNS {
		seen.ns, seen.nsTTL, seen.nsServer = last.ns, last.nsTTL, last.nsServer
	}
	if seen.noDS {
		seen.ds, seen.dsRRs, seen.dsTTL, seen.dsServed = last.ds, last.dsRRs, last.dsTTL, last.dsServed
	}
}

// dsTTLKnown: the DS TTL was seen, a TTL of 0 included.
func (seen parentSeen) dsTTLKnown() bool { return seen.dsTTL != 0 || seen.dsServed }

func (one parentSeen) toldNS() bool { return !one.noNS }
func (one parentSeen) toldDS() bool { return !one.noDS }

// parentLook asks the parent what it serves for the zone; a test stands in
// for it. It asks every address of the parent's servers, found again at every
// look (parentServersNow). A server whose address could not be looked up has
// not told, as one that does not answer: the look has not heard every server
// tell of its DS (dsTold), so it ends no step at once. Nor has a server whose
// DS reply the reader of #437 did not read (askParent): it is named in a
// warning, once, with the reader's reason for it, each server's its own, as the
// joiner's look names a server it did not hear, since the step's status says
// only that one has not told.
var parentLook = func(conf *Config, zone string) (parentSeen, error) {
	mpzd, ok := Zones.Get(zone)
	if !ok || mpzd == nil || mpzd.ZoneData == nil {
		return parentSeen{}, fmt.Errorf("zone %s is not here", zone)
	}
	name := mpzd.ZoneName
	ctx, cancel := context.WithTimeout(context.Background(), parentServersBound)
	ps, err := parentServersNow(ctx, conf, name)
	cancel()
	if err != nil {
		return parentSeen{}, fmt.Errorf("zone %s: %w", name, err)
	}
	if len(ps.Failed) > 0 && conf.InternalMp.reconciles.sayOnce(canonicalName(name), "parent servers not found "+strings.Join(ps.Failed, " ")) {
		lg.Warn("the address of a server of the parent could not be looked up; a removal's look has not heard every server", "zone", name, "parent", ps.Parent, "servers", ps.Failed)
	}
	var dsUnread []string // the servers whose DS reply was not read
	var dsWhy []string    // the reader's reason for each, which names its server (CodeRabbit 4929864350 on #373)
	seen, err := parentAtEveryServer(ps.hostPorts(), func(server string, rrtype uint16) ([]dns.RR, error) {
		rrs, err := parentAsk(name, ps.Parent, server, rrtype)
		if err != nil && rrtype == dns.TypeDS {
			dsUnread, dsWhy = append(dsUnread, server), append(dsWhy, err.Error())
		}
		return rrs, err
	})
	if len(ps.Failed) > 0 {
		seen.dsTold = false
	}
	if len(dsUnread) > 0 && conf.InternalMp.reconciles.sayOnce(canonicalName(name), "parent DS not read "+strings.Join(dsUnread, " ")) {
		lg.Warn("a server of the parent told nothing of the zone's DS; a removal's look has not heard every server", "zone", name, "parent", ps.Parent, "servers", dsUnread, "err", strings.Join(dsWhy, "; "))
	}
	if err != nil {
		return seen, fmt.Errorf("zone %s: %w", name, err)
	}
	return seen, nil
}

// parentAsk asks one parent server for the zone's RRset of rrtype; a test
// stands in for it.
var parentAsk = askParent

// askParent asks one parent server for the zone's RRset of rrtype, as a look
// asks it. The DS goes by the reader of #437, askParentDS (parent_ds_look.go),
// as the joiner's look asks it: over TCP alone with DNSSEC OK, so no reply is
// truncated, and the reply validated on its own against the keys of parent, the
// parent as the look's resolver found it (ParentServers.Parent). What it gives
// is read so (parentAtEveryServer):
//   - DS records, of a DS RRset that validates Secure, or Insecure at a
//     provably insecure parent: the server serves them, with the TTLs it
//     served;
//   - none and no error, a denial by the parent's own SOA that validates: the
//     server tells that it serves no DS, if its NS RRset says it holds the
//     zone;
//   - an error, for a reply that is Bogus or Indeterminate, a referral, a
//     denial by another zone's SOA (the child's own among them), a reply
//     truncated over TCP, no validator, or no answer: the server has not told
//     its DS (noDS), as one that does not answer, so the look has not heard
//     every server (dsTold).
//
// The NS RRset goes by askParentNS, unvalidated: the parent's NS records for a
// child are not signed.
func askParent(zone, parent, server string, rrtype uint16) ([]dns.RR, error) {
	switch rrtype {
	case dns.TypeDS:
		return askParentDS(zone, parent, server)
	case dns.TypeNS:
		return askParentNS(zone, server)
	}
	return tdns.AuthQuery(zone, server, rrtype)
}

// parentNSAskBound bounds one parent server's NS query, a retry over TCP
// included.
const parentNSAskBound = 2 * servingAskTimeout

// askParentNS asks one parent server for the zone's NS RRset, read as
// tdns.AuthQuery reads it, over TCP when the reply is truncated: tdns.AuthQuery
// reads a truncated reply as whole, and one that holds none of the NS RRset, or
// a part of it, would tell that the parent does not name what it left out. A
// reply truncated over TCP as well is an error: the server has not told its NS
// RRset (CodeRabbit 4872521818 on #373).
func askParentNS(zone, server string) ([]dns.RR, error) {
	m := new(dns.Msg)
	m.SetQuestion(zone, dns.TypeNS)
	ctx, cancel := context.WithTimeout(context.Background(), parentNSAskBound)
	defer cancel()
	res, err := exchangeServing(ctx, m, server)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", server, err)
	}
	if res.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("%s: %s NS: %s", server, zone, dns.RcodeToString[res.Rcode])
	}
	var rrs []dns.RR
	if len(res.Answer) > 0 {
		for _, rr := range res.Answer {
			switch rr.Header().Rrtype {
			case dns.TypeNS:
				rrs = append(rrs, rr)
			case dns.TypeRRSIG:
			default:
				return nil, fmt.Errorf("%s: an answer that is not NS: %s", server, rr)
			}
		}
		return rrs, nil
	}
	for _, section := range [][]dns.RR{res.Ns, res.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype == dns.TypeNS && rr.Header().Name == zone {
				rrs = append(rrs, rr)
			}
		}
		if len(rrs) > 0 {
			break
		}
	}
	return rrs, nil
}

// parentAtEveryServer is parentSeen from asking each of servers. A server tells
// what it answers and hands out nothing else: one whose DS query fails still
// tells its NS RRset, and one whose NS query fails still tells a DS RRset it
// serves, though not that it serves none, as only an NS RRset shows it holds the
// zone. One with no NS RRset for the zone tells nothing of it. With no server
// telling the NS RRset, or none telling the DS, that one is not known: the look
// comes back with its error and what it did tell (parentNow).
func parentAtEveryServer(servers []string, ask func(server string, rrtype uint16) ([]dns.RR, error)) (parentSeen, error) {
	var seen parentSeen
	var last error
	for _, server := range servers {
		nsrrs, nsErr := ask(server, dns.TypeNS)
		if nsErr != nil {
			last = nsErr
		} else if len(nsrrs) == 0 {
			continue
		}
		dsrrs, dsErr := ask(server, dns.TypeDS)
		if dsErr != nil {
			last = dsErr
		}
		one := serverSeen(server, nsrrs, dsrrs)
		one.noNS = nsErr != nil
		one.noDS = dsErr != nil || (nsErr != nil && len(dsrrs) == 0)
		if one.toldNS() || one.toldDS() {
			seen.add(one)
		}
	}
	seen.noNS, seen.noDS = !slices.ContainsFunc(seen.each, parentSeen.toldNS), !slices.ContainsFunc(seen.each, parentSeen.toldDS)
	if !seen.noNS && !seen.noDS {
		seen.dsTold = len(seen.each) == len(servers) && !slices.ContainsFunc(seen.each, func(one parentSeen) bool { return one.noDS })
		return seen, nil
	}
	if last == nil {
		last = errors.New("no parent server gave an NS RRset")
	}
	return seen, last
}

// serverSeen is what one server of the parent answered.
func serverSeen(server string, nsrrs, dsrrs []dns.RR) parentSeen {
	seen := parentSeen{nsServer: server}
	for _, rr := range nsrrs {
		if ns, ok := rr.(*dns.NS); ok {
			seen.ns = append(seen.ns, canonicalName(ns.Ns))
			seen.nsTTL = max(seen.nsTTL, ns.Hdr.Ttl)
		}
	}
	for _, rr := range dsrrs {
		if ds, ok := rr.(*dns.DS); ok {
			seen.ds = append(seen.ds, ds.KeyTag)
			seen.dsRRs = append(seen.dsRRs, ds)
			seen.dsTTL = max(seen.dsTTL, ds.Hdr.Ttl)
			seen.dsServed = true
		}
	}
	return seen
}

// add reads one more server's answer into seen.
func (seen *parentSeen) add(one parentSeen) {
	seen.each = append(seen.each, one)
	for _, name := range one.ns {
		if !slices.Contains(seen.ns, name) {
			seen.ns = append(seen.ns, name)
		}
	}
	for _, ds := range one.dsRRs {
		if !slices.ContainsFunc(seen.dsRRs, func(held *dns.DS) bool { return dns.IsDuplicate(held, ds) }) {
			seen.ds = append(seen.ds, ds.KeyTag)
			seen.dsRRs = append(seen.dsRRs, ds)
		}
	}
	if one.toldNS() && (seen.nsServer == "" || one.nsTTL > seen.nsTTL) {
		seen.nsTTL, seen.nsServer = one.nsTTL, one.nsServer
	}
	seen.dsTTL = max(seen.dsTTL, one.dsTTL)
	seen.dsServed = seen.dsServed || one.dsServed
}

// behind are the servers holding what holds asks of, while another that told of
// it does not: the parent has dropped it and they have yet to follow. Sorted;
// none while every server that told holds it, as no server is behind then.
func (seen parentSeen) behind(told, holds func(one parentSeen) bool) []string {
	var servers []string
	telling := 0
	for _, one := range seen.each {
		if !told(one) {
			continue
		}
		telling++
		if holds(one) {
			servers = append(servers, one.nsServer)
		}
	}
	if len(servers) == telling {
		return nil
	}
	slices.Sort(servers)
	return servers
}

// behindSaid is what a watch on the parent adds to the step's status for the
// servers behind, "" with none.
func behindSaid(servers []string) string {
	if len(servers) == 0 {
		return ""
	}
	return " (still at " + strings.Join(servers, ", ") + "; the parent's other servers have dropped it)"
}

// parentLookGo runs a look at the parent; a test runs it in place.
var parentLookGo = func(look func()) { go look() }

// parentNow is what the parent last served for the zone, false when no look
// has found out yet. A look is asked when the last is older than
// parentLookEvery; its answer brings a turn. A look that tells only one RRset
// moves that one on from a look that told both; before any such look it has found
// nothing out, as an RRset not told would read as empty, though a DS it saw
// served is kept apart for the DS step (unread, removalDSWait), and its TTL is
// the first that counts' last served, as is the NS TTL it saw. A look whose book
// is gone when it ends, its transition done, is dropped: it is not the next one's.
func (conf *Config) parentNow(zone string) (parentSeen, bool) {
	rb := &conf.InternalMp.reconciles
	key := canonicalName(zone)
	now := time.Now()
	rb.mu.Lock()
	zr := rb.zone(key)
	due := !zr.looking && now.Sub(zr.lookedAt) >= parentLookEvery
	if due {
		zr.looking, zr.lookedAt = true, now
	}
	rb.mu.Unlock()
	if due {
		parentLookGo(func() {
			got, err := parentLook(conf, zone)
			rb.mu.Lock()
			if rb.zones[key] != zr {
				rb.mu.Unlock()
				return
			}
			zr.looking = false
			lowered := false
			read := err == nil || (len(got.each) > 0 && !zr.parent.at.IsZero())
			if !read {
				// the NS TTL a look told before the first look that counts, 0
				// with none told (CodeRabbit 4929864371 on #373)
				zr.unread.nsTTL = max(zr.unread.nsTTL, got.nsTTL)
			}
			if read {
				got.keepUntold(zr.parent)
				got.at = time.Now()
				last := zr.parent
				if last.at.IsZero() {
					// the first look that counts: the NS TTL the looks before it
					// saw is as last served, as the DS TTL is, and what it gave is
					// held for if this look lowers it (CodeRabbit 4929864371 on
					// #373)
					last.nsTTL = zr.unread.nsTTL
				}
				if last.at.IsZero() && zr.unread.dsServed {
					// the first look that counts: the DS TTL the looks before it
					// saw is as last served, and what it gave is held for it if
					// this look lowers it, whose DS it is aside; that DS is not
					// seen here (unread, removalDSWait; CodeRabbit 4872521826 on
					// #373)
					last.dsTTL, last.dsServed = zr.unread.dsTTL, true
				}
				got.after(last)
				lowered = !got.nsHeldTo.Equal(zr.parent.nsHeldTo) || !got.dsHeldTo.Equal(zr.parent.dsHeldTo)
				zr.parent = got
			} else if len(got.dsRRs) > 0 {
				// a DS a look saw served before the first look that counts stays
				// seen, with its TTL: the first that counts may find it gone, and
				// it would read as never there (CodeRabbit 4872521826 on #373)
				for _, ds := range got.dsRRs {
					if !slices.ContainsFunc(zr.unread.dsEver, func(held *dns.DS) bool { return dns.IsDuplicate(held, ds) }) {
						zr.unread.dsEver = append(slices.Clip(zr.unread.dsEver), ds)
					}
				}
				zr.unread.dsTTL, zr.unread.dsServed = max(zr.unread.dsTTL, got.dsTTL), true
			}
			rb.mu.Unlock()
			if lowered {
				lg.Info("the parent lowered a TTL of the zone; a removal's wait counts the longer one until what it gave has run out", "zone", zone,
					"parent_ns_ttl", got.nsTTL, "ns_held_to", got.nsHeldTo.UTC().Format(time.RFC3339), "parent_ds_ttl", got.dsTTL, "ds_held_to", got.dsHeldTo.UTC().Format(time.RFC3339))
			}
			if err != nil && rb.sayOnce(key, "parent look "+err.Error()) {
				lg.Warn("what the parent serves for the zone could not be read", "zone", zone, "err", err)
			}
			if read {
				conf.askThaw(zone)
			}
		})
	}
	rb.mu.Lock()
	defer rb.mu.Unlock()
	seen := rb.zone(key).parent
	return seen, !seen.at.IsZero()
}

// waitOf is the book's name of a step's wait in the transition in: a step of
// the same key in another transition counts from its own start.
func waitOf(step string, in SerialDigest) string { return step + " " + in.String() }

// sinceFirst is when the zone's named wait was first asked of here, now if
// never: a wait whose start is not known starts now (S17b).
func (b *reconcileBook) sinceFirst(zone, wait string, now time.Time) time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	zr := b.zone(zone)
	if t, ok := zr.since[wait]; ok {
		return t
	}
	if zr.since == nil {
		zr.since = map[string]time.Time{}
	}
	zr.since[wait] = now
	return now
}

// unsure: the step's word has no wait counting from it here, as after a
// restart: the word was given on what the parent served then, and with the
// parent not read since, a TTL it served then is not known now. The step
// watches until the parent is read again, or until the word is given again. A
// word that passed the step's look here, the parent not read, was given on no
// look at all: its wait counts from its first read past the CDS withdrawal
// (removalDSLookTaken). wait is the step's (waitOf).
func (b *reconcileBook) unsure(zone, wait string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	zr := b.zones[zone]
	if zr == nil {
		return true
	}
	_, counting := zr.since[wait]
	return !counting && !zr.lookWord[wait]
}

// unreadDS is the DS looks before the first that counts saw served (parentNow).
func (b *reconcileBook) unreadDS(zone string) parentSeen {
	b.mu.Lock()
	defer b.mu.Unlock()
	if zr := b.zones[zone]; zr != nil {
		return zr.unread
	}
	return parentSeen{}
}

// lookByWord: the step's look last passed by the word, the parent not read;
// wait is the step's (waitOf), so a look in another transition has no say.
func (b *reconcileBook) lookByWord(zone, wait string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	zr := b.zones[zone]
	return zr != nil && zr.lookWord[wait]
}

// passedLook keeps how the step's look passed: by the word, the parent not
// read, or by a read; wait is the step's (waitOf).
func (b *reconcileBook) passedLook(zone, wait string, byWord bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	zr := b.zone(zone)
	if zr.lookWord == nil {
		zr.lookWord = map[string]bool{}
	}
	zr.lookWord[wait] = byWord
}

// largestZoneNSTTL keeps the largest TTL of the zone's own NS RRset read in
// the zone's transition, ttl among them, and returns it.
func (b *reconcileBook) largestZoneNSTTL(zone string, ttl uint32) uint32 {
	b.mu.Lock()
	defer b.mu.Unlock()
	zr := b.zone(zone)
	zr.zoneNSTTL = max(zr.zoneNSTTL, ttl)
	return zr.zoneNSTTL
}

// forgetWait starts the zone's named wait over: what it counted from is no
// longer so.
func (b *reconcileBook) forgetWait(zone, wait string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.zone(zone).since, wait)
}

// --- The withdrawal, on the data engine ---

// askWithdrawal asks the data engine for the plan's withdrawal, and to say
// whether it is done (planWithdraw); a test stands in for it. Asked at every
// turn while it is not done, so a queue that is full now is asked again.
var askWithdrawal = func(conf *Config, zone string, w Withdraw) {
	msgQs := conf.InternalMp.MsgQs
	if msgQs == nil || msgQs.SynchedDataCmd == nil {
		return
	}
	select {
	case msgQs.SynchedDataCmd <- &SynchedDataCmd{Cmd: "plan-withdraw", Zone: ZoneName(zone), Withdraw: &w}:
	default:
	}
}

func withdrawnKey(provider, rrtype string) string { return canonicalName(provider) + " " + rrtype }

// planWithdraw is the removal's call on the data engine: the withdrawal goes
// if what is in place here still calls for one, and the book learns whether it
// is done. A new leader that took the step comes here by the step's wait.
func (conf *Config) planWithdraw(zdr *ZoneDataRepo, zone ZoneName, w *Withdraw) {
	provider := AgentId(w.Provider)
	if _, err := conf.withdraw(zdr, zone, provider, w.RRtype); err != nil {
		lgEngine.Warn("a removal's withdrawal could not be sent; the step's turn asks again", "zone", zone, "provider", provider, "rrtype", w.RRtype, "err", err)
		return
	}
	if !conf.withdrawalDone(zdr, zone, provider, w.RRtype) {
		return
	}
	rb := &conf.InternalMp.reconciles
	rb.mu.Lock()
	zr := rb.zone(canonicalName(string(zone)))
	if zr.withdrawn == nil {
		zr.withdrawn = map[string]bool{}
	}
	zr.withdrawn[withdrawnKey(w.Provider, w.RRtype)] = true
	rb.mu.Unlock()
	conf.askThaw(string(zone))
}

// removalWithdrawn: the withdrawal of provider's records of rrtype is done, as
// the data engine last said. While it is not, the engine is asked.
func (conf *Config) removalWithdrawn(zone, provider, rrtype string) bool {
	rb := &conf.InternalMp.reconciles
	rb.mu.Lock()
	done := rb.zone(canonicalName(zone)).withdrawn[withdrawnKey(provider, rrtype)]
	rb.mu.Unlock()
	if !done {
		askWithdrawal(conf, zone, Withdraw{Provider: provider, RRtype: rrtype})
	}
	return done
}

// --- The sync ---

// askStepSync asks the leader's sync as a step's own, which passes the freeze
// (syncCauseFor), at most every stepSyncEvery.
func (conf *Config) askStepSync(zone, why string) {
	rb := &conf.InternalMp.reconciles
	now := time.Now()
	rb.mu.Lock()
	zr := rb.zone(canonicalName(zone))
	due := now.Sub(zr.syncAt) >= stepSyncEvery
	zr.stepSync = true
	if due {
		zr.syncAt = now
	}
	rb.mu.Unlock()
	if due {
		// the sync may wait for the zone's key, whose offers now pass
		// (offerHeld): the key rounds look at once
		conf.InternalMp.CatchUp.keyCheck(ZoneName(zone))
		stepSyncAsk(conf, zone, why)
	}
}

// stepSyncAsk asks the leader's delegation sync; a test stands in for it.
var stepSyncAsk = func(conf *Config, zone, why string) { conf.requestDelegationSync(nil, zone, why) }

// asksSync: the step held asks the leader's sync, so a sync of the zone is the
// step's own.
func (b *reconcileBook) asksSync(zone string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	zr := b.zones[zone]
	return zr != nil && zr.stepSync
}

// stepTaken: the next step is taken, which asks its own sync, if any.
func (b *reconcileBook) stepTaken(zone string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if zr := b.zones[zone]; zr != nil {
		zr.stepSync, zr.syncAt, zr.watching = false, time.Time{}, ""
	}
}

// --- The waits ---

// removalNSWait is what the leaving provider's NS step waits for: under
// nsmgmt=agent the withdrawal's confirmations; then until no server of the
// parent names the stored names, and from then the longer of the two ways a
// resolver can still reach the provider: the parent's NS TTL plus
// parent-publish-delay, and the zone's NS TTL plus the propagation delay. The
// leader's operator's word ends the watch, not what follows it; a word kept
// from before a restart waits for the parent to be read again (unsure); in is
// the transition the step is of. "" once passed.
func (conf *Config) removalNSWait(zone, label, id string, agentNS bool, in SerialDigest) string {
	if agentNS && !conf.removalWithdrawn(zone, id, "NS") {
		return "for the withdrawal of its NS to be confirmed"
	}
	rb := &conf.InternalMp.reconciles
	key := canonicalName(zone)
	step := removalKey(label, "ns")
	word := conf.InternalMp.Instructions.parentWord(zone, step)
	seen, ok := conf.parentNow(zone)
	wait := waitOf(step, in) // keyed by the step and its transition, so that the word starts it (goOnPastParent)
	if !ok && (!word || rb.unsure(key, wait)) {
		conf.askStepSync(zone, "a removal's NS step")
		rb.watches(key, step, in)
		return "until the parent's NS RRset is known" + conf.parentRefusalNote(zone, id, step, in)
	}
	rm, _ := conf.InternalMp.Instructions.removal(zone, label, "")
	var named []string
	for _, n := range rm.NSNames {
		if slices.Contains(seen.ns, canonicalName(n)) {
			named = append(named, n)
		}
	}
	zoneNames, zoneTTL := zoneNSOf(zone)
	// a resolver may hold the zone's NS RRset as served before: a lower TTL
	// since shortens no wait
	zoneTTL = rb.largestZoneNSTTL(key, zoneTTL)
	if len(named) > 0 && !word {
		conf.askStepSync(zone, "a removal's NS step")
		rb.watchesAgain(key, step, in)
		text := "until the parent no longer names " + strings.Join(named, ", ")
		if !agentNS && slices.ContainsFunc(named, func(n string) bool { return slices.Contains(zoneNames, canonicalName(n)) }) {
			text += " (the owner's NS RRset still names it)"
		}
		text += behindSaid(seen.behind(parentSeen.toldNS, func(one parentSeen) bool {
			return slices.ContainsFunc(named, func(n string) bool { return slices.Contains(one.ns, canonicalName(n)) })
		}))
		return removalWaitSaid(conf, zone, id, "2 (its NS)", text+conf.parentRefusalNote(zone, id, step, in))
	}
	rb.watches(key, "", SerialDigest{})
	delay, largest := conf.delegationNotifyWait(zone)
	publish := parentPublishDelayFor(conf.MpConfig())
	since := rb.sinceFirst(key, wait, time.Now())
	until := since.Add(max(time.Duration(seen.nsTTL)*time.Second+publish, time.Duration(zoneTTL)*time.Second+delay))
	if held := seen.nsHeldTo.Add(publish); held.After(until) {
		until = held
	}
	// the wait's terms as they are read, and again if one of them changes
	if rb.sayOnce(key, fmt.Sprintf("%s terms %d %s %s %d %s %s %s", wait, seen.nsTTL, seen.nsServer, publish, zoneTTL, delay, since, until)) {
		lg.Info("a removal's NS step counts its wait", "zone", zone, "provider", id, "parent_ns_ttl", seen.nsTTL, "parent_server", seen.nsServer, "parent_publish_delay", publish,
			"zone_ns_ttl", zoneTTL, "delay", delay, "delay_from", largest, "since", since.UTC().Format(time.RFC3339), "until", until.UTC().Format(time.RFC3339))
	}
	if time.Now().Before(until) {
		return removalWaitSaid(conf, zone, id, "2 (its NS)", "for the NS TTL until "+removalTime(until))
	}
	// a look from before the wait's end, kept while later ones fail, does not
	// end it: the parent may serve the names again. Nor does a look no server
	// told the NS in: the names it keeps are an older look's (keepUntold;
	// CodeRabbit 4883293427 on #373)
	if seen.at.Before(until) || seen.noNS {
		return removalWaitSaid(conf, zone, id, "2 (its NS)", "until a look at the parent after the NS TTL")
	}
	return ""
}

// removalDSLook holds the DS step until the parent has been read. Its CDS goes
// with the step, and a parent can drop its DS at once: unread until then, that DS
// would read as never there. A signer that serves nothing has no step before this
// one that reads the parent. The leader's operator's word goes on past it; in is
// the transition the step is of, kept with the watch as the waits keep it. How
// it passed is kept as the step is taken (removalDSLookTaken), not here: a status
// read runs it too.
func (conf *Config) removalDSLook(zone, step string, in SerialDigest) string {
	if _, ok := conf.parentNow(zone); ok || conf.InternalMp.Instructions.parentWord(zone, step) {
		return ""
	}
	conf.InternalMp.reconciles.watches(canonicalName(zone), step, in)
	return "until the parent's DS RRset is known"
}

// removalDSLookTaken keeps, as the leader takes the DS step, how its look passed:
// by the word, the parent not read, or by a read; and has its wait count from its
// first read past its CDS withdrawal, not from a word given at the look
// (goOnPastParent). Only the turn that takes the step keeps them: a status read
// that ran the look before the step was taken, and ends after it, would keep
// what the parent was then (CodeRabbit 4883293431 on #373).
func (conf *Config) removalDSLookTaken(zone, step string) {
	in, ok := conf.InternalMp.Instructions.reconcileInputs(zone)
	if !ok {
		return
	}
	_, read := conf.parentNow(zone)
	key, wait := canonicalName(zone), waitOf(step, in.active.SerialDigest)
	conf.InternalMp.reconciles.forgetWait(key, wait)
	conf.InternalMp.reconciles.passedLook(key, wait, !read)
}

// removalDSWait is what the leaving provider's DS step waits for: its CDS
// withdrawn, then until no server of the parent serves its DS. Other providers'
// DS have no say. Its DS seen at the parent, it waits from then the parent's DS
// TTL, as last served, plus parent-publish-delay, and no sooner than a longer TTL
// it lowered has run out (parentSeen.after). Never seen there, with every server
// telling it does not serve it, the step ends at once. With a server that has not
// told, or its KSKs not held here (none of them, or not every one it names:
// leaverDS), what is left cannot be read: an hour plus the delay, and with its
// KSKs not held the watch goes by dsLeft. So too past a look the word passed,
// the parent not read: the parent may have dropped its DS with its CDS, before
// any read here. Its DS seen only by a look before the first that counts
// (unread) is not never seen, and no wait is shorter than the TTL that look saw
// or the DS TTL served since; a TTL that look saw, lowered at the first that
// counts, is held for as any other (parentNow).
// The leader's operator's word ends the watch, not what follows it; a word kept
// from before a restart waits for the parent to be read again (unsure); in is
// the transition the step is of. "" once passed.
func (conf *Config) removalDSWait(zone, label, id string, in SerialDigest) string {
	if !conf.removalWithdrawn(zone, id, "CDS") {
		// nothing counts before the withdrawal, a word given earlier included
		conf.InternalMp.reconciles.forgetWait(canonicalName(zone), waitOf(removalKey(label, "ds"), in))
		return "for the withdrawal of its CDS to be confirmed"
	}
	rb := &conf.InternalMp.reconciles
	key := canonicalName(zone)
	step := removalKey(label, "ds")
	word := conf.InternalMp.Instructions.parentWord(zone, step)
	seen, ok := conf.parentNow(zone)
	wait := waitOf(step, in) // keyed by the step and its transition, so that the word starts it (goOnPastParent)
	if !ok && (!word || rb.unsure(key, wait)) {
		conf.askStepSync(zone, "a removal's DS step")
		rb.watches(key, step, in)
		return "until the parent's DS RRset is known" + conf.parentRefusalNote(zone, id, step, in)
	}
	theirs, keysHeld := leaverDS(conf, zone, id)
	gone := func(one parentSeen) bool {
		if keysHeld {
			return !slices.ContainsFunc(one.dsRRs, theirs)
		}
		return dsLeft(conf, zone, one)
	}
	if !word && !gone(seen) {
		conf.askStepSync(zone, "a removal's DS step")
		rb.watchesAgain(key, step, in)
		text := behindSaid(seen.behind(parentSeen.toldDS, func(one parentSeen) bool { return !gone(one) }))
		return removalWaitSaid(conf, zone, id, "3 (its DS)", "until the parent no longer serves its DS"+text+conf.parentRefusalNote(zone, id, step, in))
	}
	rb.watches(key, "", SerialDigest{})
	unread := rb.unreadDS(key)
	theirsUnread := keysHeld && slices.ContainsFunc(unread.dsEver, theirs)
	ttl, ttlSeen := removalTTLUnknown, false
	outcome, said, why := "ds-seen", "for the DS TTL", "" // why: what keeps the hour
	switch {
	case keysHeld && slices.ContainsFunc(seen.dsEver, theirs):
		if seen.dsTTLKnown() {
			ttl, ttlSeen = time.Duration(seen.dsTTL)*time.Second, true
		}
	case !keysHeld:
		outcome, why = "keys-unknown", "as this agent does not hold its KSKs,"
	case !seen.dsTold:
		outcome, why = "server-silent", "as a server of the parent has not told of its DS,"
	case rb.lookByWord(key, wait):
		outcome, why = "unread-before", "as the parent was not read before its CDS went,"
	case theirsUnread:
		outcome, ttl = "ds-seen-unread", 0
		if seen.dsTTLKnown() {
			ttl, ttlSeen = time.Duration(seen.dsTTL)*time.Second, true
		}
	default:
		if rb.sayOnce(key, wait+" at once") {
			lg.Info("a removal's DS step ends at once", "zone", zone, "provider", id, "outcome", "never-seen", "parent_servers", len(seen.each))
		}
		return ""
	}
	// its DS seen only by a look before the first that counts: not never seen,
	// and no wait above is shortened by it, nor is it shorter than the DS TTL
	// served since (CodeRabbit 4872521826 on #373)
	if theirsUnread {
		u := time.Duration(unread.dsTTL) * time.Second
		if seen.dsTTLKnown() {
			u = max(u, time.Duration(seen.dsTTL)*time.Second)
		}
		if u >= ttl {
			ttl, ttlSeen = u, true
		}
	}
	if why != "" {
		said = "for the hour, " + why
		if ttl > removalTTLUnknown {
			// the floor above, not the hour: the status names the TTL it waits
			said = "for the DS TTL of " + ttl.String() + ", " + why
		}
	}
	publish := parentPublishDelayFor(conf.MpConfig())
	since := rb.sinceFirst(key, wait, time.Now())
	until := since.Add(ttl + publish)
	if held := seen.dsHeldTo.Add(publish); held.After(until) {
		until = held
	}
	// the wait's terms as they are read, and again if one of them changes
	if rb.sayOnce(key, fmt.Sprintf("%s terms %s %s %s %s %s", wait, outcome, ttl, publish, since, until)) {
		lg.Info("a removal's DS step counts its wait", "zone", zone, "provider", id, "outcome", outcome, "parent_ds_ttl", ttl, "ttl_seen", ttlSeen, "parent_publish_delay", publish,
			"since", since.UTC().Format(time.RFC3339), "until", until.UTC().Format(time.RFC3339))
	}
	if time.Now().Before(until) {
		return removalWaitSaid(conf, zone, id, "3 (its DS)", said+" until "+removalTime(until))
	}
	// as the NS wait: only a look after the TTL that told the DS ends it
	if seen.at.Before(until) || seen.noDS {
		return removalWaitSaid(conf, zone, id, "3 (its DS)", "until a look at the parent after the DS TTL")
	}
	return ""
}

// dsLeft: every DS the parent serves is one of the step's DS set: the leaving
// provider's is gone. With the set not known it cannot be told, and the step
// waits, as the syncher leaves the parent's DS alone then. The watch goes by this
// only with the leaver's KSKs not held (leaverDS). A test stands in.
var dsLeft = func(conf *Config, zone string, seen parentSeen) bool {
	return dsAllIntended(seen.dsRRs, func(digest uint8) ([]dns.RR, bool) {
		intent, err := conf.computedDSIntent(zone, digest)
		return intent.Set, err == nil && intent.Known
	})
}

// leaverDS tells the leaving provider's DS from others', matched as dsLeft
// matches (dsInSet) against what its KSKs give. False with none of them held here,
// or with a key it names not held (shareWhole), when it cannot be told. A
// test stands in.
var leaverDS = func(conf *Config, zone, id string) (func(*dns.DS) bool, bool) {
	keys, whole := conf.leaverKSKs(zone, id)
	if len(keys) == 0 || !whole {
		return nil, false
	}
	intended := func(digest uint8) ([]dns.RR, bool) {
		var set []dns.RR
		for _, key := range keys {
			if ds := key.ToDS(digest); ds != nil {
				set = append(set, ds)
			}
		}
		return set, true
	}
	return func(ds *dns.DS) bool { return dsInSet(ds, intended) }, true
}

// leaverKSKs are the leaving provider's keys with the SEP flag, as this agent
// holds them: its own signer's word, or what the provider told. They stay until
// its DNSKEY step, which follows the DS step. whole: every key it names that can
// have a DS has its record here (shareWhole), read from the same share as its
// keys: a key told between two reads would be in the one and not in the other
// (CodeRabbit 4872521896 on #373).
func (conf *Config) leaverKSKs(zone, id string) ([]*dns.DNSKEY, bool) {
	zone = dns.Fqdn(zone)
	var keys []*dns.DNSKEY
	add := func(key *dns.DNSKEY) {
		if key.Flags&dns.SEP != 0 {
			keys = append(keys, key)
		}
	}
	if slices.ContainsFunc(ourHsyncIdentities(conf.MpConfig()), func(us string) bool { return core.EqualNames(us, id) }) {
		if o := conf.InternalMp.KeyLifecycleOwner; o != nil {
			if snap := o.inventoryOf(zone); snap != nil {
				for _, it := range snap.Inventory {
					if it.State == DnskeyStateForeign {
						continue // another provider's: its DS stays
					}
					if rr, err := dns.NewRR(it.KeyRR); err == nil {
						if key, ok := rr.(*dns.DNSKEY); ok {
							add(key)
						}
					}
				}
			}
		}
		return keys, true // its signer's inventory, each key with its record
	}
	whole := true
	if tm := conf.InternalMp.MPTransport; tm != nil {
		for agent, share := range foreignSharesOf(tm, ZoneName(zone)) {
			if core.EqualNames(string(agent), id) {
				for _, key := range share.dnskeys {
					add(key)
				}
				whole = whole && shareWhole(share)
			}
		}
	}
	return keys, whole
}

// foreignSharesOf is tm's foreignSharesFor; a test stands in for it.
var foreignSharesOf = func(tm *MPTransportBridge, zone ZoneName) map[AgentId]foreignShare {
	return tm.foreignSharesFor(zone)
}

// shareWhole: every key the share names that can have a DS, its ds=1 or
// undecided, has its DNSKEY record in it, as the computed DS set asks
// (computedDSSet, dsWaitNoRecord). A key named without its record gives no DS to
// match, so a DS of it would read as not the leaver's, and with only that one
// served the step would end at once. What its other KSKs give is then not all of
// its DS (CodeRabbit on #373).
func shareWhole(share foreignShare) bool {
	for _, st := range share.states {
		if (st.DS == nil || *st.DS) && !dnskeyRecordKnown(share.dnskeys, st.KeyTag) {
			return false
		}
	}
	return true
}

// dsAllIntended: every DS served is one of the set (dsInSet).
func dsAllIntended(served []*dns.DS, intended func(digest uint8) ([]dns.RR, bool)) bool {
	for _, ds := range served {
		if !dsInSet(ds, intended) {
			return false
		}
	}
	return true
}

// dsInSet: the DS is one of the set, as intended gives it for the DS's digest
// type, and compared whole: two providers' keys can share a tag and an algorithm,
// and a parent may compute its own of any type. A digest type none is computed
// for here goes by its tag and algorithm, against the SHA-256 set: it may be
// served for a key that stays, and nothing would ever end that wait.
func dsInSet(ds *dns.DS, intended func(digest uint8) ([]dns.RR, bool)) bool {
	set, known := intended(ds.DigestType)
	whole := len(set) > 0
	if known && !whole {
		set, known = intended(dns.SHA256)
	}
	return known && slices.ContainsFunc(set, func(rr dns.RR) bool {
		want, ok := rr.(*dns.DS)
		return ok && want.KeyTag == ds.KeyTag && want.Algorithm == ds.Algorithm &&
			(!whole || strings.EqualFold(want.Digest, ds.Digest)) // not-a-name: a digest in hex
	})
}

// removalWaitSaid logs what a step waits until, once for each thing.
func removalWaitSaid(conf *Config, zone, id, step, until string) string {
	if conf.InternalMp.reconciles.sayOnce(canonicalName(zone), "removal "+id+" "+until) {
		logRemovalStep(zone, id, step, until)
	}
	return until
}

func removalTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") + " UTC" }

// --- A parent that does not move ---

// refusalWarnEvery is how often a watch on a parent that refuses the zone's key
// warns, past leaving-timeout.
const refusalWarnEvery = time.Hour

// watches notes the step held that watches the parent, "" for none, and the
// transition in that the step is of.
func (b *reconcileBook) watches(zone, step string, in SerialDigest) {
	b.mu.Lock()
	defer b.mu.Unlock()
	zr := b.zone(zone)
	zr.watching, zr.watchedIn = step, in
}

// unwatch ends the watch the word was given at: step, in transition in. A
// watch noted since, of another step or transition, is not the word's. The
// word is noted for the step's wait: a wait that read none before it watches
// again no more (watchesAgain).
func (b *reconcileBook) unwatch(zone, step string, in SerialDigest) {
	b.mu.Lock()
	defer b.mu.Unlock()
	zr := b.zone(zone)
	if zr.worded == nil {
		zr.worded = map[string]bool{}
	}
	zr.worded[waitOf(step, in)] = true
	if zr.watching == step && zr.watchedIn == in {
		zr.watching, zr.watchedIn = "", SerialDigest{}
	}
}

// watchesAgain notes the step's watch, in transition in, and starts its wait
// over: the parent still serves what leaves. A wait that read no word may get
// here after a go-on: the word's watch stays ended, and the wait it began
// stands (decision 110).
func (b *reconcileBook) watchesAgain(zone, step string, in SerialDigest) {
	b.mu.Lock()
	defer b.mu.Unlock()
	zr := b.zone(zone)
	if zr.worded[waitOf(step, in)] {
		return
	}
	delete(zr.since, waitOf(step, in))
	zr.watching, zr.watchedIn = step, in
}

// parentRefusalNote is what a watch on the parent adds to the step's status
// while the parent refuses the zone's key: no UPDATE goes (design 6), so the
// parent moves by another route or the leader's operator gives the word. Past
// leaving-timeout it also warns, once an hour. "" with the key not refused.
// in is the transition the step is of: a replacement's watch counts
// leaving-timeout from its own start.
func (conf *Config) parentRefusalNote(zone, id, step string, in SerialDigest) string {
	rb := &conf.InternalMp.reconciles
	key := canonicalName(zone)
	wait := "refused " + waitOf(step, in)
	keyid, state, refused := conf.parentRefusesKey(ZoneName(zone))
	if !refused {
		rb.forgetWait(key, wait)
		return ""
	}
	now := time.Now()
	since := rb.sinceFirst(key, wait, now)
	if now.Sub(since) >= leavingTimeoutFor(conf.MpConfig()) && rb.warnDue(key, now) {
		lg.Warn("a removal's step waits for a parent that refuses the zone's SIG(0) key: the parent must move by another route, or the leader's operator gives the word (agent parentsync go-on)",
			"zone", zone, "provider", id, "step", step, "keyid", keyid, "state", state, "since", since.UTC().Format(time.RFC3339))
	}
	return fmt.Sprintf(" (the parent refuses the zone's SIG(0) key %d (%s), so no UPDATE goes: it must move by another route, or the leader's operator gives the word: agent parentsync go-on)", keyid, state)
}

// warnDue: refusalWarnEvery has passed since the zone's last warning.
func (b *reconcileBook) warnDue(zone string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	zr := b.zone(zone)
	if now.Sub(zr.warnedAt) < refusalWarnEvery {
		return false
	}
	zr.warnedAt = now
	return true
}

// giveParentWord keeps the leader's operator's word for a step's watch, the
// zone named in any case, in the transition to active, the one the watch was
// noted in (watches). A step's key names no transition, so a word for
// another's keeps nothing: that one's watch would end with no word given for
// it.
func (s *InstructionStore) giveParentWord(zone, step string, active SerialDigest) error {
	s.mu.Lock()
	name, _ := s.zoneLocked(zone)
	s.mu.Unlock()
	if name == "" {
		return fmt.Errorf("zone %s: no serials kept", zone)
	}
	return s.update(name, func(z *zoneSerials) error {
		if z.Active == nil || z.Active.SerialDigest != active {
			return fmt.Errorf("zone %s: the transition to serial %d is no longer the one under way", zone, active.Serial)
		}
		if !z.reconciling() {
			return fmt.Errorf("zone %s: the transition to serial %d is done", zone, active.Serial)
		}
		if slices.Contains(z.ParentWords, step) {
			return errToldUnchanged
		}
		z.ParentWords = append(z.ParentWords, step)
		return nil
	})
}

// parentWord: the leader's operator gave the word for the step's watch, the
// zone named in any case.
func (s *InstructionStore) parentWord(zone, step string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, z := s.zoneLocked(zone)
	return z != nil && slices.Contains(z.ParentWords, step)
}

// goOnPastParent is the word of the operator of this agent, the zone's leader
// (agent parentsync go-on, decision 110): the step held, which watches a parent
// that does not move, stops watching it. What follows the watch runs as ever,
// its TTLs counted from now; a DS step's look, before its CDS goes, has its TTLs
// counted from the leader's first reading of the step's wait once the step and
// its CDS withdrawal are confirmed (removalDSWait), and says so.
// Refused unless a step here watches the parent.
func (conf *Config) goOnPastParent(zone string) (string, error) {
	rb := &conf.InternalMp.reconciles
	key := canonicalName(zone)
	// the watch with its transition: one activated since keeps no word,
	// though it has taken no step yet, which ends the watch (stepTaken)
	rb.mu.Lock()
	zr := rb.zone(key)
	step, active := zr.watching, zr.watchedIn
	rb.mu.Unlock()
	if step == "" {
		return "", fmt.Errorf("no removal's step here watches the parent of zone %s", zone)
	}
	// the step not taken yet: the watch is its look, before its CDS goes
	in, ok := conf.InternalMp.Instructions.reconcileInputs(zone)
	look := ok && in.hasStep && !slices.Contains(in.step.Taken, step)
	if err := conf.InternalMp.Instructions.giveParentWord(zone, step, active); err != nil && !errors.Is(err, errToldUnchanged) {
		return "", fmt.Errorf("zone %s: the word for step %q could not be kept: %w", zone, step, err)
	}
	rb.unwatch(key, step, active)
	// what follows the watch counts from the word (decision 110): the step's
	// wait is next read only once every voting member holds the step. Not at
	// a look: the leader's turn may have taken the step by the word already,
	// and its wait counts from its first read past its CDS withdrawal
	// (removalDSLookTaken; CodeRabbit 4932085313 on #373)
	if !look {
		rb.forgetWait(key, waitOf(step, active))
		rb.sinceFirst(key, waitOf(step, active), time.Now())
	}
	seen, _ := conf.parentNow(zone)
	lg.Warn("the leader's operator gave the word: a removal's step no longer watches the parent", "zone", zone, "step", step, "parent_ns", seen.ns, "parent_ds", seen.ds)
	conf.askThaw(zone)
	if look {
		// its wait starts at the leader's first reading of it once the step
		// and the withdrawal are confirmed, not here (CodeRabbit 4872521870
		// and 4883293436 on #373)
		return fmt.Sprintf("Zone %s: step %q no longer waits for a look at the parent before its CDS goes, and the parent may still hold what leaves; its TTLs are counted from the leader's first reading of its wait once the step and its CDS withdrawal are confirmed", zone, step), nil
	}
	return fmt.Sprintf("Zone %s: step %q no longer watches the parent, which may still hold what leaves; its TTLs are counted from now", zone, step), nil
}

// safeToRemoveSaid is the status's "safe to remove", with this provider's NS
// names the parent still serves, as far as it has been read: the word of the
// leader's operator may have gone on past them.
func (conf *Config) safeToRemoveSaid(zone string) string {
	seen, ok := conf.parentNow(zone)
	if !ok {
		return "safe to remove (what the parent names has not been read yet)"
	}
	var named []string
	if mp := conf.MpConfig(); mp != nil {
		for _, n := range mp.Local.Nameservers {
			if slices.Contains(seen.ns, canonicalName(n)) {
				named = append(named, n)
			}
		}
	}
	if len(named) > 0 {
		return "safe to remove, though the parent still names " + strings.Join(named, ", ")
	}
	return "safe to remove"
}

// --- Other readers ---

// stillConfirmsKeys: id is among the zone's KeyConfirmers at its step: a
// leaving provider until its NS TTL has passed. Resolvers sent to it need
// another signer's new DNSKEY, so that distribution has no time-out for it
// (design 5.2).
func stillConfirmsKeys(zone ZoneName, id AgentId) bool {
	return isAmong(identities(rolesForZone(zone).KeyConfirmers), id)
}

// lookAgainAtDnskeyWaits has the zone's DNSKEY distributions look again at each
// provider being removed that is no longer a key confirmer: a rollover paused
// on it resumes (design 5.2). It runs whenever the step's sets change here
// (onSetsChanged), at the leader and at a member that takes the step, so
// whichever step takes the provider out: a signer that serves nothing leaves
// at the first.
func (conf *Config) lookAgainAtDnskeyWaits(zone ZoneName) {
	conf.lookAgainAtDnskeyWaitsOf(zone, conf.InternalMp.Instructions.removalIdentities(string(zone)))
}

// lookAgainAtDnskeyWaitsOf is lookAgainAtDnskeyWaits for the providers ids:
// those whose removals the store held before a step taken from a member, or
// the transition's end, dropped them. A member that skips the step that took
// one out of the key confirmers holds its removal no more when its sets
// change.
func (conf *Config) lookAgainAtDnskeyWaitsOf(zone ZoneName, ids []string) {
	tm := conf.InternalMp.MPTransport
	if tm == nil {
		return
	}
	for _, id := range ids {
		if !stillConfirmsKeys(zone, AgentId(id)) {
			tm.lookAgainAtDnskeyPropagations(zone, AgentId(id))
		}
	}
}

// safeToRemove: this agent no longer has a role in the zone, the transition
// that took its last role away is done, and nothing is under way: its operator
// may take the zone away (design 5.2). So too when the last thaw took its
// record: a leader thaws only after "done", and the thaw's own transition is
// done here.
func (conf *Config) safeToRemove(zone string) bool {
	mp := conf.MpConfig()
	if mp == nil {
		return false
	}
	s := conf.InternalMp.Instructions
	in, ok := s.reconcileInputs(zone)
	if !ok || !in.enforced || in.reconciling {
		return false
	}
	from := s.lastFromReading(zone)
	switch zoneStanding(in.active.Reading, mp.Identity) {
	case standingNoRole:
		// votesIn would say yes with no thaw kept, and of a zone with no records
		return from != nil && zoneStanding(from, mp.Identity) == standingVoting
	case standingNone:
		return from != nil && zoneStanding(from, mp.Identity) != standingNone
	}
	return false
}

// recordGone: safeToRemove because the last thaw took this agent's record. It
// has no part in what the others agree on next.
func (conf *Config) recordGone(zone string) bool {
	mp := conf.MpConfig()
	return mp != nil && conf.safeToRemove(zone) && zoneStanding(conf.InternalMp.Instructions.activeReading(zone), mp.Identity) == standingNone
}
