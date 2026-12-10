/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * A provider added, or put back (design 5.1, plan S18a). The record is a
 * transition with nothing to carry out: done once the parts hold the serial
 * (S12's last step). A server role is one step, an addition's: held once
 * the provider's own agent confirms that its nameservers serve the zone
 * from its upstream at an SOA serial no lower than the zone's
 * (serving_check.go), the transfer confirmation. Its operator sets the
 * transfer up: the membership plan's decision 6 has no asking half. Its NS
 * reach the zone and the parent last, by its operator (membership rule 7).
 * A provider that a thaw puts in a list it was not in sends what it
 * contributes again, and every agent asks it for its state.
 */
package tdnsmp

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/johanix/tdns-transport/v2/transport"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// serverRoleKey prefixes the key of a server role's step, followed by the
// provider's identity.
const serverRoleKey = "server-role "

const (
	// transferRecheck is how often a provider's agent checks its
	// nameservers again while its server role's step waits for them.
	transferRecheck = 30 * time.Second
	// transferCheckTimeout bounds one check.
	transferCheckTimeout = 20 * time.Second
	// transferHelpAfter: past this, counted from the step, the provider's
	// status tells its operator what to point where.
	transferHelpAfter = 5 * time.Minute
	// upstreamXfrRetry: the least time between two asks of an upstream for
	// its XFR addresses while it has named none.
	upstreamXfrRetry = time.Minute
)

func init() {
	registerStepRunner(stepRunner{name: "a server role", kind: stepAddition, steps: serverRoleSteps, holds: serverRoleHolds, status: serverRoleStatus})
}

// serverRoleSteps is a step for each provider in V's servers= whose
// identity the sets held do not serve: a provider that enters servers=. The
// step changes no set: the last step gives V's lists.
func serverRoleSteps(p planView) []plannedStep {
	var steps []plannedStep
	for _, s := range rolesFor(p.to, p.to, 0).Servers {
		if s.Identity == "" || slices.ContainsFunc(p.held.Servers, func(h Provider) bool { return core.EqualNames(h.Identity, s.Identity) }) {
			continue
		}
		steps = append(steps, plannedStep{key: serverRoleKey + canonicalName(s.Identity), provider: s.Identity,
			what: fmt.Sprintf("the nameservers of %s serve the zone from its upstream", s.Identity)})
	}
	return steps
}

// serverRoleOf is the provider of a server role's step, by identity: the
// step's own key is the last it has taken.
func serverRoleOf(step InstrStep) (string, bool) {
	if len(step.Taken) == 0 {
		return "", false
	}
	return strings.CutPrefix(step.Taken[len(step.Taken)-1], serverRoleKey)
}

// serverRoleHolds: at the provider's own agent a server role's step is held
// only once the transfer confirmation passes. Every other agent's part of
// it is its parts holding the step's sets. An agent with no MP config (a
// reload that dropped it) cannot tell whose role it is, and holds none.
func serverRoleHolds(conf *Config, zone string, step InstrStep) bool {
	id, ok := serverRoleOf(step)
	if !ok {
		return true
	}
	mp := conf.MpConfig()
	if mp == nil {
		return false
	}
	if !core.EqualNames(id, mp.Identity) {
		return true
	}
	return conf.InternalMp.transfers.confirmed(conf, zone, step, func(context.Context) (uint32, error) { return copySerial(zone), nil })
}

// serverRoleStatus is what a server role's step waits for, at every agent
// while its provider does not hold it: the provider's nameservers, at the
// serial this agent's copy came in at (copySerial), the floor the check
// wants; and at the provider's own agent,
// once the step has waited transferHelpAfter, what its operator must point
// where.
func serverRoleStatus(conf *Config, zone string, step heldStep, in *Instructions, now time.Time) string {
	id, ok := serverRoleOf(step.InstrStep)
	mp := conf.MpConfig()
	if !ok || mp == nil {
		return ""
	}
	self := core.EqualNames(id, mp.Identity)
	switch {
	case self && conf.InternalMp.transfers.held(zone, conf.stepName(zone, step.InstrStep)):
		return ""
	case !self && conf.toldStepHeld(zone, id, step.InstrStep):
		return ""
	}
	// where no provider signs there is no upstream to name, nor to point
	// at: the serial alone is checked (servingFromUpstream)
	if noProviderSigns(in, id) {
		return fmt.Sprintf("waiting for %s's nameservers to serve the zone at serial %d or later", id, copySerial(zone))
	}
	line := fmt.Sprintf("waiting for %s's nameservers to serve the zone from its upstream at serial %d or later", id, copySerial(zone))
	if self && now.Sub(step.at) >= transferHelpAfter {
		line += operatorMustPoint(conf, mp, in, zone, id)
	}
	return line
}

// operatorMustPoint is what the provider id's status adds for its operator:
// what to point where, for the zone's transfer from its upstream, by the
// reading in that the rest of the status is made from. Looked up again, one
// status line could mix two readings of the zone (cubic on #365). An
// upstream that id's record in in names is asked for its XFR addresses
// (CONFIG upstream), and the hint names them once it has, or why it named
// none. mp is the config the caller read, never nil.
func operatorMustPoint(conf *Config, mp *MultiProviderConf, in *Instructions, zone, id string) string {
	at := strings.Join(upstreamOf(in, id), " or ")
	if label, ok := in.labelOf(id); ok {
		if r, _ := in.record(label); r.Upstream != "" && in.identityOf(r.Upstream) != "" {
			switch addrs, why := conf.InternalMp.upstreamXfrs.named(conf, zone, in.identityOf(r.Upstream)); {
			case len(addrs) > 0:
				at += fmt.Sprintf(" (XFR from %s)", strings.Join(addrs, ", "))
			case why != "":
				at += fmt.Sprintf(" (its XFR addresses not known: %s)", why)
			}
		}
	}
	return fmt.Sprintf("; its operator must point %s at %s for the zone's transfer",
		strings.Join(mp.Local.Nameservers, ", "), at)
}

// upstreamXfrBook is what this agent's upstreams named as their XFR
// addresses when asked, by zone, for the operator's hint.
type upstreamXfrBook struct {
	mu    sync.Mutex
	zones map[string]*upstreamXfr // by zone, folded
	// ask asks upstream for its XFR addresses; nil: CONFIG upstream. A test
	// sets it.
	ask func(conf *Config, zone, upstream string) ([]string, error)
	// start runs an ask; nil: in a goroutine of its own. A test runs it in
	// place.
	start func(ask func())
}

type upstreamXfr struct {
	upstream string
	addrs    []string
	why      string    // why the latest ask got none
	at       time.Time // when the latest ask ended
	running  bool
}

// named is what upstream named as its XFR addresses for zone, or why it
// named none. An ask starts when none runs, none has named any, and the
// latest ended upstreamXfrRetry ago or more. With no agent registry or
// message queues nothing is asked.
func (b *upstreamXfrBook) named(conf *Config, zone, upstream string) ([]string, string) {
	ask := b.ask
	if ask == nil {
		if ar := conf.InternalMp.AgentRegistry; ar == nil || ar.LocalAgent == nil || conf.InternalMp.MsgQs == nil {
			return nil, ""
		}
		ask = askUpstreamXfr
	}
	key := canonicalName(zone)
	b.mu.Lock()
	if b.zones == nil {
		b.zones = map[string]*upstreamXfr{}
	}
	u := b.zones[key]
	if u == nil || !core.EqualNames(u.upstream, upstream) {
		u = &upstreamXfr{upstream: upstream}
		b.zones[key] = u
	}
	kick := len(u.addrs) == 0 && !u.running && (u.at.IsZero() || time.Since(u.at) >= upstreamXfrRetry)
	if kick {
		u.running = true
	}
	start := b.start
	b.mu.Unlock()
	if kick {
		run := func() {
			addrs, err := ask(conf, zone, upstream)
			why := ""
			switch {
			case err != nil:
				why = err.Error()
			case len(addrs) == 0:
				why = "it named none"
			}
			b.mu.Lock()
			u.addrs, u.why, u.at, u.running = addrs, why, time.Now(), false
			b.mu.Unlock()
		}
		if start == nil {
			go run()
		} else {
			start(run)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(u.addrs), u.why
}

// askUpstreamXfr asks upstream for the addresses its zone transfers go out
// from (CONFIG upstream: its xfr.outgoing.addresses).
func askUpstreamXfr(conf *Config, zone, upstream string) ([]string, error) {
	ar, msgQs := conf.InternalMp.AgentRegistry, conf.InternalMp.MsgQs
	agent, err := ar.GetAgentInfo(AgentId(dns.Fqdn(upstream)))
	if err != nil {
		return nil, err
	}
	resp, err := requestConfig(ar, agent, zone, "upstream", msgQs)
	switch {
	case err != nil:
		return nil, err
	case resp == nil:
		return nil, fmt.Errorf("%s did not answer", upstream)
	case resp.Refused() != "":
		return nil, fmt.Errorf("refused: %s", resp.Refused())
	}
	var addrs []string
	for _, a := range strings.Split(resp.ConfigData["xfr_srcs"], ",") {
		if a = strings.TrimSpace(a); a != "" {
			addrs = append(addrs, a)
		}
	}
	return addrs, nil
}

// toldStepHeld: id's first-hand stamp tells that it holds step, of the
// transition to the active serial this agent knows.
func (conf *Config) toldStepHeld(zone, id string, step InstrStep) bool {
	active, _ := conf.InternalMp.Instructions.activeSerial(zone)
	if active == nil {
		return false
	}
	var t *stampTable
	if tm := conf.InternalMp.MPTransport; tm != nil {
		t = tm.stamps
	}
	st, ok := t.firstHand(canonicalName(zone))[canonicalName(id)]
	return ok && stampHoldsStep(st.InstrStamp, *active, step)
}

// stampHoldsStep: st tells that its member holds step of the transition to
// active, read as stepWaits reads a stamp: at that active serial and digest
// first, since a stamp of an earlier transition can tell the same step and
// sets (a server role given again), and then the step and its sets.
func stampHoldsStep(st InstrStamp, active SerialDigest, step InstrStep) bool {
	return st.Known && st.Active == active.Serial && st.ActiveDigest == active.Digest &&
		st.StepHeld && st.Step != nil && st.Step.Number == step.Number && st.Step.Digest == step.Digest
}

// copySerial is the SOA serial this agent's copy of the zone came in at from
// its upstream: the serial a newcomer's nameservers, which serve the
// upstream's copy too, serve at the least. Not the agent's own serial: a
// first load lifts that past the highest the agent published before (a zone
// added back, a restart), and from there it runs a numbering of its own that
// the upstream's copy need never reach.
func copySerial(zone string) uint32 {
	if mpzd, ok := Zones.Get(zone); ok && mpzd != nil && mpzd.ZoneData != nil {
		return mpzd.IncomingSerial
	}
	return 0
}

// upstreamOf are the providers whose keys sign the copy that the provider
// id serves, by identity: its record's upstream, or with none named, every
// signer.
func upstreamOf(in *Instructions, id string) []string {
	label, ok := in.labelOf(id)
	if !ok {
		return nil
	}
	if r, _ := in.record(label); r.Upstream != "" {
		if up := in.identityOf(r.Upstream); up != "" {
			return []string{up}
		}
		return nil
	}
	return identities(in.providers(in.Signers))
}

// noProviderSigns: the provider id's record names no upstream and no
// provider has a signer role, so no provider's key signs the copy it serves.
// The judge refuses an upstream that is not in signers=.
func noProviderSigns(in *Instructions, id string) bool {
	label, ok := in.labelOf(id)
	if !ok {
		return false
	}
	r, _ := in.record(label)
	return r.Upstream == "" && len(in.Signers) == 0
}

// servingFromUpstream is the transfer confirmation's look at this provider's
// nameservers: the SOA serial at min or later, signed by its upstream's keys
// (servingChainOK); where no provider signs, the serial alone. An upstream or
// a signer named whose keys have not reached this agent is waited for. mp is
// the config the check read, never nil; in, the reading its step is named
// under (confirmed).
func (conf *Config) servingFromUpstream(ctx context.Context, mp *MultiProviderConf, zone string, in *Instructions, min uint32) (uint32, error) {
	if noProviderSigns(in, mp.Identity) {
		return servingSerialOK(ctx, zone, mp.Local.Nameservers, min)
	}
	return servingChainOK(ctx, zone, mp.Local.Nameservers, conf.signerKeys(zone, mp.Identity, upstreamOf(in, mp.Identity)), min, time.Now())
}

// signerKeys are the DNSKEYs the providers ids publish, as this agent (self)
// holds them: its own provider's from its signer, another's as that
// provider's agent distributed them.
func (conf *Config) signerKeys(zone, self string, ids []string) []dns.RR {
	var keys []dns.RR
	for _, id := range ids {
		if core.EqualNames(id, self) {
			if mpzd, ok := Zones.Get(zone); ok && mpzd != nil {
				mpzd.Lock()
				if mpzd.MP != nil {
					keys = append(keys, mpzd.MP.LocalDNSKEYs...)
				}
				mpzd.Unlock()
			}
			continue
		}
		zdr := conf.InternalMp.ZoneDataRepo
		if zdr == nil {
			continue
		}
		ar, ok := zdr.Repo.Get(ZoneName(zone))
		if !ok {
			continue
		}
		for _, agent := range ar.Data.Keys() {
			if !core.EqualNames(string(agent), id) {
				continue
			}
			if nod, ok := ar.Data.Get(agent); ok {
				if rrset, ok := nod.RRtypes.Get(dns.TypeDNSKEY); ok {
					keys = append(keys, rrset.RRs...)
				}
			}
		}
	}
	return keys
}

// transferBook is the agent's transfer confirmations, by zone: the latest
// check of its nameservers for the server role's step it holds.
type transferBook struct {
	mu    sync.Mutex
	zones map[string]*transferCheck // by zone, folded
	// start runs a check; nil: in a goroutine of its own. A test runs it
	// in place.
	start func(check func())
}

type transferCheck struct {
	step    string // the step's key and digest
	ok      bool
	at      time.Time // when the latest check ended
	running bool
}

// stepName names a step for the book: the zone's active serial, the step's
// key and its digest. A later transition that gives the role again, with
// the same sets, is another step.
func (conf *Config) stepName(zone string, step InstrStep) string {
	var serial uint32
	if active, _ := conf.InternalMp.Instructions.activeSerial(zone); active != nil {
		serial = active.Serial
	}
	return stepNameAt(serial, step)
}

// activeReading is the zone's active serial and its reading, read together;
// with no active serial known, 0 and the zone's instructions, as stepName
// and instructionsFor have them.
func (conf *Config) activeReading(zone string) (uint32, *Instructions) {
	if in, ok := conf.InternalMp.Instructions.reconcileInputs(zone); ok {
		return in.active.Serial, in.active.Reading
	}
	return 0, instructionsFor(ZoneName(zone))
}

func stepNameAt(serial uint32, step InstrStep) string {
	if len(step.Taken) == 0 {
		return ""
	}
	return fmt.Sprintf("%d %s %s", serial, step.Taken[len(step.Taken)-1], step.Digest)
}

// stepName is the name of the step z holds; "" with none.
func (z *zoneSerials) stepName() string {
	st, ok := z.stepHeldLocked()
	if !ok || z.Active == nil {
		return ""
	}
	return stepNameAt(z.Active.Serial, st.InstrStep)
}

// confirmed is whether this agent's nameservers serve the zone as step
// needs, at the serial floor gives or later; a check starts when none runs
// and the latest is older than transferRecheck. Once confirmed it stays so
// for the step. The check goes by the reading the step is named under, read
// with its serial: read again at the check, an activation meanwhile had it
// check the next serial's upstream for this step (CodeRabbit on #365).
func (b *transferBook) confirmed(conf *Config, zone string, step InstrStep, floor func(context.Context) (uint32, error)) bool {
	serial, in := conf.activeReading(zone)
	name := stepNameAt(serial, step)
	b.mu.Lock()
	if b.zones == nil {
		b.zones = map[string]*transferCheck{}
	}
	c := b.zones[canonicalName(zone)]
	if c == nil || c.step != name {
		c = &transferCheck{step: name}
		b.zones[canonicalName(zone)] = c
	}
	kick := !c.ok && !c.running && (c.at.IsZero() || time.Since(c.at) >= transferRecheck)
	if kick {
		c.running = true
	}
	start := b.start
	b.mu.Unlock()
	if kick {
		check := func() { conf.checkTransfer(zone, name, in, floor) }
		if start == nil {
			go check()
		} else {
			start(check)
		}
	}
	return b.held(zone, name)
}

// held: the latest check for the step named passed.
func (b *transferBook) held(zone, name string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.zones[canonicalName(zone)]
	return c != nil && c.step == name && c.ok
}

// checkTransfer checks that this provider's nameservers serve the zone from
// its upstream (servingFromUpstream): at an SOA serial no lower than floor
// gives, signed by its upstream's keys where a provider signs. The outcome is
// logged when it changes.
func (conf *Config) checkTransfer(zone, name string, in *Instructions, floor func(context.Context) (uint32, error)) {
	b := &conf.InternalMp.transfers
	mp := conf.MpConfig()
	if mp == nil {
		// a reload with no multi-provider block since the check was
		// started: nothing is checked, and the step's next look starts one
		b.mu.Lock()
		if c := b.zones[canonicalName(zone)]; c != nil && c.step == name {
			c.running = false
		}
		b.mu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), transferCheckTimeout)
	defer cancel()
	var served uint32
	min, err := floor(ctx)
	if err == nil {
		served, err = conf.servingFromUpstream(ctx, mp, zone, in, min)
	}
	b.mu.Lock()
	c := b.zones[canonicalName(zone)]
	if c == nil || c.step != name {
		b.mu.Unlock()
		return // the step moved on meanwhile
	}
	first, was := c.at.IsZero(), c.ok
	c.ok, c.at, c.running = err == nil, time.Now(), false
	b.mu.Unlock()
	if !first && was == (err == nil) {
		return
	}
	if err != nil {
		lg.Info("the transfer confirmation for the step", "zone", zone, "provider", mp.Identity, "ok", false, "serial", served, "want", min, "why", err)
		return
	}
	lg.Info("the transfer confirmation for the step", "zone", zone, "provider", mp.Identity, "ok", true, "serial", served)
	// the zone's turn now, not at its next tick: an agent that leads the
	// zone counts its own step held there; every other agent's stamp
	// tells it at its next beat
	conf.askThaw(zone)
}

// --- A provider put back ---

// enteredLists runs, at this agent's activation of the zone's instructions
// to, what follows for the providers they put in servers= or signers=,
// lists they were not in under from (design 5.1): each other one is asked
// for the zone's state (peer-role), and when this agent's own provider is
// one, the data engine sends what it contributes again (putBack).
func (conf *Config) enteredLists(zone string, from, to *Instructions) {
	mp := conf.MpConfig()
	if from == nil || to == nil || mp == nil {
		return
	}
	conf.InternalMp.CatchUp.peersEntered(ZoneName(zone), from, to)
	if !enteredAList(from, to, mp.Identity) {
		return
	}
	msgQs := conf.InternalMp.MsgQs
	if msgQs == nil || msgQs.SynchedDataCmd == nil {
		return
	}
	select {
	case msgQs.SynchedDataCmd <- &SynchedDataCmd{Cmd: "put-back", Zone: ZoneName(zone)}:
	default:
		lgEngine.Warn("the data engine's queue is full; a provider put back sends nothing again, and the agents' requests for its state get it", "zone", zone)
	}
}

// enteredAList: to puts the provider id in servers= or signers=, a list
// from does not have it in.
func enteredAList(from, to *Instructions, id string) bool {
	label, ok := to.labelOf(id)
	if !ok {
		return false
	}
	was, _ := from.labelOf(id)
	return slices.Contains(to.Servers, label) && !slices.Contains(from.Servers, was) ||
		slices.Contains(to.Signers, label) && !slices.Contains(from.Signers, was)
}

// contributedTypes are the types the provider id may contribute under in:
// NS in servers=, DNSKEY and CDS in signers= (design 5.2's lists).
func contributedTypes(in *Instructions, id string) []string {
	label, ok := in.labelOf(id)
	if !ok {
		return nil
	}
	var out []string
	if slices.Contains(in.Servers, label) {
		out = append(out, "NS")
	}
	if slices.Contains(in.Signers, label) {
		out = append(out, "CDS", "DNSKEY")
	}
	return out
}

// putBack sends again what this agent's provider contributes to the zone
// once a thaw has put it in a list it was not in (design 5.1): a complete
// replace of each type it may now contribute, in the catch-up answer's
// form, to every other member of the zone, and but for its DNSKEYs, which
// reach its combiner through its signer, to its combiner. Its NS are those
// its own data holds: after a withdrawal, its operator's to add again. A
// zone whose answer cannot be complete yet sends nothing: an empty replace
// from an agent that has not read its own state would remove what it
// contributes. Every agent asks it for its state (peer-role) in any case.
func (conf *Config) putBack(zdr *ZoneDataRepo, zone ZoneName) {
	tm := conf.InternalMp.MPTransport
	mp := conf.MpConfig()
	if tm == nil || mp == nil {
		return
	}
	self := AgentId(mp.Identity)
	ops, toCombiner, types := conf.putBackOps(zdr, zone)
	if len(ops) == 0 {
		return
	}
	members, _, _ := zoneParticipants(string(zone), instructionsFor(zone))
	distID := transport.GenerateDistributionID()
	for _, id := range members {
		if core.EqualNames(id, string(self)) {
			continue
		}
		if err := tm.EnqueueForSpecificAgent(zone, AgentId(id), &ZoneUpdate{Zone: zone, AgentId: self, Operations: ops}, distID); err != nil {
			lgEngine.Warn("a provider put back could not send what it contributes to a member", "zone", zone, "member", id, "err", err)
		}
	}
	if len(toCombiner) > 0 {
		if _, err := tm.EnqueueForCombiner(zone, &ZoneUpdate{Zone: zone, AgentId: self, Operations: toCombiner}, ""); err != nil {
			lgEngine.Warn("a provider put back could not send what it contributes to its combiner", "zone", zone, "err", err)
		}
	}
	lgEngine.Info("a provider put back sends what it contributes again", "zone", zone, "types", strings.Join(types, ","))
}

// putBackOps are putBack's operations: to the members, and to the
// combiner; none when the provider contributes nothing or its answer
// cannot be complete yet.
func (conf *Config) putBackOps(zdr *ZoneDataRepo, zone ZoneName) (ops, toCombiner []core.RROperation, types []string) {
	mp := conf.MpConfig()
	if mp == nil {
		return nil, nil, nil
	}
	self := AgentId(mp.Identity)
	types = contributedTypes(instructionsFor(zone), string(self))
	if len(types) == 0 {
		return nil, nil, nil
	}
	if why := conf.catchUpIncomplete(zdr, zone, self); why != "" {
		lgEngine.Warn("a provider put back cannot send what it contributes yet; the agents' requests for its state get it", "zone", zone, "why", why)
		return nil, nil, nil
	}
	for _, op := range conf.catchUpOperations(zdr, zone, self) {
		if !slices.Contains(types, op.RRtype) {
			continue
		}
		ops = append(ops, op)
		if op.RRtype != "DNSKEY" {
			toCombiner = append(toCombiner, op)
		}
	}
	return ops, toCombiner, types
}
