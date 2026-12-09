/*
 * Copyright (c) 2025 Johan Stenstam, johani@johani.org
 *
 * Combiner business logic for multi-provider DNSSEC coordination (HSYNC).
 * Receives sync updates from agents and applies them to zones.
 *
 * Extracted from tdns/v2/combiner_chunk.go into tdns-mp package.
 * CombinerState and ErrorJournal are defined in this module.
 * RegisterSignerChunkHandler is in signer_chunk_handler.go.
 */

package tdnsmp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/johanix/tdns-transport/v2/transport"
	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// CombinerState holds combiner-specific state that outlives individual CHUNK messages.
// Used by CLI error-journal queries and CombinerProcessUpdate wiring.
// Transport routing is handled by the unified ChunkNotifyHandler.
type CombinerState struct {
	// ErrorJournal records errors during CHUNK NOTIFY processing for operational diagnostics.
	// Queried via "transaction errors" CLI commands. If nil, errors are only logged.
	ErrorJournal *ErrorJournal

	// ProtectedNamespaces: domain suffixes belonging to this provider.
	// NS records from remote agents whose targets fall within these namespaces are rejected.
	ProtectedNamespaces []string

	// ChunkNotifyHandler is the underlying transport wiring.
	// Access via SetRouter / SetGetPeerAddress / SetSecureWrapper.
	ChunkNotifyHandler *transport.ChunkNotifyHandler
}

// ChunkHandler returns the underlying ChunkNotifyHandler for wiring into TransportManager.
func (cs *CombinerState) ChunkHandler() *transport.ChunkNotifyHandler {
	return cs.ChunkNotifyHandler
}

// ProcessUpdate delegates to the standalone CombinerProcessUpdate.
func (cs *CombinerState) ProcessUpdate(req *CombinerSyncRequest, localAgents map[string]bool, hdb *HsyncDB, tm *MPTransportBridge) *CombinerSyncResponse {
	return CombinerProcessUpdate(req, cs.ProtectedNamespaces, localAgents, hdb, tm)
}

// SetRouter sets the router on the underlying ChunkNotifyHandler.
func (cs *CombinerState) SetRouter(router *transport.DNSMessageRouter) {
	if cs.ChunkNotifyHandler != nil {
		cs.ChunkNotifyHandler.Router = router
	}
}

// SetSecureWrapper sets the secure wrapper on the underlying ChunkNotifyHandler.
func (cs *CombinerState) SetSecureWrapper(sw *transport.SecurePayloadWrapper) {
	if cs.ChunkNotifyHandler != nil {
		cs.ChunkNotifyHandler.SecureWrapper = sw
	}
}

// SetGetPeerAddress sets the GetPeerAddress callback on the underlying ChunkNotifyHandler.
func (cs *CombinerState) SetGetPeerAddress(fn func(senderID string) (address string, ok bool)) {
	if cs.ChunkNotifyHandler != nil {
		cs.ChunkNotifyHandler.GetPeerAddress = fn
	}
}

// editPolicy captures the four gates that determine whether a combiner
// should apply a given RRtype to the live zone.
type editPolicy struct {
	ZoneSigned  bool
	WeAreSigner bool
	WeHoldKeys  bool  // in KeySigners: its signer takes the other signers' DNSKEYs from this copy before it signs (plan S18b)
	Leaving     bool  // a signer out of signers= that the step's sets keep signing (plan S13): it applies, and submits no keys
	NSmgmt      uint8 // core.HsyncNSmgmtOWNER or core.HsyncNSmgmtAGENT
	ParentSync  uint8 // core.HsyncParentSyncOwner or core.HsyncParentSyncAgent
	// CDSWithdrawn: the first step of the parent sync's hand-over to the owner
	// (plan S20): no CDS or CSYNC, while the KEY stays until its last
	CDSWithdrawn bool
}

// canApply returns true if this combiner should apply the contribution
// to its live zone. This is the COMBINER-SIDE gate: it answers
// "given my role, do I publish this in the served zone?". A non-signer
// combiner answers "no" for every signing-relevant RRtype on a signed
// zone — the contribution is still persisted (per the
// combiner-persistence design), it just isn't applied locally.
//
// For the AGENT-SIDE gate ("may this agent submit a contribution of
// this RRtype to the network?") use canSubmit instead. The two are
// distinct: a non-signer agent on a signed zone with nsmgmt=agent
// MUST be allowed to submit NS contributions even though its local
// combiner won't apply them — other (signing) combiners will.
func (p *editPolicy) canApply(rrtype uint16) bool {
	if !p.ZoneSigned {
		// Unsigned zone: no signing needed
		switch rrtype {
		case dns.TypeNS:
			return p.NSmgmt == core.HsyncNSmgmtAGENT
		case dns.TypeKEY:
			return p.ParentSync == core.HsyncParentSyncAgent
		case dns.TypeDNSKEY:
			return false // DNSKEY only meaningful for signed zones
		case dns.TypeCDS, dns.TypeCSYNC:
			return false // CDS/CSYNC only meaningful for signed zones
		}
		return true
	}
	// Signed zone: must be a signer to apply anything, but for a signer on
	// its way in the other signers' DNSKEYs (plan S18b)
	if !p.WeAreSigner {
		return p.WeHoldKeys && rrtype == dns.TypeDNSKEY
	}
	switch rrtype {
	case dns.TypeNS:
		return p.NSmgmt == core.HsyncNSmgmtAGENT
	case dns.TypeDNSKEY:
		return true
	case dns.TypeCDS, dns.TypeCSYNC:
		return p.ParentSync == core.HsyncParentSyncAgent && !p.CDSWithdrawn
	case dns.TypeKEY:
		return p.ParentSync == core.HsyncParentSyncAgent
	}
	return true
}

// canSubmit returns true if this agent should be allowed to submit a
// contribution of this RRtype to the network. AGENT-SIDE gate, paired
// with canApply for the combiner side.
//
// Per 2026-03-31-combiner-persistence-separation.md "Step 3: Remove
// Agent Blanket Block":
//
//   - NS:     nsmgmt == agent   (no signer requirement — non-signers
//     contribute NS so signing combiners can apply)
//   - KEY:    parentsync == agent (no signer requirement)
//   - DNSKEY: only signers may submit
//   - CDS/CSYNC: only signers AND parentsync == agent
//
// A signer leaving signers= (#147) signs on and its combiner applies as
// before, but it starts nothing: it submits no DNSKEY, CDS or CSYNC.
//
// Whether the local combiner applies the contribution is a separate
// question (canApply). A submission may be persisted-but-not-applied
// (IGNORED) by the local combiner while still being applied by a
// remote signing combiner — that is the whole point of the
// combiner-persistence design.
func (p *editPolicy) canSubmit(rrtype uint16) bool {
	switch rrtype {
	case dns.TypeNS:
		return p.NSmgmt == core.HsyncNSmgmtAGENT
	case dns.TypeKEY:
		return p.ParentSync == core.HsyncParentSyncAgent
	case dns.TypeDNSKEY:
		return p.WeAreSigner && !p.Leaving
	case dns.TypeCDS, dns.TypeCSYNC:
		return p.WeAreSigner && !p.Leaving && p.ParentSync == core.HsyncParentSyncAgent && !p.CDSWithdrawn
	}
	return true
}

// getEditPolicy extracts the edit policy from zone data and HSYNCPARAM.
func (zd *MPZoneData) getEditPolicy() *editPolicy {
	p := &editPolicy{
		NSmgmt:     core.HsyncNSmgmtOWNER,
		ParentSync: core.HsyncParentSyncOwner,
	}
	if zd.MP != nil && zd.MP.MPdata != nil {
		p.ZoneSigned = zd.MP.MPdata.ZoneSigned
		p.WeAreSigner = zd.MP.MPdata.WeAreSigner
		p.WeHoldKeys = zd.MP.MPdata.WeHoldKeys
		p.Leaving = zd.MP.MPdata.Leaving
	}
	// NSmgmt and ParentSync change only at a step (design 3.3): the sets.
	// For the incoming zone during the pre-refresh combine, the reading of
	// that copy; for a live zone, the zone's (mpzd.roles).
	r := zd.roles()
	p.NSmgmt = r.NSmgmt
	p.ParentSync = r.ParentSync
	p.CDSWithdrawn = r.CDSWithdrawn
	return p
}

// detectDelegationChanges inspects a CombinerSyncResponse for changes
// to NS records or KSK DNSKEYs (flags=257, SEP bit). These changes
// require parent delegation synchronization.
func detectDelegationChanges(resp *CombinerSyncResponse) (nsChanged, kskChanged bool) {
	for _, rr := range append(resp.AppliedRecords, resp.RemovedRecords...) {
		parsed, err := dns.NewRR(rr)
		if err != nil {
			continue
		}
		switch parsed.Header().Rrtype {
		case dns.TypeNS:
			nsChanged = true
		case dns.TypeDNSKEY:
			if dk, ok := parsed.(*dns.DNSKEY); ok {
				if dk.Flags&dns.SEP != 0 {
					kskChanged = true
				}
			}
		}
	}
	return
}

// --- Standalone business logic functions ---

// RecordCombinerError records an error in the ErrorJournal if available.
func RecordCombinerError(journal *ErrorJournal, distID, sender, messageType, errMsg, qname string) {
	if journal == nil {
		return
	}
	journal.Record(ErrorJournalEntry{
		DistributionID: distID,
		Sender:         sender,
		MessageType:    messageType,
		ErrorMsg:       errMsg,
		QNAME:          qname,
		Timestamp:      time.Now(),
	})
}

// ParseAgentMsgNotify parses a sync payload into a CombinerSyncRequest.
// Expects the standard AgentMsgPost format (OriginatorID/Zone/Records).
func ParseAgentMsgNotify(data []byte, distributionID string) (*CombinerSyncRequest, error) {
	var msg struct {
		OriginatorID string                   `json:"OriginatorID"`
		Zone         string                   `json:"Zone"`
		ZoneClass    string                   `json:"ZoneClass"`
		Records      map[string][]string      `json:"Records"`
		Operations   []core.RROperation       `json:"Operations"`
		Publish      *core.PublishInstruction `json:"Publish,omitempty"`
		Time         time.Time                `json:"Time"`
	}
	if err := json.Unmarshal(data, &msg); err != nil {
		return nil, fmt.Errorf("JSON unmarshal failed: %w", err)
	}

	if msg.OriginatorID == "" {
		return nil, fmt.Errorf("missing OriginatorID")
	}
	if msg.Zone == "" && msg.ZoneClass != "provider" {
		return nil, fmt.Errorf("missing Zone")
	}

	records := msg.Records
	if records == nil {
		records = make(map[string][]string)
	}

	rrCount := 0
	for _, rrs := range records {
		rrCount += len(rrs)
	}
	lgCombiner.Debug("parsed sync", "sender", msg.OriginatorID, "zone", msg.Zone, "rrs", rrCount, "owners", len(records))

	return &CombinerSyncRequest{
		SenderID:       msg.OriginatorID,
		Zone:           msg.Zone,
		ZoneClass:      msg.ZoneClass,
		Records:        records,
		Operations:     msg.Operations,
		Publish:        msg.Publish,
		DistributionID: distributionID,
		Timestamp:      msg.Time,
	}, nil
}

// findProviderZoneForRequest finds the best-matching zone for a provider update
// that did not specify a zone.
func findProviderZoneForRequest(req *CombinerSyncRequest) (string, error) {
	var ownerNames []string
	for _, op := range req.Operations {
		for _, rrStr := range op.Records {
			rr, err := dns.NewRR(rrStr)
			if err == nil {
				ownerNames = append(ownerNames, dns.Fqdn(rr.Header().Name))
			}
		}
	}
	for owner := range req.Records {
		ownerNames = append(ownerNames, dns.Fqdn(owner))
	}
	if len(ownerNames) == 0 {
		return "", fmt.Errorf("provider update has no zone and no records to derive zone from")
	}

	best := ""
	bestLabels := 0
	Zones.IterCb(func(zonename string, zd *MPZoneData) {
		labels := dns.CountLabel(zonename)
		if labels <= bestLabels {
			return
		}
		for _, owner := range ownerNames {
			if !dns.IsSubDomain(zonename, owner) {
				return
			}
		}
		best = zonename
		bestLabels = labels
	})
	if best == "" {
		return "", fmt.Errorf("no zone found on this combiner that contains owner name(s) %v", ownerNames)
	}
	if GetProviderZoneRRtypes(best) == nil {
		return "", fmt.Errorf("zone %q is known but not configured as a provider zone on this combiner", best)
	}
	return best, nil
}

// checkMPauthorization verifies that the combiner is authorized to accept
// contributions for this zone.
func (mpzd *MPZoneData) checkMPauthorization() error {
	if !mpzd.Options[tdns.OptMultiProvider] {
		return fmt.Errorf("zone %q: contributions rejected — zone is not configured as a multi-provider zone (OptMultiProvider not set)", mpzd.ZoneName)
	}
	if mpzd.MP == nil || mpzd.MP.MPdata == nil {
		// MPdata is nil despite OptMultiProvider — guards 1-3 failed in
		// populateMPdata (no HSYNC records or not a recognized provider).
		if in := mpzd.instructions(); in == nil || !in.HasParam || !hasHSYNC3(in) {
			return fmt.Errorf("zone %q: contributions rejected — zone has OptMultiProvider set but the zone owner has not published HSYNC3+HSYNCPARAM records (zone is not declared as multi-provider by its owner)", mpzd.ZoneName)
		}
		var mpConf *MultiProviderConf
		if mpzd.MP != nil {
			mpConf = mpzd.MP.MultiProvider
		}
		ourIdentities := ourHsyncIdentities(mpConf)
		matched, _, _ := mpzd.matchHsyncIdentity(ourIdentities)
		if !matched {
			return fmt.Errorf("zone %q: contributions rejected — none of our agent identities %v match any HSYNC3 provider record in the zone (we are not a recognized provider for this zone)", mpzd.ZoneName, ourIdentities)
		}
		return fmt.Errorf("zone %q: contributions rejected — MP checks failed (unknown reason, guards 1-3 passed but MPdata still nil)", mpzd.ZoneName)
	}
	return nil
}

// originVoteRefusal: the origin of a zone's operations is a voting member of
// the zone (design 3.3), compared as canonical names; otherwise every
// record is refused with the reason. The zone is judged by its HSYNC3 RRset
// as loaded here, whatever class the payload gives it: that is the
// sender's word. A provider zone has no HSYNC3, and a zone the combiner
// takes by HSYNC or HSYNC2 records alone has no standings; both are left as
// they are (votesInZone). What the combiner already stores of an origin
// that stops voting stays (decision 37). One exception: while its provider
// is out of signers= and the step's sets keep it signing (plan S13), the
// combiner takes its own agent's operations (local, one of its configured
// agents), so that what it serves does not go stale. A removal this combiner
// takes in any origin's name (combinerTakesRemoval, S16) is no refusal, and
// logs none. Nil when the origin may contribute.
func originVoteRefusal(zone, origin string, local, removal bool, ops []core.RROperation, records map[string][]string) *CombinerSyncResponse {
	if removal || votesInZone(ZoneName(zone), AgentId(origin)) {
		return nil
	}
	if mpzd, ok := Zones.Get(zone); local && ok && mpzd.leavingSigner() {
		return nil
	}
	reason := fmt.Sprintf("origin %s is not a voting member of zone %s", origin, zone)
	lgCombiner.Warn("rejecting contribution", "zone", zone, "sender", origin, "reason", reason)
	resp := &CombinerSyncResponse{Zone: zone, Status: "error", Message: reason, Timestamp: time.Now()}
	for _, op := range ops {
		for _, rr := range op.Records {
			resp.RejectedItems = append(resp.RejectedItems, RejectedItem{Record: rr, Reason: reason})
		}
	}
	for _, rrs := range records {
		for _, rr := range rrs {
			resp.RejectedItems = append(resp.RejectedItems, RejectedItem{Record: rr, Reason: reason})
		}
	}
	return resp
}

// leavingSigner: this provider signs the zone by the step's sets though its
// signers= no longer names it (plan S13). A refresh or a hand-over swaps the
// data in under the zone's lock.
func (mpzd *MPZoneData) leavingSigner() bool {
	mpzd.Lock()
	defer mpzd.Unlock()
	return mpzd.MP != nil && mpzd.MP.MPdata != nil && mpzd.MP.MPdata.Leaving
}

func CombinerProcessUpdate(req *CombinerSyncRequest, protectedNamespaces []string, localAgents map[string]bool, hdb *HsyncDB, tm *MPTransportBridge) *CombinerSyncResponse {
	totalRecords := 0
	for _, rrs := range req.Records {
		totalRecords += len(rrs)
	}
	lgCombiner.Debug("processing legacy update", "sender", req.SenderID, "zone", req.Zone, "owners", len(req.Records), "records", totalRecords)

	resp := &CombinerSyncResponse{
		DistributionID: req.DistributionID,
		Zone:           req.Zone,
		Timestamp:      time.Now(),
	}

	var zonename string
	if req.Zone == "" && req.ZoneClass == "provider" {
		discovered, err := findProviderZoneForRequest(req)
		if err != nil {
			lgCombiner.Error("provider zone discovery failed", "sender", req.SenderID, "err", err)
			resp.Status = "error"
			resp.Message = err.Error()
			return resp
		}
		lgCombiner.Debug("provider zone discovered", "zone", discovered, "sender", req.SenderID)
		zonename = discovered
		req.Zone = zonename
		resp.Zone = zonename
	} else {
		zonename = dns.Fqdn(req.Zone)
		req.Zone = zonename
	}
	mpzd, exists := Zones.Get(zonename)
	if !exists {
		lgCombiner.Error("zone not found", "zone", req.Zone, "sender", req.SenderID)
		resp.Status = "error"
		resp.Message = fmt.Sprintf("zone %q not found on this combiner", req.Zone)
		return resp
	}

	// A provider zone, one this combiner is configured with as such, has no
	// HSYNC records to authorize by. The payload's zone class, the sender's
	// word, does not decide that.
	if GetProviderZoneRRtypes(zonename) == nil {
		if err := mpzd.checkMPauthorization(); err != nil {
			lgCombiner.Warn("rejecting contribution", "zone", req.Zone, "sender", req.SenderID, "reason", err)
			resp.Status = "error"
			resp.Message = err.Error()
			reason := err.Error()
			if len(req.Operations) > 0 {
				for _, op := range req.Operations {
					for _, rr := range op.Records {
						resp.RejectedItems = append(resp.RejectedItems, RejectedItem{Record: rr, Reason: reason})
					}
				}
			} else {
				for _, rrs := range req.Records {
					for _, rr := range rrs {
						resp.RejectedItems = append(resp.RejectedItems, RejectedItem{Record: rr, Reason: reason})
					}
				}
			}
			return resp
		}
	}

	// a removal is judged first, inside: originVoteRefusal warns of what
	// it refuses, and a removal it takes is no refusal
	if refusal := originVoteRefusal(zonename, req.SenderID, localAgents[req.SenderID], req.Removal, req.Operations, req.Records); refusal != nil {
		refusal.DistributionID, refusal.Timestamp = resp.DistributionID, resp.Timestamp
		return refusal
	}

	policy := mpzd.getEditPolicy()

	if len(req.Operations) > 0 {
		resp = mpzd.combinerProcessOperations(req, zonename, protectedNamespaces, localAgents, policy)
		if resp.Status != "error" {
			if req.Publish != nil {
				if err := mpzd.combinerApplyPublishInstruction(req, hdb, resp.keyOrder); err != nil {
					// a part not made is not told as done: the sender
					// asks again (a KEY's drop, keyPurge)
					resp.Status = "error"
					resp.Message = fmt.Sprintf("%s; the publish instruction failed: %v", resp.Message, err)
				}
			}
			mpzd.combinerResyncSignalKeys(req.SenderID, zonename, hdb)
			if resp.DataChanged {
				if err := mpzd.syncDsbootNames(); err != nil {
					lgCombiner.Error("the zone's _dsboot names could not follow the update; tried again every minute", "zone", zonename, "err", err)
				}
				nsChanged, kskChanged := detectDelegationChanges(resp)
				if nsChanged || kskChanged {
					go mpzd.combinerNotifyDelegationChange(tm, req.DeliveredBy, zonename, nsChanged, kskChanged)
				}
			}
		}
		return resp
	}

	if req.Publish != nil {
		err := mpzd.combinerApplyPublishInstruction(req, hdb, keyOrderNone)
		mpzd.combinerResyncSignalKeys(req.SenderID, zonename, hdb)
		if err != nil {
			resp.Status = "error"
			resp.Message = fmt.Sprintf("publish instruction for zone %q failed: %v", req.Zone, err)
			return resp
		}
		resp.Status = "ok"
		resp.Message = fmt.Sprintf("publish instruction applied for zone %q (no data operations)", req.Zone)
		return resp
	}

	resp.Status = "error"
	resp.Message = fmt.Sprintf("update for zone %q has no Operations", req.Zone)
	return resp
}

// combinerNotifyDelegationChange tells the local agent that delivered the
// update that the delegation's data changed: a STATUS-UPDATE "ns-changed" or
// "ksk-changed". It publishes nothing.
//
// The combiner used to make a CSYNC here on an NS change, one of its own per
// signing provider, with its own zone serial in it. Nothing made two
// providers' CSYNC records the same, and nothing told the leader when the
// providers served one (tdns-mp #175). The zone's CSYNC is now made once, by
// the delegation sync leader, and reaches every combiner as a contribution
// (csyncVerdict in combiner_utils.go is what a combiner does with it).
func (mpzd *MPZoneData) combinerNotifyDelegationChange(tm *MPTransportBridge, senderID, zonename string, nsChanged, kskChanged bool) {
	apex, _ := mpzd.GetOwner(mpzd.ZoneName)

	lgCombiner.Info("combinerNotifyDelegationChange: delegation change detected", "zone", zonename, "nsChanged", nsChanged, "kskChanged", kskChanged)

	// The combiner synthesizes no CDS either: the signer serves the CDS of
	// the zone's DS set from its key rows (key lifecycle ownership design
	// §4.1, arrow 1; S5), and a CDS of every served SEP key would put mpdist
	// and foreign keys in front of the parent.

	var nsRecords []string
	if apex != nil {
		nsRRset := apex.RRtypes.GetOnlyRRSet(dns.TypeNS)
		for _, rr := range nsRRset.RRs {
			nsRecords = append(nsRecords, rr.String())
		}
	}

	var dsRecords []string
	if kskChanged {
		dsRecords = combinerDSHint(mpzd, zonename)
	}

	if nsChanged {
		lgCombiner.Info("combinerNotifyDelegationChange: sending ns-changed", "zone", zonename, "agent", senderID)
		sendDelegationStatusUpdate(tm, senderID, zonename, "ns-changed", nsRecords, nil)
	}
	if kskChanged {
		lgCombiner.Info("combinerNotifyDelegationChange: sending ksk-changed", "zone", zonename, "agent", senderID)
		sendDelegationStatusUpdate(tm, senderID, zonename, "ksk-changed", nil, dsRecords)
	}
}

// sendDelegationStatusUpdate sends a STATUS-UPDATE message to the agent
// via the DNSTransport fire-and-forget NOTIFY(CHUNK) mechanism.
func sendDelegationStatusUpdate(tm *MPTransportBridge, agentID, zonename, subtype string, nsRecords, dsRecords []string) {
	if tm == nil || tm.DNSTransport == nil {
		lgCombiner.Warn("sendDelegationStatusUpdate: no DNSTransport, cannot notify agent", "zone", zonename, "subtype", subtype)
		return
	}

	peer, exists := tm.PeerRegistry.Get(agentID)
	if !exists {
		lgCombiner.Warn("sendDelegationStatusUpdate: agent not in peer registry", "agent", agentID, "zone", zonename, "subtype", subtype)
		return
	}

	post := &core.StatusUpdatePost{
		Zone:      zonename,
		SubType:   subtype,
		NSRecords: nsRecords,
		DSRecords: dsRecords,
		Time:      time.Now(),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := tm.sendStatusUpdate(ctx, peer, post)
	switch {
	case err != nil && subtype == "combiner-start":
		// the agent is not up yet at a bring-up: nothing is lost (plan S10)
		lgCombiner.Warn("combiner-start not delivered; the agent hands every zone over at its own start", "agent", agentID, "err", err)
	case err != nil:
		lgCombiner.Error("sendDelegationStatusUpdate: failed to send", "zone", zonename, "subtype", subtype, "agent", agentID, "err", err)
	default:
		lgCombiner.Info("sendDelegationStatusUpdate: sent", "zone", zonename, "subtype", subtype, "agent", agentID)
	}
}

// keyOrder is the order guard's decision on the KEY replace a request carries
// from its sender (combinerProcessOperations). The publish instruction that
// comes with it takes the same decision, so that the guard is written once
// for the two and a confirmation covers both (combinerApplyPublishInstruction):
// judged twice, a second write that failed after the first had taken the
// KEY away kept the instruction, and the request was told as done
// (CodeRabbit at 604aecc0).
type keyOrder uint8

const (
	keyOrderNone    keyOrder = iota // the request has no KEY replace judged
	keyOrderTaken                   // the guard took it, and it was applied
	keyOrderRefused                 // stale, not saved in the guard, or not applied
)

// note is the decision on a replace of rrtype: a KEY replace refused stands
// over one taken.
func (o *keyOrder) note(rrtype uint16, d keyOrder) {
	if rrtype == dns.TypeKEY && d > *o {
		*o = d
	}
}

// combinerApplyPublishInstruction processes a PublishInstruction from an
// agent, under order, the decision on the KEY replace that came with it. An
// error is a part not made that the sender must ask for again: an
// instruction with no location (a KEY's drop, keyPurge) that did not take
// the KEY or the stored instruction back, or the guard of an instruction
// that came with no KEY replace, not saved.
func (mpzd *MPZoneData) combinerApplyPublishInstruction(req *CombinerSyncRequest, hdb *HsyncDB, order keyOrder) error {
	if req.Publish == nil {
		return nil
	}
	instr := req.Publish
	zone := req.Zone
	senderID := req.SenderID

	// An instruction older than the sender's last KEY is not applied, as the
	// replace that came with it was not: it would put an older KEY back, or
	// take the newer one away, and be kept in the newer one's place.
	// An instruction whose place in that order cannot be saved is not
	// applied either, as such a REPLACE is not (S16). With a KEY replace
	// the instruction takes the replace's decision; alone it is judged
	// here.
	switch order {
	case keyOrderRefused:
		lgCombiner.Warn("publish instruction not applied: the KEY replace it came with was not", "zone", zone, "sender", senderID, "distrib", req.DistributionID)
		return nil
	case keyOrderNone:
		stale, newest, _, gerr := staleCombinerReplace(req, zone, dns.TypeKEY)
		if gerr != nil {
			lgCombiner.Error("publish instruction refused: its order guard could not be saved", "zone", zone, "sender", senderID, "err", gerr)
			return gerr
		}
		if stale {
			lgCombiner.Warn("ignored a stale publish instruction: older than the KEY applied", "zone", zone, "sender", senderID,
				"this", req.Timestamp.UTC().Format(time.RFC3339Nano), "thisDistrib", req.DistributionID,
				"applied", newest.Time.UTC().Format(time.RFC3339Nano), "appliedDistrib", newest.DistID)
			return nil
		}
	}

	var storedInstr *StoredPublishInstruction
	if hdb != nil {
		storedInstr, _ = GetPublishInstruction(hdb, zone, senderID)
	}

	if len(instr.Locations) == 0 {
		// what is not taken back fails the request: a stored instruction
		// would publish the KEY again at a reapply. The retry is newer, so
		// the guard takes it, and it comes here again. retractAndPublish,
		// as a first try whose save failed has taken the KEY out of
		// memory only, and the retry then finds nothing to change: it
		// saves and publishes all the same, and only then answers ok
		var failed []error
		if err := mpzd.retractAndPublish(senderID, zone, dns.TypeKEY); err != nil {
			lgCombiner.Error("publish instruction: retracting the at-apex KEY failed", "zone", zone, "sender", senderID, "err", err)
			failed = append(failed, fmt.Errorf("retracting the at-apex KEY: %w", err))
		}
		// A signal name whose KEY is not taken back stays in the stored
		// instruction for the retry to find: deleted, the instruction
		// leaves the retry no name to retract, and the KEY served.
		// retractSignalKey, as its retry is the one that saves and
		// publishes what the first try took out of memory only.
		var owed []string
		if storedInstr != nil {
			for _, ns := range storedInstr.PublishedNS {
				if err := retractSignalKey(zone, ns, senderID); err != nil {
					lgCombiner.Error("publish instruction: retracting an at-ns KEY failed", "zone", zone, "sender", senderID, "ns", ns, "err", err)
					owed = append(owed, ns)
					failed = append(failed, fmt.Errorf("retracting the at-ns KEY under %s: %w", ns, err))
				}
			}
		}
		switch {
		case hdb == nil:
		case len(owed) > 0:
			// kept without the KEY: the resync that follows, a re-apply
			// and a start publish a stored instruction's KEY, and would
			// put it back under the names this drop did retract
			kept := storedInstr.ToPublishInstruction()
			kept.KEYRRs = nil
			if err := SavePublishInstruction(hdb, zone, senderID, kept, owed); err != nil {
				lgCombiner.Error("publish instruction: saving the at-ns KEYs still owed failed", "zone", zone, "sender", senderID, "owed", owed, "err", err)
				failed = append(failed, err)
			}
		default:
			if err := DeletePublishInstruction(hdb, zone, senderID); err != nil {
				lgCombiner.Error("publish instruction: deleting the stored instruction failed", "zone", zone, "sender", senderID, "err", err)
				failed = append(failed, err)
			}
		}
		if err := errors.Join(failed...); err != nil {
			return err
		}
		lgCombiner.Info("publish instruction retracted", "zone", zone, "sender", senderID)
		return nil
	}

	locSet := make(map[string]bool)
	for _, loc := range instr.Locations {
		locSet[loc] = true
	}

	if locSet["at-apex"] {
		var parsedRRs []dns.RR
		for _, rrStr := range instr.KEYRRs {
			rr, err := dns.NewRR(rrStr)
			if err != nil {
				lgCombiner.Warn("publish instruction: bad KEY RR", "zone", zone, "rr", rrStr, "err", err)
				continue
			}
			parsedRRs = append(parsedRRs, rr)
		}
		if _, _, _, err := mpzd.replaceAndPublish(senderID, zone, dns.TypeKEY, parsedRRs); err != nil {
			lgCombiner.Error("publish instruction: applying the at-apex KEY failed", "zone", zone, "sender", senderID, "err", err)
		}
	} else if storedInstr != nil && containsString(storedInstr.Locations, "at-apex") {
		if _, _, _, err := mpzd.replaceAndPublish(senderID, zone, dns.TypeKEY, nil); err != nil {
			lgCombiner.Error("publish instruction: retracting the at-apex KEY failed", "zone", zone, "sender", senderID, "err", err)
		}
	}

	var publishedNS []string
	if locSet["at-ns"] {
		currentNS := mpzd.signalNSTargets(senderID, zone)
		var prevPublished []string
		if storedInstr != nil {
			prevPublished = storedInstr.PublishedNS
		}
		curSet := stringSet(currentNS)

		for _, ns := range currentNS {
			publishSignalKeyToProvider(zone, ns, senderID, instr.KEYRRs)
		}
		for _, ns := range prevPublished {
			if !curSet[ns] {
				publishSignalKeyToProvider(zone, ns, senderID, nil)
			}
		}
		publishedNS = currentNS
		if len(currentNS) > 0 && (storedInstr == nil || !containsString(storedInstr.Locations, "at-ns")) {
			lg.Info("the zone's KEY at the _signal names published", "zone", zone, "ns", currentNS)
		}
	} else if storedInstr != nil && containsString(storedInstr.Locations, "at-ns") {
		for _, ns := range storedInstr.PublishedNS {
			publishSignalKeyToProvider(zone, ns, senderID, nil)
		}
	}

	if hdb != nil {
		if err := SavePublishInstruction(hdb, zone, senderID, instr, publishedNS); err != nil {
			lgCombiner.Error("failed to save publish instruction", "zone", zone, "sender", senderID, "err", err)
		}
	}

	lgCombiner.Info("publish instruction applied", "zone", zone, "sender", senderID, "locations", instr.Locations, "publishedNS", publishedNS)
	return nil
}

// combinerResyncSignalKeys is called when NS records change for an agent.
func (mpzd *MPZoneData) combinerResyncSignalKeys(senderID, zone string, hdb *HsyncDB) {
	if hdb == nil {
		return
	}
	storedInstr, err := GetPublishInstruction(hdb, zone, senderID)
	if err != nil || storedInstr == nil {
		return
	}
	if !containsString(storedInstr.Locations, "at-ns") {
		return
	}
	// A stored instruction is acted on only while the customer consents.
	if mpzd.lacksPubkeyConsent() {
		withdrawSignalKeys(storedInstr, hdb)
		return
	}

	currentNS := mpzd.signalNSTargets(senderID, zone)
	prevSet := stringSet(storedInstr.PublishedNS)
	curSet := stringSet(currentNS)

	changed := false
	for _, ns := range currentNS {
		if !prevSet[ns] {
			publishSignalKeyToProvider(zone, ns, senderID, storedInstr.KEYRRs)
			changed = true
		}
	}
	for _, ns := range storedInstr.PublishedNS {
		if !curSet[ns] {
			publishSignalKeyToProvider(zone, ns, senderID, nil)
			changed = true
		}
	}

	if changed {
		instr := storedInstr.ToPublishInstruction()
		if err := SavePublishInstruction(hdb, zone, senderID, instr, currentNS); err != nil {
			lgCombiner.Error("failed to update published NS after resync", "zone", zone, "sender", senderID, "err", err)
		}
		lgCombiner.Info("signal keys resynced after NS change", "zone", zone, "sender", senderID, "publishedNS", currentNS)
	}
}

// --- The customer's consent to a stored at-ns publication (tdns-mp #115) ---
//
// A publish instruction is stored, and acted on later: on an NS change
// (combinerResyncSignalKeys), when the combiner starts or re-applies
// (ApplyPendingSignalKeys, CombinerReapplyContributions), and when a
// provider zone refreshes (MPPreRefresh). The customer zone's own refresh
// asks too, when its HSYNCPARAM has changed (PostRefresh). The agent asks
// for at-ns only when the customer's HSYNCPARAM says pubkey and the zone has
// HSYNC3 (publishLocations), but a stored instruction can say at-ns for a
// zone that does not: an agent from before that rule sent it, or the
// customer has taken the flag or the HSYNC3 records away since. So every
// use of a stored instruction asks the zone first.

// lacksPubkeyConsent: the customer's zone is loaded and its HSYNCPARAM does
// not say pubkey, or it has no HSYNC3, so its signal names are tdns's
// use-hsyncparam's to publish (pubkeyHere). A zone that has not loaded yet
// says nothing either way, and its stored instructions are left as they are
// until it has.
func (mpzd *MPZoneData) lacksPubkeyConsent() bool {
	return mpzd.HasPublishedData() && !mpzd.pubkeyHere()
}

// contributionsLoaded: the zone has loaded, its persisted contributions are
// in memory, and a change to them is persisted from now on. The
// contributions are restored before the zone's first load
// (restoreContributions), so that alone does not say the zone has data: a
// retraction from a provider zone that has not loaded finds nothing to take
// out, and the zone's file then brings the signal name back. Until the zone
// has loaded, its names wait for its startup re-apply (ApplyPendingSignalKeys).
func (mpzd *MPZoneData) contributionsLoaded() bool {
	if !mpzd.HasPublishedData() {
		return false
	}
	mpzd.Lock()
	defer mpzd.Unlock()
	return mpzd.MP != nil && mpzd.MP.PersistContributions != nil
}

// withdrawSignalKeys makes a stored instruction apex-only, for a zone that
// lacks the customer's consent: the signal names it published are retracted,
// and at-ns is taken out of the stored Locations so that nothing acts on it
// later. The KEY and the other locations stay as they are. Should the
// customer say pubkey again, the agent's next instruction asks for at-ns
// again.
//
// A name in a provider zone whose contributions are not loaded yet cannot be
// retracted now: the retraction would find nothing there, and the zone's
// first load would put the persisted KEY back. Such a name stays in the
// stored instruction, and at-ns with it, until that zone's startup re-apply
// retracts it (ApplyPendingSignalKeys).
//
// So does a name whose retraction failed: the provider zone may still serve
// its KEY, and an instruction that no longer named it would leave nothing to
// try again. The next use of the instruction does.
func withdrawSignalKeys(stored *StoredPublishInstruction, hdb *HsyncDB) {
	if !containsString(stored.Locations, "at-ns") {
		return
	}
	var retracted, waiting, failed []string
	for _, ns := range stored.PublishedNS {
		if pz := findProviderZoneForOwner(Sig0KeyOwnerName(stored.Zone, ns)); pz != "" {
			if z, ok := Zones.Get(pz); ok && !z.contributionsLoaded() {
				waiting = append(waiting, ns)
				continue
			}
		}
		if err := retractSignalKey(stored.Zone, ns, stored.SenderID); err != nil {
			lgCombiner.Error("failed to retract a _signal KEY; it stays in the stored instruction and is tried again",
				"zone", stored.Zone, "sender", stored.SenderID, "ns", ns, "err", err)
			failed = append(failed, ns)
			continue
		}
		retracted = append(retracted, ns)
	}
	kept := append(append([]string(nil), waiting...), failed...)
	if len(kept) > 0 && len(retracted) == 0 {
		if len(waiting) > 0 {
			lgCombiner.Info("at-ns publication to be withdrawn when the provider zone has loaded: the zone's HSYNCPARAM does not say pubkey, or it has no HSYNC3",
				"zone", stored.Zone, "sender", stored.SenderID, "waiting", waiting)
		}
		return
	}
	instr := stored.ToPublishInstruction()
	if len(kept) == 0 {
		var locs []string
		for _, loc := range stored.Locations {
			if loc != "at-ns" {
				locs = append(locs, loc)
			}
		}
		instr.Locations = locs
	}
	if err := SavePublishInstruction(hdb, stored.Zone, stored.SenderID, instr, kept); err != nil {
		lgCombiner.Error("failed to save the publish instruction after withdrawing at-ns", "zone", stored.Zone, "sender", stored.SenderID, "err", err)
	}
	lgCombiner.Info("at-ns publication withdrawn: the zone's HSYNCPARAM does not say pubkey, or it has no HSYNC3",
		"zone", stored.Zone, "sender", stored.SenderID, "retracted", retracted, "waiting", waiting, "failed", failed, "locations", instr.Locations)
}

// retractSignalKey takes a sender's _signal KEY for childZone out of the
// provider zone that holds nsTarget, and says whether that worked: the
// contribution is gone and the zone is published without it. With no provider
// zone for the name there was nothing published and nothing to do.
//
// The publish is asked for whether or not the contribution changed. A
// retraction whose publish failed is tried again, and by then the
// contribution is already gone and the publish is all that is owed: the
// combine has kept the cleanup it could not make.
func retractSignalKey(childZone, nsTarget, senderID string) error {
	ownerName := Sig0KeyOwnerName(childZone, nsTarget)
	providerZone := findProviderZoneForOwner(ownerName)
	if providerZone == "" {
		return nil
	}
	mpzd, ok := Zones.Get(providerZone)
	if !ok {
		return fmt.Errorf("provider zone %s is not loaded", providerZone)
	}
	if err := mpzd.retractAndPublish(senderID, ownerName, dns.TypeKEY); err != nil {
		return fmt.Errorf("provider zone %s: retracting %s: %w", providerZone, ownerName, err)
	}
	return nil
}

// retractAndPublish takes senderID's contribution of rrtype at owner out of
// the zone, and says whether that worked: the contribution is gone, saved
// so, and the zone is published without it.
//
// A retraction whose save failed is tried again with the contribution
// already gone from memory, and the replace then saves nothing. The saved
// contributions are what a restart loads, so the retry saves them all the
// same: otherwise the retraction would be booked as done while the saved
// record comes back at the next start, with nothing left to take it out.
// The publish is asked for whether or not the contribution changed: the
// combine has kept the cleanup the first try could not make.
func (mpzd *MPZoneData) retractAndPublish(senderID, owner string, rrtype uint16) error {
	_, _, changed, err := mpzd.ReplaceCombinerDataByRRtype(senderID, owner, rrtype, nil)
	if err != nil {
		return err
	}
	if !changed {
		if err := mpzd.persistContributionsOf(senderID); err != nil {
			return fmt.Errorf("saving the contributions: %w", err)
		}
	}
	if _, err := mpzd.CombineWithLocalChanges(); err != nil {
		return fmt.Errorf("publishing the zone: %w", err)
	}
	return nil
}

// persistContributionsOf saves one sender's contributions to the snapshot a
// restart loads, as they are held now. With no snapshot to save to there is
// nothing to do.
func (mpzd *MPZoneData) persistContributionsOf(senderID string) error {
	mpzd.Lock()
	defer mpzd.Unlock()
	if mpzd.MP == nil || mpzd.MP.PersistContributions == nil {
		return nil
	}
	return mpzd.MP.PersistContributions(mpzd.ZoneName, senderID, mpzd.MP.AgentContributions[senderID])
}

// withdrawSignalKeysWithoutConsent is the startup's question about one
// stored instruction: does its zone lack the customer's consent? If it does,
// the instruction is made apex-only, and the caller applies nothing from it.
func (mpzd *MPZoneData) withdrawSignalKeysWithoutConsent(senderID, zone string, hdb *HsyncDB) bool {
	if hdb == nil || !mpzd.lacksPubkeyConsent() {
		return false
	}
	stored, err := GetPublishInstruction(hdb, zone, senderID)
	if err != nil {
		lgCombiner.Error("failed to read the stored publish instruction", "zone", zone, "sender", senderID, "err", err)
		return true
	}
	if stored != nil {
		withdrawSignalKeys(stored, hdb)
	}
	return true
}

// withdrawAllSignalKeysWithoutConsent goes through every stored instruction
// and withdraws the at-ns publication of each zone that is loaded and does
// not say pubkey (withdrawSignalKeys). A re-apply and a refresh of a provider
// zone do this before they put the held _signal KEYs into the zone, so that
// neither brings back a name the customer no longer consents to.
//
// It returns the zones it found without consent. A retraction that failed
// keeps its name in the instruction for the next use to try again, so a
// caller that then reads the instructions to put signal names back skips
// these zones (the re-apply's step 2). A refresh puts back only the held
// contributions, which the retraction has already left.
func withdrawAllSignalKeysWithoutConsent(hdb *HsyncDB) (map[string]bool, error) {
	allInstr, err := LoadAllPublishInstructions(hdb)
	if err != nil {
		return nil, err
	}
	withoutConsent := map[string]bool{}
	for childZone, senders := range allInstr {
		child, ok := Zones.Get(childZone)
		if !ok || !child.lacksPubkeyConsent() {
			continue
		}
		withoutConsent[childZone] = true
		for _, stored := range senders {
			withdrawSignalKeys(stored, hdb)
		}
	}
	return withoutConsent, nil
}

// withdrawZoneSignalKeysWithoutConsent is a customer zone's own question,
// asked when a refresh has changed its HSYNCPARAM (PostRefresh): if the zone
// no longer says pubkey, the at-ns publication of each of its stored
// instructions is withdrawn (withdrawSignalKeys). Without it a customer that
// took pubkey away kept its signal names served until something else used
// the instruction: an NS change, a refresh of the provider zone, a restart.
func (mpzd *MPZoneData) withdrawZoneSignalKeysWithoutConsent(hdb *HsyncDB) error {
	if hdb == nil || !mpzd.lacksPubkeyConsent() {
		return nil
	}
	allInstr, err := LoadAllPublishInstructions(hdb)
	if err != nil {
		return err
	}
	for _, stored := range allInstr[mpzd.ZoneName] {
		withdrawSignalKeys(stored, hdb)
	}
	return nil
}

// publishSignalKeyToProvider directly applies a _signal KEY record to the
// provider zone that contains the NS target.
func publishSignalKeyToProvider(childZone, nsTarget, senderID string, keyRRs []string) {
	ownerName := Sig0KeyOwnerName(childZone, nsTarget)

	providerZone := findProviderZoneForOwner(ownerName)
	if providerZone == "" {
		lgCombiner.Debug("no provider zone found for _signal owner", "owner", ownerName, "childZone", childZone, "ns", nsTarget)
		return
	}
	mpzd, ok := Zones.Get(providerZone)
	if !ok {
		lgCombiner.Warn("provider zone not loaded", "zone", providerZone, "owner", ownerName)
		return
	}

	var parsedRRs []dns.RR
	for _, rrStr := range keyRRs {
		rr, err := dns.NewRR(rrStr)
		if err != nil {
			lgCombiner.Warn("publishSignalKeyToProvider: bad KEY RR", "rr", rrStr, "err", err)
			continue
		}
		rr.Header().Name = ownerName
		parsedRRs = append(parsedRRs, rr)
	}

	_, _, changed, err := mpzd.ReplaceCombinerDataByRRtype(senderID, ownerName, dns.TypeKEY, parsedRRs)
	if err != nil {
		lgCombiner.Error("failed to apply _signal KEY to provider zone", "zone", providerZone, "owner", ownerName, "err", err)
		return
	}
	if changed {
		if _, err := mpzd.CombineWithLocalChanges(); err != nil {
			lgCombiner.Error("publishing the combiner state failed for provider zone", "zone", providerZone, "err", err)
		}
	}
	lgCombiner.Info("_signal KEY applied to provider zone", "zone", providerZone, "owner", ownerName, "keys", len(parsedRRs), "changed", changed)
}

// findProviderZoneForOwner finds the most specific configured provider zone
// that contains the given owner name.
func findProviderZoneForOwner(ownerName string) string {
	zd := tdns.FindZone(dns.Fqdn(ownerName))
	if zd == nil {
		return ""
	}
	if GetProviderZoneRRtypes(zd.ZoneName) == nil {
		return ""
	}
	return zd.ZoneName
}

// signalNSTargets: the nameservers this combiner publishes a _signal KEY
// under for a zone (the at-ns location, RFC 9615's
// _sig0key.<zone>._signal.<ns>). The parent asks at every NS in the child's
// delegation (tdns, atNsFindings), and a customer commonly lists its
// providers' nameservers in its own zone file, so the agent's own NS
// contributions alone are not the set. It is the zone's apex NS RRset as the
// combiner serves it, the owner's records and every contribution, narrowed
// to the names this provider has a provider zone for: a name under another
// provider's zone is theirs to publish under, and one under no configured
// zone has nowhere to go (publishSignalKeyToProvider would drop it). The
// owner's names first, then the sender's contributions, each once.
func (mpzd *MPZoneData) signalNSTargets(senderID, zone string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		name = dns.Fqdn(name)
		if seen[name] {
			return
		}
		seen[name] = true
		if findProviderZoneForOwner(Sig0KeyOwnerName(zone, name)) != "" {
			out = append(out, name)
		}
	}
	if apex, err := mpzd.GetOwner(mpzd.ZoneName); err == nil && apex != nil {
		for _, rr := range apex.RRtypes.GetOnlyRRSet(dns.TypeNS).RRs {
			if ns, ok := rr.(*dns.NS); ok {
				add(ns.Ns)
			}
		}
	}
	for _, name := range mpzd.getAgentNSTargets(senderID, zone) {
		add(name)
	}
	return out
}

// getAgentNSTargets returns the NS target names from an agent's contributions for a zone.
func (mpzd *MPZoneData) getAgentNSTargets(senderID, zone string) []string {
	agentData, ok := mpzd.MP.AgentContributions[senderID]
	if !ok {
		return nil
	}
	nsRRset, ok := agentData[zone][dns.TypeNS]
	if !ok {
		return nil
	}
	var targets []string
	for _, rr := range nsRRset.RRs {
		if ns, ok := rr.(*dns.NS); ok {
			targets = append(targets, dns.Fqdn(ns.Ns))
		}
	}
	return targets
}

// --- Startup re-apply of stored publish instructions for provider zones ---

// signalKeyEntry represents a _signal KEY that should be published in a provider zone.
type signalKeyEntry struct {
	ChildZone string
	OwnerName string
	SenderID  string
	KEYRRs    []string
}

// pendingSignalKeyMap holds signal keys grouped by provider zone.
type pendingSignalKeyMap struct {
	mu      sync.Mutex
	built   bool
	entries map[string][]signalKeyEntry
}

var pendingSignalKeys = &pendingSignalKeyMap{}

// buildPendingSignalKeys is called by the first provider zone's OnFirstLoad.
func buildPendingSignalKeys(hdb *HsyncDB) {
	if hdb == nil {
		lgCombiner.Warn("buildPendingSignalKeys: hdb is nil, skipping")
		pendingSignalKeys.entries = make(map[string][]signalKeyEntry)
		return
	}
	allInstr, err := LoadAllPublishInstructions(hdb)
	if err != nil {
		lgCombiner.Error("failed to load publish instructions for startup re-apply", "err", err)
		pendingSignalKeys.entries = make(map[string][]signalKeyEntry)
		return
	}

	entries := make(map[string][]signalKeyEntry)
	for zone, senders := range allInstr {
		for senderID, stored := range senders {
			if !containsString(stored.Locations, "at-ns") || len(stored.KEYRRs) == 0 {
				continue
			}
			for _, ns := range stored.PublishedNS {
				ownerName := Sig0KeyOwnerName(zone, ns)
				providerZone := findProviderZoneForOwner(ownerName)
				if providerZone == "" {
					lgCombiner.Debug("startup re-apply: no provider zone for NS target", "ns", ns, "childZone", zone)
					continue
				}
				entries[providerZone] = append(entries[providerZone], signalKeyEntry{
					ChildZone: zone,
					OwnerName: ownerName,
					SenderID:  senderID,
					KEYRRs:    stored.KEYRRs,
				})
			}
		}
	}
	pendingSignalKeys.entries = entries
	lgCombiner.Info("built pending signal key map", "providerZones", len(entries))
}

// ApplyPendingSignalKeys is called by each provider zone's OnFirstLoad. It
// puts the _signal KEYs of the stored instructions into the zone's
// contributions and publishes the zone with them.
//
// The publish does not depend on a contribution having changed. At a start
// none has: the zone's first load has just read the same KEYs from the
// persisted contributions, while the zone itself came back from its source
// without them. The combiner's writes reach neither the zone's file nor its
// upstream, so until the publish was made unconditional the names were held
// and not served (tdns-mp #171).
//
// A customer zone that has not loaded yet says nothing of its consent, and
// its names are served as its instruction has them, as they were before the
// restart. That zone's own first load asks again and retracts them if the
// flag is gone (RegisterCombinerOnFirstLoad).
func (mpzd *MPZoneData) ApplyPendingSignalKeys(hdb *HsyncDB) {
	pendingSignalKeys.mu.Lock()
	if !pendingSignalKeys.built {
		buildPendingSignalKeys(hdb)
		pendingSignalKeys.built = true
	}
	myEntries := pendingSignalKeys.entries[mpzd.ZoneName]
	delete(pendingSignalKeys.entries, mpzd.ZoneName)
	pendingSignalKeys.mu.Unlock()

	mpzd.serveDsbootNamesAtFirstLoad()

	if len(myEntries) == 0 {
		return
	}

	for _, entry := range myEntries {
		// Asked here and not when the map was built: the customer's zone may
		// have loaded since. Without its consent the stored names are
		// retracted, this zone's among them, and nothing is applied.
		if child, ok := Zones.Get(entry.ChildZone); ok && child.withdrawSignalKeysWithoutConsent(entry.SenderID, entry.ChildZone, hdb) {
			continue
		}
		var parsedRRs []dns.RR
		for _, rrStr := range entry.KEYRRs {
			rr, err := dns.NewRR(rrStr)
			if err != nil {
				continue
			}
			rr.Header().Name = entry.OwnerName
			parsedRRs = append(parsedRRs, rr)
		}
		_, _, changed, err := mpzd.ReplaceCombinerDataByRRtype(entry.SenderID, entry.OwnerName, dns.TypeKEY, parsedRRs)
		if err != nil {
			lgCombiner.Error("startup re-apply: failed to apply _signal KEY", "zone", mpzd.ZoneName, "owner", entry.OwnerName, "err", err)
			continue
		}
		if changed {
			lgCombiner.Info("startup re-apply: _signal KEY applied", "zone", mpzd.ZoneName, "owner", entry.OwnerName, "sender", entry.SenderID)
		}
	}
	// One publish for the whole re-apply, after the loop: a name whose zone
	// lacks consent has been retracted by then and is not put back here. The
	// combine leaves an RRset alone that already reads as the contributions
	// have it, so a zone that has the names publishes nothing. It leaves out
	// the _dsboot names the zone holds: the message loop publishes them after
	// the syncs posted above (serveDsbootNamesAtFirstLoad).
	if _, err := mpzd.CombineWithLocalChanges(); err != nil {
		lgCombiner.Error("startup re-apply: publishing the combiner state failed", "zone", mpzd.ZoneName, "err", err)
	}
}

// findExistingContribution checks whether any sender OTHER than excludeSender
// already has a contribution for the given zone/rrtype.
func (mpzd *MPZoneData) findExistingContribution(owner string, rrtype uint16, excludeSender string) (string, []dns.RR) {
	if mpzd.MP == nil {
		return "", nil
	}
	for senderID, zones := range mpzd.MP.AgentContributions {
		if senderID == excludeSender {
			continue
		}
		if owners, ok := zones[owner]; ok {
			if rrset, ok := owners[rrtype]; ok && len(rrset.RRs) > 0 {
				return senderID, rrset.RRs
			}
		}
	}
	return "", nil
}

// sameRRData returns true if two RR slices contain the same records (order-independent).
func sameRRData(a, b []dns.RR) bool {
	if len(a) != len(b) {
		return false
	}
	for _, ra := range a {
		found := false
		for _, rb := range b {
			if dns.IsDuplicate(ra, rb) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func containsString(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}

func stringSet(slice []string) map[string]bool {
	m := make(map[string]bool, len(slice))
	for _, s := range slice {
		m[s] = true
	}
	return m
}

// combinerProcessOperations handles explicit Operations (add, delete, replace)
// at the combiner level.
func (mpzd *MPZoneData) combinerProcessOperations(req *CombinerSyncRequest, zonename string, protectedNamespaces []string, localAgents map[string]bool, policy *editPolicy) *CombinerSyncResponse {
	resp := &CombinerSyncResponse{
		DistributionID: req.DistributionID,
		Zone:           req.Zone,
		Timestamp:      time.Now(),
	}

	var appliedRecords []string
	var removedRecords []string
	var rejectedItems []RejectedItem
	var ignoredRecords []string
	dataChanged := false
	var order keyOrder // the guard's decision on a KEY replace

	isProvider := req.ZoneClass == "provider"
	allowedRRtypes := AllowedLocalRRtypes
	if isProvider {
		if pzt := GetProviderZoneRRtypes(req.Zone); pzt != nil {
			allowedRRtypes = pzt
		} else {
			resp.Status = "error"
			resp.Message = fmt.Sprintf("zone %q is not configured as a provider zone", req.Zone)
			return resp
		}
	}

	for _, op := range req.Operations {
		rrtype, ok := dns.StringToType[op.RRtype]
		if !ok {
			rejectedItems = append(rejectedItems, RejectedItem{
				Record: fmt.Sprintf("(operation %s on %s)", op.Operation, op.RRtype),
				Reason: fmt.Sprintf("unknown RR type: %s", op.RRtype),
			})
			continue
		}
		if !allowedRRtypes[rrtype] {
			rejectedItems = append(rejectedItems, RejectedItem{
				Record: fmt.Sprintf("(operation %s on %s)", op.Operation, op.RRtype),
				Reason: fmt.Sprintf("RRtype %s not allowed for combiner updates", op.RRtype),
			})
			continue
		}

		// DNSKEY policy: only signers may contribute DNSKEYs.
		// This is an editing policy — only enforce when we would apply.
		// Non-signer combiners persist DNSKEYs without this check. Only
		// what an origin adds is judged: its removal of its own keys is
		// not (S10).
		if rrtype == dns.TypeDNSKEY && !isProvider && !req.Removal && policy.canApply(rrtype) && (op.Operation == "add" || (op.Operation == "replace" && len(op.Records) > 0)) {
			reject, reason := mpzd.checkDNSKEYPolicy(req.SenderID)
			if reject {
				for _, rec := range op.Records {
					rejectedItems = append(rejectedItems, RejectedItem{
						Record: rec,
						Reason: reason,
					})
				}
				continue
			}
		}

		var parsedRRs []dns.RR
		parseOk := true
		for _, rrStr := range op.Records {
			rr, err := dns.NewRR(rrStr)
			if err != nil {
				rejectedItems = append(rejectedItems, RejectedItem{
					Record: rrStr,
					Reason: fmt.Sprintf("parse error: %v", err),
				})
				parseOk = false
				continue
			}
			if isProvider {
				if !dns.IsSubDomain(zonename, rr.Header().Name) {
					rejectedItems = append(rejectedItems, RejectedItem{
						Record: rrStr,
						Reason: fmt.Sprintf("owner %q is not within zone %q", rr.Header().Name, zonename),
					})
					parseOk = false
					continue
				}
			} else if !sameName(rr.Header().Name, zonename) {
				rejectedItems = append(rejectedItems, RejectedItem{
					Record: rrStr,
					Reason: fmt.Sprintf("owner %q is not at zone apex %q", rr.Header().Name, zonename),
				})
				parseOk = false
				continue
			}
			if rr.Header().Ttl > 604800 {
				rejectedItems = append(rejectedItems, RejectedItem{
					Record: rrStr,
					Reason: fmt.Sprintf("TTL %d exceeds maximum (604800)", rr.Header().Ttl),
				})
				parseOk = false
				continue
			}
			if reason := checkContentPolicy(rr, protectedNamespaces); reason != "" {
				rejectedItems = append(rejectedItems, RejectedItem{
					Record: rrStr,
					Reason: reason,
				})
				parseOk = false
				continue
			}
			mpzd.warnNSTargetUnresolvable(rr)
			parsedRRs = append(parsedRRs, rr)
		}

		switch op.Operation {
		case "replace":
			if !parseOk && len(parsedRRs) == 0 && len(op.Records) > 0 {
				continue
			}
			// The agent's guard, on the combiner's side of the same queue:
			// the agent forwards a peer's REPLACEs to its combiner in the
			// order it applied them, and the queue can still deliver an
			// older one after a newer one. The newest origin wins here too.
			// A REPLACE that is not applied below gives its place back
			// (unclaim), at each of the exits that refuse it.
			stale, newest, unclaim, gerr := staleCombinerReplace(req, zonename, rrtype)
			if gerr != nil {
				// refused as a failed REPLACE is, so that the sender
				// sends it again
				order.note(rrtype, keyOrderRefused)
				lgCombiner.Error("REPLACE refused: its order guard could not be saved", "zone", zonename, "sender", req.SenderID, "rrtype", op.RRtype, "err", gerr)
				rejectedItems = append(rejectedItems, RejectedItem{
					Record: fmt.Sprintf("(replace %s)", op.RRtype),
					Reason: fmt.Sprintf("replace failed: %v", gerr),
				})
				continue
			}
			if stale {
				order.note(rrtype, keyOrderRefused)
				lgCombiner.Warn("ignored a stale REPLACE: older than the one applied",
					"zone", zonename, "sender", req.SenderID, "rrtype", op.RRtype,
					"this", req.Timestamp.UTC().Format(time.RFC3339Nano), "thisDistrib", req.DistributionID,
					"applied", newest.Time.UTC().Format(time.RFC3339Nano), "appliedDistrib", newest.DistID)
				// A KEY's drop skipped so has dropped nothing: it is refused,
				// not told as done, and the agent asks again, later than the
				// KEY that overtook it (keyPurge, plan S17a)
				if req.Removal && rrtype == dns.TypeKEY {
					rejectedItems = append(rejectedItems, RejectedItem{
						Record: fmt.Sprintf("(replace %s)", op.RRtype),
						Reason: "the drop is older than the KEY applied here: not made",
					})
				}
				continue
			}

			if (rrtype == dns.TypeKEY || rrtype == dns.TypeCDS) && len(parsedRRs) > 0 && !req.Removal {
				senderIsLocal := localAgents[req.SenderID]
				if existingSender, existingRRs := mpzd.findExistingContribution(zonename, rrtype, req.SenderID); existingSender != "" {
					existingIsLocal := localAgents[existingSender]
					if sameRRData(existingRRs, parsedRRs) {
						if existingIsLocal && !senderIsLocal {
							lgCombiner.Debug("dedup: local contribution exists, remote is no-op",
								"rrtype", op.RRtype, "zone", zonename, "local", existingSender, "remote", req.SenderID)
							// the sender's REPLACE leaves it none of its own:
							// a record it held before does not stay published
							// beside the local one (tdns-mp #211, S14's fleet)
							// one lock over the removal and its undoing: a
							// newer REPLACE of the sender's is not undone
							mpzd.Lock()
							prior := slices.Clone(mpzd.MP.AgentContributions[req.SenderID][zonename][rrtype].RRs)
							_, gone, dropped, derr := mpzd.replaceCombinerDataByRRtypeLocked(req.SenderID, zonename, rrtype, nil)
							if derr != nil && len(prior) > 0 {
								// its records go back, as the store still
								// holds them, for the retry to remove again
								mpzd.replaceCombinerDataByRRtypeLocked(req.SenderID, zonename, rrtype, prior)
							}
							mpzd.Unlock()
							if derr != nil {
								// refused as a failed REPLACE is, so that
								// the sender sends it again
								unclaim()
								order.note(rrtype, keyOrderRefused)
								lgCombiner.Error("removing the sender's own contribution failed", "zone", zonename, "sender", req.SenderID, "rrtype", op.RRtype, "err", derr)
								rejectedItems = append(rejectedItems, RejectedItem{
									Record: fmt.Sprintf("(replace %s)", op.RRtype),
									Reason: fmt.Sprintf("replace failed: %v", derr),
								})
								continue
							}
							if dropped {
								// told to the sender whether or not this
								// combiner serves the type, as the records
								// are reported applied
								removedRecords = append(removedRecords, gone...)
								if policy.canApply(rrtype) {
									dataChanged = true
								}
							}
							for _, rr := range parsedRRs {
								appliedRecords = append(appliedRecords, rr.String())
							}
							order.note(rrtype, keyOrderTaken)
							continue
						}
						if !existingIsLocal && senderIsLocal {
							lgCombiner.Info("dedup: re-attributing contribution from remote to local",
								"rrtype", op.RRtype, "zone", zonename, "from", existingSender, "to", req.SenderID)
							mpzd.ReplaceCombinerDataByRRtype(existingSender, zonename, rrtype, nil)
						}
					}
				}
			}

			// One CSYNC per zone: the newest among those the agents have
			// contributed (combiner_utils.go). An older one that arrives
			// late is refused, and the sender is told why; a newer one
			// takes the place of those held for other senders.
			var supersededCsyncs []string
			if rrtype == dns.TypeCSYNC && len(parsedRRs) > 0 {
				reason, drop := mpzd.csyncVerdict(req.SenderID, zonename, parsedRRs)
				if reason != "" {
					unclaim()
					for _, rr := range parsedRRs {
						rejectedItems = append(rejectedItems, RejectedItem{Record: rr.String(), Reason: reason})
					}
					continue
				}
				supersededCsyncs = drop
			}

			applied, removed, changed, err := mpzd.ReplaceCombinerDataByRRtype(req.SenderID, zonename, rrtype, parsedRRs)
			if err != nil {
				unclaim()
				order.note(rrtype, keyOrderRefused)
				lgCombiner.Error("REPLACE operation failed", "err", err)
				rejectedItems = append(rejectedItems, RejectedItem{
					Record: fmt.Sprintf("(replace %s)", op.RRtype),
					Reason: fmt.Sprintf("replace failed: %v", err),
				})
				continue
			}
			order.note(rrtype, keyOrderTaken)
			for _, older := range supersededCsyncs {
				_, gone, dropped, derr := mpzd.ReplaceCombinerDataByRRtype(older, zonename, rrtype, nil)
				if derr != nil {
					lgCombiner.Error("removing a superseded CSYNC failed", "zone", zonename, "sender", older, "err", derr)
					continue
				}
				if dropped {
					lgCombiner.Info("removed a CSYNC that a newer one supersedes", "zone", zonename, "sender", older, "by", req.SenderID, "records", gone)
					removed = append(removed, gone...)
					changed = true
				}
			}
			if policy.canApply(rrtype) {
				if len(applied) > 0 {
					appliedRecords = append(appliedRecords, applied...)
				} else if len(parsedRRs) > 0 {
					if stored, ok := mpzd.MP.AgentContributions[req.SenderID][zonename][rrtype]; ok {
						for _, rr := range stored.RRs {
							appliedRecords = append(appliedRecords, rr.String())
						}
					}
				}
				removedRecords = append(removedRecords, removed...)
				if changed {
					dataChanged = true
				}
			} else {
				// Persisted but not applied — route to ignored
				if len(applied) > 0 {
					ignoredRecords = append(ignoredRecords, applied...)
				} else if len(parsedRRs) > 0 {
					for _, rr := range parsedRRs {
						ignoredRecords = append(ignoredRecords, rr.String())
					}
				}
			}

		case "add":
			addRecords := make(map[string][]string)
			for _, rr := range parsedRRs {
				addRecords[zonename] = append(addRecords[zonename], rr.String())
			}
			if len(addRecords) > 0 {
				addChanged, err := mpzd.AddCombinerDataNG(req.SenderID, addRecords)
				if err != nil {
					lgCombiner.Error("ADD operation failed", "err", err)
					rejectedItems = append(rejectedItems, RejectedItem{
						Record: fmt.Sprintf("(add %s)", op.RRtype),
						Reason: fmt.Sprintf("add failed: %v", err),
					})
					continue
				}
				if policy.canApply(rrtype) {
					if addChanged {
						dataChanged = true
					}
					for _, rrs := range addRecords {
						appliedRecords = append(appliedRecords, rrs...)
					}
				} else {
					for _, rrs := range addRecords {
						ignoredRecords = append(ignoredRecords, rrs...)
					}
				}
			}

		case "delete":
			delRecords := make(map[string][]string)
			for _, rr := range parsedRRs {
				delRecords[zonename] = append(delRecords[zonename], rr.String())
			}
			if len(delRecords) > 0 {
				removed, err := mpzd.RemoveCombinerDataNG(req.SenderID, delRecords)
				if err != nil {
					lgCombiner.Error("DELETE operation failed", "err", err)
					rejectedItems = append(rejectedItems, RejectedItem{
						Record: fmt.Sprintf("(delete %s)", op.RRtype),
						Reason: fmt.Sprintf("delete failed: %v", err),
					})
					continue
				}
				if policy.canApply(rrtype) {
					if len(removed) > 0 {
						dataChanged = true
					}
					removedRecords = append(removedRecords, removed...)
				} else {
					// Deletion from persistence store — track as ignored
					ignoredRecords = append(ignoredRecords, removed...)
				}
			}

		default:
			rejectedItems = append(rejectedItems, RejectedItem{
				Record: fmt.Sprintf("(operation %s on %s)", op.Operation, op.RRtype),
				Reason: fmt.Sprintf("unknown operation: %s", op.Operation),
			})
		}
	}

	resp.AppliedRecords = appliedRecords
	resp.RemovedRecords = removedRecords
	resp.RejectedItems = rejectedItems
	resp.IgnoredRecords = ignoredRecords
	resp.keyOrder = order

	totalActions := len(appliedRecords) + len(removedRecords)
	totalIgnored := len(ignoredRecords)
	if len(rejectedItems) == 0 && totalIgnored == 0 {
		resp.Status = "ok"
		resp.Message = fmt.Sprintf("applied %d added %d removed for zone %q (via operations)",
			len(appliedRecords), len(removedRecords), req.Zone)
	} else if totalActions == 0 && totalIgnored > 0 && len(rejectedItems) == 0 {
		resp.Status = "ignored"
		resp.Message = fmt.Sprintf("persisted %d records for zone %q (not applied: edit policy)", totalIgnored, req.Zone)
	} else if totalActions > 0 && totalIgnored > 0 {
		resp.Status = "partial"
		resp.Message = fmt.Sprintf("applied %d removed %d ignored %d for zone %q (via operations)",
			len(appliedRecords), len(removedRecords), totalIgnored, req.Zone)
	} else if totalActions > 0 && len(rejectedItems) > 0 {
		resp.Status = "partial"
		resp.Message = fmt.Sprintf("applied %d added %d removed %d rejected for zone %q (via operations)",
			len(appliedRecords), len(removedRecords), len(rejectedItems), req.Zone)
	} else {
		resp.Status = "error"
		resp.Message = fmt.Sprintf("all operations rejected for zone %q", req.Zone)
	}

	opTypes := make(map[string]int)
	for _, op := range req.Operations {
		opTypes[strings.ToUpper(op.Operation)]++
	}
	var opSummary []string
	for opType, count := range opTypes {
		opSummary = append(opSummary, fmt.Sprintf("%s:%d", opType, count))
	}
	lgCombiner.Info("operations processed", "ops", strings.Join(opSummary, ","), "status", resp.Status, "message", resp.Message)
	for _, ri := range rejectedItems {
		lgCombiner.Warn("operation rejected", "zone", req.Zone, "sender", req.SenderID, "record", ri.Record, "reason", ri.Reason)
	}

	resp.DataChanged = dataChanged
	// One publish for the whole update, however many operations it carried:
	// the contribution functions above changed only the combiner's state.
	if dataChanged {
		if _, err := mpzd.CombineWithLocalChanges(); err != nil {
			// Persisted, not served: say so, rather than acknowledge an edit
			// the zone does not carry.
			lgCombiner.Error("publishing the combiner state failed", "zone", req.Zone, "err", err)
			resp.Status = "partial"
			resp.Message = fmt.Sprintf("%s; publishing the combined zone failed: %v", resp.Message, err)
		}
	}

	return resp
}

// IsNoOpOperations checks whether explicit Operations would cause any actual change.
func (mpzd *MPZoneData) IsNoOpOperations(senderID string, ops []core.RROperation) bool {
	zonename := mpzd.ZoneName
	for _, op := range ops {
		rrtype, ok := dns.StringToType[op.RRtype]
		if !ok {
			return false
		}

		switch op.Operation {
		case "replace":
			var existingRRs []dns.RR
			if mpzd.MP.AgentContributions != nil {
				if agentData, ok := mpzd.MP.AgentContributions[senderID]; ok {
					if ownerMap, ok := agentData[zonename]; ok {
						if rrset, ok := ownerMap[rrtype]; ok {
							existingRRs = rrset.RRs
						}
					}
				}
			}

			var newRRs []dns.RR
			for _, rrStr := range op.Records {
				rr, err := dns.NewRR(rrStr)
				if err != nil {
					return false
				}
				newRRs = append(newRRs, rr)
			}

			if len(existingRRs) == 0 && len(newRRs) == 0 {
				continue
			}
			if len(existingRRs) != len(newRRs) {
				return false
			}
			for _, oldRR := range existingRRs {
				found := false
				for _, newRR := range newRRs {
					if dns.IsDuplicate(oldRR, newRR) {
						found = true
						break
					}
				}
				if !found {
					return false
				}
			}

		case "add":
			for _, rrStr := range op.Records {
				rr, err := dns.NewRR(rrStr)
				if err != nil {
					return false
				}
				if !mpzd.rrExistsInZone(zonename, rrtype, rr) {
					return false
				}
			}

		case "delete":
			for _, rrStr := range op.Records {
				rr, err := dns.NewRR(rrStr)
				if err != nil {
					return false
				}
				delRR := dns.Copy(rr)
				delRR.Header().Class = dns.ClassINET
				if mpzd.rrExistsInZone(zonename, rrtype, delRR) {
					return false
				}
			}

		default:
			return false
		}
	}

	lgCombiner.Info("isNoOpOperations: all operations are no-ops",
		"sender", senderID, "zone", mpzd.ZoneName)
	return true
}

// rrExistsInZone checks whether the given RR exists in either the live zone data
// or CombinerData.
func (mpzd *MPZoneData) rrExistsInZone(owner string, rrtype uint16, rr dns.RR) bool {
	rrStr := rr.String()
	rrtypeStr := dns.TypeToString[rrtype]

	existing, err := mpzd.GetRRset(owner, rrtype)
	if err != nil {
		lgCombiner.Info("rrExistsInZone: GetRRset error", "owner", owner, "rrtype", rrtypeStr, "err", err)
	} else if existing == nil {
		lgCombiner.Info("rrExistsInZone: no RRset in live zone", "owner", owner, "rrtype", rrtypeStr, "zoneStore", tdns.ZoneStoreToString[mpzd.ZoneStore])
	} else {
		for _, existingRR := range existing.RRs {
			if dns.IsDuplicate(rr, existingRR) {
				lgCombiner.Info("rrExistsInZone: found in live zone", "owner", owner, "rrtype", rrtypeStr, "rr", rrStr)
				return true
			}
		}
		var existingStrs []string
		for _, e := range existing.RRs {
			existingStrs = append(existingStrs, e.String())
		}
		lgCombiner.Info("rrExistsInZone: RRset exists in live zone but RR not found",
			"owner", owner, "rrtype", rrtypeStr, "lookingFor", rrStr, "existing", existingStrs)
	}

	if mpzd.MP.CombinerData == nil {
		lgCombiner.Info("rrExistsInZone: CombinerData is nil", "zone", mpzd.ZoneName)
	} else {
		ownerData, ownerExists := mpzd.MP.CombinerData.Get(owner)
		if !ownerExists {
			var cdOwners []string
			for item := range mpzd.MP.CombinerData.IterBuffered() {
				cdOwners = append(cdOwners, item.Key)
			}
			lgCombiner.Info("rrExistsInZone: owner not in CombinerData",
				"owner", owner, "cdOwners", cdOwners)
		} else {
			cdRRset, rrtypeExists := ownerData.RRtypes.Get(rrtype)
			if !rrtypeExists || len(cdRRset.RRs) == 0 {
				var cdRRtypes []string
				for _, rt := range ownerData.RRtypes.Keys() {
					cdRRtypes = append(cdRRtypes, dns.TypeToString[rt])
				}
				lgCombiner.Info("rrExistsInZone: rrtype not in CombinerData for owner",
					"owner", owner, "rrtype", rrtypeStr, "cdRRtypes", cdRRtypes)
			} else {
				for _, existingRR := range cdRRset.RRs {
					if dns.IsDuplicate(rr, existingRR) {
						lgCombiner.Info("rrExistsInZone: found in CombinerData (not in live zone)",
							"owner", owner, "rrtype", rrtypeStr, "rr", rrStr)
						return true
					}
				}
				var existingStrs []string
				for _, e := range cdRRset.RRs {
					existingStrs = append(existingStrs, e.String())
				}
				lgCombiner.Info("rrExistsInZone: RRset exists in CombinerData but RR not found",
					"owner", owner, "rrtype", rrtypeStr, "lookingFor", rrStr, "existing", existingStrs)
			}
		}
	}

	return false
}

// NewCombinerSyncHandler creates a transport.MessageHandlerFunc for combiner UPDATE processing.
func NewCombinerSyncHandler() transport.MessageHandlerFunc {
	return func(ctx *transport.MessageContext) error {
		lgCombiner.Debug("received update, sending pending ACK", "peer", ctx.PeerID, "distrib", ctx.DistributionID)

		ack := struct {
			Type           string `json:"type"`
			Status         string `json:"status"`
			DistributionID string `json:"distribution_id"`
			Message        string `json:"message"`
			Timestamp      int64  `json:"timestamp"`
		}{
			Type:           "confirm",
			Status:         "pending",
			DistributionID: ctx.DistributionID,
			Message:        "update received, processing asynchronously",
			Timestamp:      time.Now().Unix(),
		}
		ackPayload, err := json.Marshal(ack)
		if err != nil {
			return fmt.Errorf("failed to marshal pending ack: %w", err)
		}
		ctx.SetResponsePayload(ackPayload)
		ctx.SetHandledType("update")

		return nil
	}
}

// --- Registration functions ---

// RegisterCombinerChunkHandler registers the combiner's CHUNK handler.
func RegisterCombinerChunkHandler(localID string, secureWrapper *transport.SecurePayloadWrapper) (*CombinerState, error) {
	state := &CombinerState{
		ErrorJournal: NewErrorJournal(1000, 24*time.Hour),
	}

	handler := &transport.ChunkNotifyHandler{
		ParseApp:      parseAppPayload, // C5: the application parses its own payloads
		LocalID:       localID,
		Router:        nil,
		SecureWrapper: secureWrapper,
	}

	if secureWrapper != nil && secureWrapper.IsEnabled() {
		lgCombiner.Info("registering CHUNK handler with crypto enabled", "localID", localID)
	} else {
		lgCombiner.Info("registering CHUNK handler", "localID", localID)
	}

	err := tdns.RegisterNotifyHandler(core.TypeCHUNK, func(ctx context.Context, req *tdns.DnsNotifyRequest) error {
		return handler.RouteViaRouter(ctx, req.Qname, req.Msg, req.ResponseWriter)
	})
	if err != nil {
		return nil, err
	}

	state.ChunkNotifyHandler = handler

	return state, nil
}

// --- Policy check functions ---

// checkDNSKEYPolicy checks whether a sender is allowed to contribute DNSKEYs,
// by the sets its agent handed the combiner (KeySigners; S10), or by its
// copy where it holds none. Returns (reject bool, reason string). Rejects if:
// - the zone has no HSYNCPARAM (no signer information)
// - the zone has no signers listed
// - the sender is not listed as a signer
func (mpzd *MPZoneData) checkDNSKEYPolicy(senderID string) (bool, string) {
	in := mpzd.instructions()
	if in == nil || !in.HasParam {
		return true, "DNSKEY rejected: no HSYNCPARAM in zone (cannot determine signers)"
	}
	signers := mpzd.roles().KeySigners
	if len(signers) == 0 {
		return true, "DNSKEY not allowed in unsigned zone (no signers in HSYNCPARAM)"
	}
	// A signer by the set, which names each provider by label and identity:
	// the sender is one when its identity is a signer's.
	if slices.ContainsFunc(signers, func(p Provider) bool { return core.EqualNames(p.Identity, dns.Fqdn(senderID)) }) {
		return false, ""
	}
	// An OFF record gives no label.
	if _, listed := mpzd.labelOf(senderID); !listed {
		return true, fmt.Sprintf("DNSKEY rejected: sender %s not found in zone HSYNC3 records", senderID)
	}
	var labels []string
	for _, p := range signers {
		labels = append(labels, p.Label)
	}
	return true, fmt.Sprintf("DNSKEY rejected: sender %s is not a signer (signers: %v)", senderID, labels)
}

// combinerReplaceOrigins records, per (zone, sender, rrtype), where the
// REPLACE last applied came from: the delivering agent's enqueue time and
// distribution id. Each is kept in CombinerReplaceOrigin too (hdb), and
// loaded before the router starts, so that after a restart a queued older
// REPLACE stays refused: else it would put back a contribution the
// leader's withdrawal took away, from a provider that is still a signer.
var combinerReplaceOrigins = struct {
	mu  sync.Mutex
	m   map[string]replaceOrigin
	hdb *HsyncDB
	// loaded: hdb's rows are in m. While they are not (a load failed) a
	// REPLACE is refused, and the load is tried again at each: judged
	// against what m holds without them, an older REPLACE queued across
	// the restart would be applied, and its row would take the newer's
	// place.
	loaded bool
	// dirty: the rows that may not hold what m holds, since putting back
	// the origin of a REPLACE not applied failed on disk
	// (unclaimCombinerReplace). Each is written again at the next REPLACE
	// judged, until it holds: else after a restart the row of the one not
	// applied would refuse an older REPLACE that is not stale.
	dirty map[string]originRow
}{m: map[string]replaceOrigin{}, dirty: map[string]originRow{}}

// originRow names a row of the combiner's guard on disk.
type originRow struct {
	zone, sender string
	rrtype       uint16
}

// staleCombinerReplace answers whether a REPLACE is older than the one last
// applied for the same (zone, sender, rrtype), by the active serial its
// agent stamped at the send, then by the time (olderThan), and records it
// as the newest when it is not, on disk too. A request without a time is
// never stale.
//
// It records before the apply, so that a REPLACE the queue delivers in the
// meantime is judged against this one, and so the record must hold to what
// is applied (tdns-mp #390, path 1). A REPLACE whose origin cannot be saved
// is refused (err), with the previous origin kept: applied without it, an
// older REPLACE queued across a restart would undo it. So is every REPLACE
// while the rows on disk are not loaded (a load failed). And a REPLACE that
// is then not applied gives its origin back (unclaim): else an older one,
// a delete say, would be skipped as stale, and answered, for one that
// never was applied.
func staleCombinerReplace(req *CombinerSyncRequest, zonename string, rrtype uint16) (stale bool, newest replaceOrigin, unclaim func(), err error) {
	unclaim = func() {}
	if req.Timestamp.IsZero() {
		return false, replaceOrigin{}, unclaim, nil
	}
	key := zonename + "|" + req.SenderID + "|" + dns.TypeToString[rrtype]
	origin := originOf(req.Timestamp, req.DistributionID, req.Instr)
	combinerReplaceOrigins.mu.Lock()
	defer combinerReplaceOrigins.mu.Unlock()
	if err := readyCombinerGuardLocked(); err != nil {
		return false, replaceOrigin{}, unclaim, err
	}
	prev, hadPrev := combinerReplaceOrigins.m[key]
	if hadPrev && origin.olderThan(prev) {
		return true, prev, unclaim, nil
	}
	// under the lock, so that the rows are written in the order the map is
	if hdb := combinerReplaceOrigins.hdb; hdb != nil {
		if err := SaveCombinerReplaceOrigin(hdb, zonename, req.SenderID, rrtype, origin); err != nil {
			return false, replaceOrigin{}, unclaim, fmt.Errorf("its order guard could not be saved: %w", err)
		}
		delete(combinerReplaceOrigins.dirty, key)
	}
	combinerReplaceOrigins.m[key] = origin
	return false, replaceOrigin{}, func() {
		unclaimCombinerReplace(key, zonename, req.SenderID, rrtype, origin, prev, hadPrev)
	}, nil
}

// unclaimCombinerReplace puts back the origin that a REPLACE which was not
// applied took the place of (staleCombinerReplace), in memory and on disk,
// or none when there was none; unless a newer one has taken it since.
func unclaimCombinerReplace(key, zone, sender string, rrtype uint16, origin, prev replaceOrigin, hadPrev bool) {
	combinerReplaceOrigins.mu.Lock()
	defer combinerReplaceOrigins.mu.Unlock()
	if cur, ok := combinerReplaceOrigins.m[key]; !ok || !sameOrigin(cur, origin) {
		return
	}
	hdb := combinerReplaceOrigins.hdb
	var err error
	if hadPrev {
		combinerReplaceOrigins.m[key] = prev
		if hdb != nil {
			err = SaveCombinerReplaceOrigin(hdb, zone, sender, rrtype, prev)
		}
	} else {
		delete(combinerReplaceOrigins.m, key)
		if hdb != nil {
			err = DeleteCombinerReplaceOrigin(hdb, zone, sender, rrtype)
		}
	}
	if err != nil {
		// memory holds what is applied; the row is written again at the
		// next REPLACE judged (readyCombinerGuardLocked)
		combinerReplaceOrigins.dirty[key] = originRow{zone: zone, sender: sender, rrtype: rrtype}
		lgCombiner.Error("failed to put back the replace origin of a REPLACE not applied: written again at the next REPLACE; a restart before then refuses an older REPLACE",
			"zone", zone, "sender", sender, "rrtype", dns.TypeToString[rrtype], "err", err)
	}
}

// readyCombinerGuardLocked readies the guard to judge a REPLACE, under its
// lock: it loads the rows on disk if their load failed, refusing (err)
// while it fails, and writes again each row a put back left behind
// (dirty), as far as it can. A row that still cannot be written stays
// dirty; the REPLACE judged is not refused for it, as it saves its own row.
func readyCombinerGuardLocked() error {
	g := &combinerReplaceOrigins
	if g.hdb == nil {
		return nil
	}
	if !g.loaded {
		origins, err := LoadCombinerReplaceOrigins(g.hdb)
		if err != nil {
			return fmt.Errorf("its order guard's rows could not be loaded: %w", err)
		}
		mergeCombinerOriginsLocked(origins)
		g.loaded = true
		lgCombiner.Info("loaded replace origins, after a load that failed", "count", len(origins))
	}
	rewriteDirtyOriginsLocked()
	return nil
}

// rewriteDirtyOriginsLocked writes again each row a failed put back left
// behind (dirty) from what memory holds, a save or a delete, under the
// guard's lock; a row that still cannot be written stays dirty.
func rewriteDirtyOriginsLocked() {
	g := &combinerReplaceOrigins
	for key, row := range g.dirty {
		var err error
		if o, ok := g.m[key]; ok {
			err = SaveCombinerReplaceOrigin(g.hdb, row.zone, row.sender, row.rrtype, o)
		} else {
			err = DeleteCombinerReplaceOrigin(g.hdb, row.zone, row.sender, row.rrtype)
		}
		if err != nil {
			lgCombiner.Warn("a replace origin left behind by a failed put back still cannot be written",
				"zone", row.zone, "sender", row.sender, "rrtype", dns.TypeToString[row.rrtype], "err", err)
			continue
		}
		delete(g.dirty, key)
	}
}

// mergeCombinerOriginsLocked takes origins loaded from disk into the guard,
// under its lock, keeping an origin already held when it is the newer. A
// dirty key keeps what memory holds, origin or none: its row may hold the
// origin of a REPLACE not applied, newer than the one applied.
func mergeCombinerOriginsLocked(origins map[string]replaceOrigin) {
	for k, o := range origins {
		if _, dirty := combinerReplaceOrigins.dirty[k]; dirty {
			continue
		}
		if cur, ok := combinerReplaceOrigins.m[k]; !ok || cur.olderThan(o) {
			combinerReplaceOrigins.m[k] = o
		}
	}
}

// sameOrigin: a and b are the same REPLACE's origin.
func sameOrigin(a, b replaceOrigin) bool {
	return a.Time.Equal(b.Time) && a.DistID == b.DistID && a.Under == b.Under && a.HasUnder == b.HasUnder
}

// loadCombinerReplaceOrigins attaches hdb to combinerReplaceOrigins and
// loads its rows, keeping an origin already held when it is the newer (a
// reload), and what memory holds for a key whose put back failed (dirty),
// whose row it then writes again. Called at startup before the message
// router starts, and on reload (RegisterCombinerOnFirstLoad). A load that
// fails leaves the guard
// not loaded: every REPLACE is refused until a load succeeds, tried again
// at each (readyCombinerGuardLocked).
func loadCombinerReplaceOrigins(hdb *HsyncDB) {
	origins, err := LoadCombinerReplaceOrigins(hdb)
	combinerReplaceOrigins.mu.Lock()
	defer combinerReplaceOrigins.mu.Unlock()
	combinerReplaceOrigins.hdb = hdb
	combinerReplaceOrigins.loaded = err == nil
	if err != nil {
		lgCombiner.Error("failed to load replace origins: every REPLACE is refused until a load succeeds, tried again at each", "err", err)
		return
	}
	mergeCombinerOriginsLocked(origins)
	rewriteDirtyOriginsLocked()
	if len(origins) > 0 {
		lgCombiner.Info("loaded replace origins", "count", len(origins))
	}
}

// checkContentPolicy applies content-based policy checks to a parsed RR.
func checkContentPolicy(rr dns.RR, protectedNamespaces []string) string {
	if rr.Header().Rrtype == dns.TypeNS && rr.Header().Class == dns.ClassINET {
		return checkNSNamespacePolicy(rr, protectedNamespaces)
	}
	return ""
}

// warnNSTargetUnresolvable logs a warning if an in-bailiwick NS target has no
// address records in the combiner's zone data.
func (mpzd *MPZoneData) warnNSTargetUnresolvable(rr dns.RR) {
	nsRR, ok := rr.(*dns.NS)
	if !ok {
		return
	}
	target := nsRR.Ns
	if !strings.HasSuffix(target, "."+mpzd.ZoneName) && target != mpzd.ZoneName {
		return
	}
	owner, err := mpzd.GetOwner(target)
	if err != nil || owner == nil {
		lgCombiner.Warn("NS target has no address records (owner not found)", "zone", mpzd.ZoneName, "nsTarget", target)
		return
	}
	_, hasA := owner.RRtypes.Get(dns.TypeA)
	_, hasAAAA := owner.RRtypes.Get(dns.TypeAAAA)
	if !hasA && !hasAAAA {
		lgCombiner.Warn("NS target has no address records", "zone", mpzd.ZoneName, "nsTarget", target)
	}
}

// checkNSNamespacePolicy rejects NS records whose targets fall within any of
// our protected namespaces.
func checkNSNamespacePolicy(rr dns.RR, protectedNamespaces []string) string {
	if len(protectedNamespaces) == 0 {
		return ""
	}

	nsRR, ok := rr.(*dns.NS)
	if !ok {
		return ""
	}

	for _, ns := range protectedNamespaces {
		if dns.IsSubDomain(ns, nsRR.Ns) {
			return fmt.Sprintf("NS target %s intrudes on protected namespace %s",
				nsRR.Ns, ns)
		}
	}
	return ""
}

// combinerDSHint is what a ksk-changed STATUS-UPDATE tells the leader
// about the DS set: the zone's DS intent when this node knows it, nothing
// otherwise. The DS of every served SEP key was the pre-S5 rule; it put
// mpdist and foreign keys in front of the parent (design D4), and the
// leader's own DS intent is the source now (arrow 2).
func combinerDSHint(mpzd *MPZoneData, zonename string) []string {
	if mpzd == nil || mpzd.KeyDB == nil {
		return nil
	}
	in, err := tdns.DSIntentForZone(mpzd.KeyDB, zonename, dns.SHA256)
	if err != nil || !in.Known {
		return nil
	}
	var out []string
	for _, rr := range in.Set {
		out = append(out, rr.String())
	}
	return out
}
