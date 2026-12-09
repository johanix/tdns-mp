/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdnsmp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// ctx is the daemon's lifecycle context, for work a request starts that must
// outlive the request (the async bootstrap) but not the daemon.
func (conf *Config) APIagent(ctx context.Context, refreshZoneCh chan<- tdns.ZoneRefresher, hdb *HsyncDB) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		decoder := json.NewDecoder(r.Body)
		var amp AgentMgmtPost
		err := decoder.Decode(&amp)
		if err != nil {
			lgApi.Warn("error decoding agent command post", "err", err)
			http.Error(w, fmt.Sprintf("Invalid request format: %v", err), http.StatusBadRequest)
			return
		}

		lgApi.Debug("received /agent request", "cmd", amp.Command, "from", r.RemoteAddr)

		mp := conf.MpConfig()
		resp := AgentMgmtResponse{
			Time:     time.Now(),
			Identity: AgentId(mp.Identity),
		}

		status := http.StatusOK
		defer func() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			sanitizedResp := tdns.SanitizeForJSON(resp)
			err := json.NewEncoder(w).Encode(sanitizedResp)
			if err != nil {
				lgApi.Error("json encoder failed", "err", err)
			}
		}()

		// Before the zone lookup, so that the refusal is the same whether
		// the zone is configured or not.
		if amp.Command == "send-rfi" {
			id, known := tdns.ApiIdentityFrom(r.Context())
			if why := sig0KeyRfiRefusal(id, known, &amp); why != "" {
				lgApi.Info("agent send-rfi refused: the zone's SIG(0) key needs admin", "client", id.Name, "role", id.Role, "zone", amp.Zone)
				status = http.StatusForbidden
				resp.Error = true
				resp.ErrorMsg = why
				return
			}
		}

		var zd *MPZoneData
		var exist bool
		noZoneCommands := map[string]bool{
			"config": true, "hsync-agentstatus": true,
			"discover": true, "hsync-locate": true, "hsync-send-hello": true,
		}
		if !noZoneCommands[amp.Command] {
			amp.Zone = ZoneName(dns.Fqdn(string(amp.Zone)))
			zd, exist = Zones.Get(string(amp.Zone))
			if !exist {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("Zone %s is unknown", amp.Zone)
				return
			}
		}

		rch := make(chan *AgentMgmtResponse, 1)

		switch amp.Command {
		case "config":
			tmp := tdns.SanitizeForJSON(conf.InternalMp.mpReport.Load())
			if p, ok := tmp.(*MultiProviderConf); ok && p != nil {
				resp.AgentConfig = *p
			}

		case "update-local-zonedata":
			lgApi.Debug("update-local-zonedata", "addedRRs", amp.AddedRRs, "removedRRs", amp.RemovedRRs)
			// Refused here: the command reaches the update queue through
			// CommandHandler before EvaluateUpdate runs.
			if !votesInZone(amp.Zone, AgentId(mp.Identity)) {
				resp.Error = true
				resp.ErrorMsg = noRoleEditRefusal(amp.Zone)
				return
			}

			conf.InternalMp.MsgQs.Command <- &AgentMgmtPostPlus{
				amp,
				rch,
			}
			select {
			case r := <-rch:
				resp = *r

			case <-time.After(10 * time.Second):
				lgApi.Warn("no response from CommandHandler after 10 seconds")
				resp.Error = true
				resp.ErrorMsg = "No response from CommandHandler after 10 seconds, state unknown"
			}

		case "add-rr", "del-rr":
			// Add or delete an RR: store locally + sync to peers + send to combiner
			if len(amp.RRs) == 0 {
				resp.Error = true
				resp.ErrorMsg = "at least one RR is required"
				return
			}
			// An agent whose provider has no role in the zone stores and
			// sends nothing of its own for it (the membership design, 2.3).
			if !votesInZone(amp.Zone, AgentId(mp.Identity)) {
				resp.Error = true
				resp.ErrorMsg = noRoleEditRefusal(amp.Zone)
				return
			}
			// Per-RRtype submission policy: allow NS (if nsmgmt=agent),
			// KEY (if parentsync=agent), DNSKEY (signers only),
			// CDS/CSYNC (signers + parentsync=agent). canSubmit is the
			// agent-side gate; whether the local combiner applies vs
			// persists-but-ignores is a separate (combiner-side)
			// decision driven by canApply.
			//
			// The gate must apply to ALL multi-provider zones, not just
			// those with OptMPDisallowEdits set. A signer on a zone
			// with nsmgmt=owner (i.e. local edits otherwise allowed)
			// must still be blocked from submitting NS — submission
			// rules are derived from HSYNCPARAM, independent of the
			// disallow-edits flag.
			if zd != nil && zd.Options[tdns.OptMultiProvider] {
				policy := zd.getEditPolicy()
				for _, rrStr := range amp.RRs {
					parsed, err := dns.NewRR(rrStr)
					if err != nil {
						continue // will be caught by the parse loop below
					}
					if !policy.canSubmit(parsed.Header().Rrtype) {
						resp.Error = true
						resp.ErrorMsg = fmt.Sprintf("zone %s: %s submissions not allowed (edit policy: signed=%v, signer=%v, nsmgmt=%d, parentsync=%d)",
							amp.Zone, dns.TypeToString[parsed.Header().Rrtype],
							policy.ZoneSigned, policy.WeAreSigner, policy.NSmgmt, policy.ParentSync)
						return
					}
				}
			}

			isAdd := amp.Command == "add-rr"
			apex := dns.Fqdn(string(amp.Zone))
			var parsedRRs []dns.RR
			for _, rrStr := range amp.RRs {
				rr, err := dns.NewRR(rrStr)
				if err != nil {
					resp.Error = true
					resp.ErrorMsg = fmt.Sprintf("failed to parse RR %q: %v", rrStr, err)
					return
				}
				if dns.Fqdn(rr.Header().Name) != apex {
					resp.Error = true
					resp.ErrorMsg = fmt.Sprintf("record owner %q is not the zone apex %q", rr.Header().Name, apex)
					return
				}
				if !AllowedLocalRRtypes[rr.Header().Rrtype] {
					resp.Error = true
					resp.ErrorMsg = fmt.Sprintf("RR type %s is not allowed", dns.TypeToString[rr.Header().Rrtype])
					return
				}
				// A delete stays: it is how an operator leaves one KEY.
				if isAdd && rr.Header().Rrtype == dns.TypeKEY {
					resp.Error = true
					resp.ErrorMsg = addedKEYRefusal(amp.Zone)
					return
				}
				if isAdd {
					rr.Header().Class = dns.ClassINET
				} else {
					rr.Header().Class = dns.ClassNONE
				}
				parsedRRs = append(parsedRRs, rr)
			}

			// A KEY delete at the leader does not take away the KEY it
			// publishes: the operator's delete of that KEY is refused, and
			// the replace below keeps it (#340).
			var publishedKEY *dns.KEY
			if !isAdd && slices.ContainsFunc(parsedRRs, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeKEY }) {
				key, err := conf.keyLeaderPublishes(amp.Zone)
				if err != nil {
					resp.Error = true
					resp.ErrorMsg = fmt.Sprintf("zone %s: the zone's SIG(0) keys could not be read: %v", amp.Zone, err)
					return
				}
				if key != nil && slices.ContainsFunc(parsedRRs, func(rr dns.RR) bool { return isThisKey(rr, key) }) {
					resp.Error = true
					resp.ErrorMsg = publishedKEYRefusal(amp.Zone)
					return
				}
				publishedKEY = key
			}

			zu := &ZoneUpdate{
				Zone:    amp.Zone,
				AgentId: AgentId(mp.Identity),
				RRs:     parsedRRs,
				RRsets:  make(map[uint16]core.RRset),
			}

			// Build per-RRtype REPLACE operations with the full
			// post-mutation set for each affected RRtype.
			//
			// Rationale: per-RR add/delete operations let the agent's
			// view diverge silently from the combiner's view of what
			// this agent contributed. Example: an agent adds NS=foo,
			// then changes mind and adds NS=bar via a separate
			// transaction. The combiner accumulates {foo, bar}; if foo
			// was actually meant to be replaced, it never gets cleaned
			// up. With REPLACE-shaped operations, every contribution is
			// the agent's complete current intended set, and stale RRs
			// drop automatically. Empty REPLACE is the well-defined
			// case for "I have no contribution for this RRtype".
			//
			// The post-mutation full set per RRtype is computed from
			// the agent's own SDE entry (its current contribution) plus
			// the in-flight add/delete delta.
			// Build currentByType from the agent's intended state, not
			// the raw SDE snapshot. A delete made by REPLACE takes the
			// record out of the data repo at once, and only its
			// tracking waits for the recipients (#194). The legacy
			// class-overloaded form retains RRs whose latest tracking
			// state is PendingRemoval until the combiner confirms the
			// delete, so a naive snapshot read would re-include them in
			// a REPLACE and fight the in-flight delete. Filter those out
			// here so the REPLACE reflects what we actually want the
			// combiner to hold.
			selfID := AgentId(mp.Identity)
			zdr := conf.InternalMp.ZoneDataRepo
			currentByType := make(map[uint16][]dns.RR)
			if zdr != nil {
				if agentRepo, ok := zdr.Get(amp.Zone); ok {
					if ownerData, ok := agentRepo.Get(selfID); ok {
						for _, rrtype := range ownerData.RRtypes.Keys() {
							rrset, ok := ownerData.RRtypes.Get(rrtype)
							if !ok {
								continue
							}
							for _, rr := range rrset.RRs {
								if rrIsPendingRemovalInTracking(zdr, amp.Zone, selfID, rrtype, rr.String()) {
									continue
								}
								currentByType[rrtype] = append(currentByType[rrtype], rr)
							}
						}
					}
				}
			}
			// The changes owed while the zone is frozen are laid over the
			// data: a second edit sees the first (plan S6).
			currentByType = overOwed(currentByType, conf.InternalMp.Kept.entries(string(amp.Zone), listOwed))

			affectedRRtypes := make(map[uint16]bool)
			for _, rr := range parsedRRs {
				affectedRRtypes[rr.Header().Rrtype] = true
				rrset, exists := zu.RRsets[rr.Header().Rrtype]
				if !exists {
					rrset = core.RRset{
						Name:   rr.Header().Name,
						Class:  rr.Header().Class,
						RRtype: rr.Header().Rrtype,
					}
				}
				rrset.RRs = append(rrset.RRs, rr)
				zu.RRsets[rr.Header().Rrtype] = rrset
			}

			rrIsDuplicate := func(a, b dns.RR) bool { return dns.IsDuplicate(a, b) }
			for rrtype := range affectedRRtypes {
				newSet := append([]dns.RR{}, currentByType[rrtype]...)
				for _, rr := range parsedRRs {
					if rr.Header().Rrtype != rrtype {
						continue
					}
					if isAdd {
						alreadyPresent := false
						for _, existing := range newSet {
							if rrIsDuplicate(existing, rr) {
								alreadyPresent = true
								break
							}
						}
						if !alreadyPresent {
							inet := dns.Copy(rr)
							inet.Header().Class = dns.ClassINET
							newSet = append(newSet, inet)
						}
					} else {
						filtered := newSet[:0]
						for _, existing := range newSet {
							inet := dns.Copy(rr)
							inet.Header().Class = dns.ClassINET
							if !rrIsDuplicate(existing, inet) {
								filtered = append(filtered, existing)
							}
						}
						newSet = filtered
					}
				}
				if rrtype == dns.TypeKEY && publishedKEY != nil && !slices.ContainsFunc(newSet, func(rr dns.RR) bool { return isThisKey(rr, publishedKEY) }) {
					newSet = append(newSet, publishedKEY)
				}
				records := make([]string, 0, len(newSet))
				for _, rr := range newSet {
					inet := dns.Copy(rr)
					inet.Header().Class = dns.ClassINET
					records = append(records, inet.String())
				}
				zu.Operations = append(zu.Operations, core.RROperation{
					Operation: "replace",
					RRtype:    dns.TypeToString[rrtype],
					Records:   records,
				})
			}

			action := "Adding"
			if !isAdd {
				action = "Removing"
			}
			lgApi.Info("RR operation", "cmd", amp.Command, "action", action, "count", len(parsedRRs), "zone", amp.Zone)

			force := false
			if amp.Data != nil {
				if f, ok := amp.Data["force"].(bool); ok {
					force = f
				}
			}
			cresp := make(chan *AgentMsgResponse, 1)
			select {
			case conf.InternalMp.MsgQs.SynchedDataUpdate <- &SynchedDataUpdate{
				Zone:       amp.Zone,
				AgentId:    AgentId(mp.Identity),
				UpdateType: "local",
				Update:     zu,
				Force:      force,
				Response:   cresp,
			}:
				// enqueued successfully
			case <-r.Context().Done():
				resp.Error = true
				resp.ErrorMsg = "request cancelled"
				resp.Status = "fail"
				return
			case <-time.After(2 * time.Second):
				resp.Error = true
				resp.ErrorMsg = "SynchedDataUpdate queue full, try again later"
				resp.Status = "fail"
				return
			}

			select {
			case r := <-cresp:
				if r.Error {
					resp.Error = true
					resp.ErrorMsg = r.ErrorMsg
					resp.Msg = fmt.Sprintf("%s RR(s) failed: %s", amp.Command, r.ErrorMsg)
					resp.Status = "fail"
				} else if r.Kept != "" {
					// the zone is frozen: the operator is told that the edit
					// is kept, and why (plan S6)
					resp.Msg = fmt.Sprintf("%s %d RR(s) for zone %q: kept until the transition is done (%s)", action, len(parsedRRs), amp.Zone, r.Kept)
					resp.Status = "ok"
				} else {
					resp.Msg = fmt.Sprintf("%s %d RR(s) for zone %q", action, len(parsedRRs), amp.Zone)
					if r.Msg != "" {
						resp.Msg += " - " + r.Msg
					}
					resp.Status = "ok"
				}
			case <-r.Context().Done():
				resp.Error = true
				resp.ErrorMsg = "request cancelled"
				resp.Status = "fail"
			case <-time.After(5 * time.Second):
				resp.Error = true
				resp.ErrorMsg = "timeout waiting for SynchedDataEngine response"
				resp.Status = "timeout"
			}

		case "hsync-agentstatus":
			// Get the apex owner object
			agent, err := conf.InternalMp.AgentRegistry.GetAgentInfo(amp.AgentId)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("error getting agent info: %v", err)
				return
			}
			resp.Agents = []*AgentInfo{conf.InternalMp.AgentRegistry.agentInfo(agent)}
			resp.Msg = fmt.Sprintf("Data for remote agent %q", amp.AgentId)

		case "discover":
			if amp.AgentId == "" {
				resp.Error = true
				resp.ErrorMsg = "No agent identity specified"
				return
			}

			amp.AgentId = AgentId(dns.Fqdn(string(amp.AgentId)))

			// Check authorization before discovery (DNS-38)
			if conf.InternalMp.AgentRegistry.TransportManager != nil {
				authorized, reason := conf.InternalMp.AgentRegistry.MPTransport.IsPeerAuthorized(string(amp.AgentId), string(amp.Zone))
				if !authorized {
					resp.Error = true
					resp.ErrorMsg = fmt.Sprintf("agent %q is not authorized (not in agent.authorized_peers config or HSYNC): %s", amp.AgentId, reason)
					return
				}
			}

			// Trigger discovery (always starts fresh discovery)
			conf.InternalMp.AgentRegistry.DiscoverAgentAsync(amp.AgentId, amp.Zone, nil)
			resp.Msg = fmt.Sprintf("Discovery started for agent %s", amp.AgentId)

		case "hsync-locate":
			if amp.AgentId == "" {
				resp.Error = true
				resp.ErrorMsg = "No agent identity specified"
				return
			}

			amp.AgentId = AgentId(dns.Fqdn(string(amp.AgentId)))
			agent, err := conf.InternalMp.AgentRegistry.GetAgentInfo(amp.AgentId)
			if err != nil {
				// Start async lookup and return a message that lookup is in progress
				conf.InternalMp.AgentRegistry.DiscoverAgentAsync(amp.AgentId, "", nil)
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("agent lookup in progress for %s", amp.AgentId)
				return
			}

			// If agent info is incomplete, start a new lookup. State reads the
			// canonical transport.Peer store (END.0); was agent.State.
			st := conf.InternalMp.AgentRegistry.effectiveAgentState(amp.AgentId)
			if st == AgentStateNeeded {
				conf.InternalMp.AgentRegistry.DiscoverAgentAsync(amp.AgentId, "", nil)
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("agent information is incomplete for %s, lookup in progress", amp.AgentId)
				return
			}

			resp.Agents = []*AgentInfo{conf.InternalMp.AgentRegistry.agentInfo(agent)}
			resp.Msg = fmt.Sprintf("Found existing agent %s", amp.AgentId)

		case "hsync-send-hello":
			if amp.AgentId == "" {
				resp.Error = true
				resp.ErrorMsg = "No agent identity specified"
				return
			}

			amp.AgentId = AgentId(dns.Fqdn(string(amp.AgentId)))

			agent, exists := conf.InternalMp.AgentRegistry.S.Get(amp.AgentId)
			// "Not yet discovered" reads the canonical transport.Peer store
			// (END.0); was agent.State < AgentStateKnown.
			if !exists || conf.InternalMp.AgentRegistry.effectiveAgentState(amp.AgentId) < AgentStateKnown {
				// Try discovery first
				conf.InternalMp.AgentRegistry.DiscoverAgentAsync(amp.AgentId, "", nil)
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("agent %s not yet discovered; discovery started — retry after a few seconds", amp.AgentId)
				return
			}

			if conf.InternalMp.MPTransport == nil {
				resp.Error = true
				resp.ErrorMsg = "no transport manager"
				return
			}
			// Every eligible mechanism, through the transport (cleanup step 5:
			// the application keeps no API sender of its own).
			hctx, hcancel := context.WithTimeout(ctx, 15*time.Second)
			ahr, err := conf.InternalMp.MPTransport.SendHelloWithFallback(hctx, agent, nil)
			hcancel()
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("HELLO to %s failed: %v", amp.AgentId, err)
				return
			}
			if ahr == nil {
				// No mechanism needed a hello: the peer is already introduced.
				resp.Msg = fmt.Sprintf("HELLO to %s not needed: already introduced", amp.AgentId)
				return
			}
			if !ahr.Accepted {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("HELLO rejected by %s: %s", amp.AgentId, ahr.RejectReason)
				return
			}
			resp.Msg = fmt.Sprintf("HELLO to %s succeeded (time: %s)", amp.AgentId, ahr.Timestamp.Format(time.RFC3339))

		case "refresh-keys":
			zd.RequestAndWaitForKeyInventory(r.Context(), conf.InternalMp.MPTransport)
			if !zd.GetKeystateOK() {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("KEYSTATE exchange failed for zone %s: %s", amp.Zone, zd.GetKeystateError())
			} else {
				msg, err := zd.distributeRefreshedKeys(r.Context(), AgentId(mp.Identity))
				if err != nil {
					resp.Error = true
					resp.ErrorMsg = err.Error()
					return
				}
				resp.Msg = msg
			}

		case "resync":
			if amp.Zone == "" {
				resp.Error = true
				resp.ErrorMsg = "zone is required"
				return
			}
			sdcmd := &SynchedDataCmd{
				Cmd:      "resync",
				Zone:     amp.Zone,
				Response: make(chan *SynchedDataCmdResponse, 1),
			}
			conf.InternalMp.MsgQs.SynchedDataCmd <- sdcmd
			select {
			case response := <-sdcmd.Response:
				resp.Msg = response.Msg
				resp.Error = response.Error
				resp.ErrorMsg = response.ErrorMsg
			case <-time.After(10 * time.Second):
				resp.Error = true
				resp.ErrorMsg = "timeout waiting for resync"
			}
			resp.Status = "ok"

		case "send-rfi":
			// CONFIG sig0key was refused to a non-admin above.
			switch amp.MessageType {
			case AgentMsgRfi:
				conf.InternalMp.MsgQs.Command <- &AgentMgmtPostPlus{
					amp,
					rch,
				}
				select {
				case r := <-rch:
					resp = *r
					resp.Status = "ok"
				case <-time.After(30 * time.Second):
					resp.Error = true
					resp.ErrorMsg = "timeout waiting for RFI response"
				}
			default:
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("send-rfi requires MessageType RFI, got %q", AgentMsgToString[amp.MessageType])
			}

		case "parentsync-status":
			lem := conf.InternalMp.LeaderElectionManager
			if lem == nil {
				resp.Error = true
				resp.ErrorMsg = "leader election manager not initialized"
				return
			}
			status := lem.GetParentSyncStatus(amp.Zone, zd.ZoneData, hdb, &Imr{conf.Config.Internal.ImrEngine}, conf.InternalMp.AgentRegistry, conf.Config.ParentSync.Schemes)
			status.DSSet = conf.dsSetLine(zd.ZoneData)
			status.Instructions = conf.InternalMp.Instructions.Status(string(amp.Zone))
			if status.Instructions != nil {
				status.Instructions.Thaw = conf.thawLine(string(amp.Zone))
			}
			status.Frozen, status.Kept = conf.freezeLines(string(amp.Zone))
			status.Combiner = conf.InternalMp.Handover.statusLine(string(amp.Zone))
			status.Signer = conf.InternalMp.SignerHandover.statusLine(string(amp.Zone))
			status.Sets = zd.setsLine()
			status.OwnersNS = conf.ownersNSReport(zd)
			if tm := conf.InternalMp.MPTransport; tm != nil {
				status.InstructionMembers = tm.stamps.members(string(amp.Zone))
			}
			// the leader's sync held for the zone's SIG(0) key (step 7b),
			// beside the catch-up's hold: its own line
			if lem.IsLeader(amp.Zone) {
				if why := conf.keyHoldReason(ctx, amp.Zone); why != "" {
					status.KeyHold = "held until the zone's SIG(0) key is held and bootstrapped (" + why + ")"
					if parentNotifyTarget(ctx, conf, zd.ZoneData) != nil {
						status.KeyHold = "an UPDATE is held until the zone's SIG(0) key is held and bootstrapped (" + why + "); the sync goes by NOTIFY"
					}
				}
				status.ZoneKey = conf.zoneKeyLine(ctx, amp.Zone)
			}
			resp.Data = status
			resp.Msg = fmt.Sprintf("Parent sync status for zone %s", amp.Zone)

		case "instructions-forget":
			// The one exception to never giving a serial up (design rule
			// 3), refused unless the zone is steady here.
			if err := conf.InternalMp.Instructions.Forget(string(amp.Zone)); err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}
			// the combiner and the signer forget what they held too, at the
			// next hand-over
			conf.InternalMp.Handover.forgot(string(amp.Zone))
			conf.InternalMp.SignerHandover.forgot(string(amp.Zone))
			conf.handOverToParts(string(amp.Zone))
			resp.Msg = fmt.Sprintf("Forgot the stored serials of zone %s; the next copy of the zone loaded (zone reload) is noted afresh", amp.Zone)

		case "parentsync-election":
			if !votesInZone(amp.Zone, AgentId(mp.Identity)) {
				resp.Error = true
				resp.ErrorMsg = noRoleLeadRefusal(amp.Zone)
				return
			}
			lem := conf.InternalMp.LeaderElectionManager
			if lem == nil {
				resp.Error = true
				resp.ErrorMsg = "leader election manager not initialized"
				return
			}
			// Route to group election if zone belongs to a provider group
			ar := conf.InternalMp.AgentRegistry
			if ar != nil && ar.ProviderGroupManager != nil {
				pg := ar.ProviderGroupManager.GetGroupForZone(amp.Zone)
				if pg != nil {
					if len(pg.VotingMembers) == 0 {
						resp.Error = true
						resp.ErrorMsg = fmt.Sprintf("cannot start group election for zone %s: no voting members in group %s",
							amp.Zone, pg.GroupHash[:8])
						return
					}
					if !isAmong(pg.VotingMembers, AgentId(mp.Identity)) {
						resp.Msg = fmt.Sprintf("group election observed only for zone %s (this node is not a voting member of group %s)",
							amp.Zone, pg.GroupHash[:8])
						return
					}
					lem.StartGroupElection(pg.GroupHash, pg.VotingMembers, pg.Zones)
					resp.Msg = fmt.Sprintf("Group election started for zone %s (group %s)", amp.Zone, pg.GroupHash[:8])
					return
				}
			}
			// No provider group — per-zone election
			configured := lem.configuredPeers(amp.Zone)
			operational := 0
			if lem.operationalPeersFunc != nil {
				operational = lem.operationalPeersFunc(amp.Zone)
			}
			if configured > 0 && operational < configured {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("cannot start election: only %d of %d configured peers are operational", operational, configured)
				return
			}
			lem.StartElection(amp.Zone, configured)
			resp.Msg = fmt.Sprintf("Election started for zone %s with %d peers", amp.Zone, configured)

		case "parentsync-inquire":
			rawImr := tdns.Globals.ImrEngine
			if rawImr == nil {
				resp.Error = true
				resp.ErrorMsg = "IMR engine not available"
				return
			}
			imr := &Imr{rawImr}
			if imr.Cache == nil {
				resp.Error = true
				resp.ErrorMsg = "IMR cache not available"
				return
			}
			key, err := firstActiveSig0Key(hdb.KeyDB, string(amp.Zone))
			if err != nil || key == nil {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("no active SIG(0) key for zone %s", amp.Zone)
				return
			}
			keyid := key.key.KeyTag()
			keyState, extra, authenticated, err := queryParentKeyStateDetailed(r.Context(), hdb, imr, string(amp.Zone), keyid)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("KeyState inquiry failed: %v", err)
				return
			}
			resp.Data = map[string]interface{}{
				"zone":          string(amp.Zone),
				"keyid":         keyid,
				"state":         keyState,
				"state_name":    edns0.KeyStateToString(keyState),
				"extra_text":    extra,
				"authenticated": authenticated,
			}
			resp.Msg = parentKeyStateLine(keyState, authenticated)

		case "parentsync-bootstrap":
			if !votesInZone(amp.Zone, AgentId(mp.Identity)) {
				resp.Error = true
				resp.ErrorMsg = noRoleLeadRefusal(amp.Zone)
				return
			}
			lem := conf.InternalMp.LeaderElectionManager
			if lem == nil {
				resp.Error = true
				resp.ErrorMsg = "leader election manager not initialized"
				return
			}
			if !lem.IsLeader(amp.Zone) {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("this agent is not the delegation sync leader for %s", amp.Zone)
				return
			}
			key, refusal := bootstrapKey(hdb.KeyDB, amp.Zone)
			if refusal != "" {
				resp.Error = true
				resp.ErrorMsg = refusal
				return
			}
			keyid := key.key.KeyTag()
			algorithm := key.key.Algorithm
			// The bootstrap runs async, past the end of this request, so not
			// r.Context(); the lifecycle ctx stops its IMR wait and retries
			// at shutdown.
			conf.launchKeyPoll(ctx, nil, amp.Zone, string(amp.Zone), keyid, algorithm)
			resp.Msg = fmt.Sprintf("Bootstrap triggered for zone %s (keyid %d), running async", amp.Zone, keyid)

		case "parentsync-go-on":
			lem := conf.InternalMp.LeaderElectionManager
			if lem == nil {
				resp.Error = true
				resp.ErrorMsg = "leader election manager not initialized"
				return
			}
			if !lem.IsLeader(amp.Zone) {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("this agent is not the delegation sync leader for %s", amp.Zone)
				return
			}
			msg, err := conf.goOnPastParent(string(amp.Zone))
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}
			resp.Msg = msg

		case "imr-query":
			imr := &Imr{tdns.Globals.ImrEngine}
			if imr.Imr == nil || imr.Cache == nil {
				resp.Error = true
				resp.ErrorMsg = "IMR engine not available"
				return
			}
			qname, _ := amp.Data["qname"].(string)
			qtypeStr, _ := amp.Data["qtype"].(string)
			if qname == "" || qtypeStr == "" {
				resp.Error = true
				resp.ErrorMsg = "qname and qtype are required"
				return
			}
			qname = dns.Fqdn(qname)
			qtype, ok := dns.StringToType[strings.ToUpper(qtypeStr)]
			if !ok {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("unknown RR type: %s", qtypeStr)
				return
			}
			crrset := imr.Cache.Get(qname, qtype)
			if crrset == nil {
				resp.Msg = fmt.Sprintf("No cache entry for %s %s", qname, qtypeStr)
				return
			}
			// Build response with cache metadata
			entry := map[string]interface{}{
				"name":       crrset.Name,
				"rrtype":     dns.TypeToString[crrset.RRtype],
				"rcode":      dns.RcodeToString[int(crrset.Rcode)],
				"ttl":        crrset.Ttl,
				"expiration": crrset.Expiration.Format(time.RFC3339),
				"expires_in": time.Until(crrset.Expiration).Truncate(time.Second).String(),
				"context":    fmt.Sprintf("%d", crrset.Context),
				"state":      fmt.Sprintf("%d", crrset.State),
			}
			if crrset.RRset != nil {
				var rrs []string
				for _, rr := range crrset.RRset.RRs {
					rrs = append(rrs, rr.String())
				}
				entry["records"] = rrs
			}
			resp.Data = entry
			resp.Msg = fmt.Sprintf("Cache entry for %s %s", qname, dns.TypeToString[qtype])

		case "imr-flush":
			imr := &Imr{tdns.Globals.ImrEngine}
			if imr.Imr == nil || imr.Cache == nil {
				resp.Error = true
				resp.ErrorMsg = "IMR engine not available"
				return
			}
			qname, _ := amp.Data["qname"].(string)
			if qname == "" {
				resp.Error = true
				resp.ErrorMsg = "qname is required"
				return
			}
			qname = dns.Fqdn(qname)
			removed, err := imr.Cache.FlushDomain(qname, false)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("flush failed: %v", err)
				return
			}
			resp.Msg = fmt.Sprintf("Flushed %d cache entries at and below %s", removed, qname)

		case "imr-reset":
			imr := &Imr{tdns.Globals.ImrEngine}
			if imr.Imr == nil || imr.Cache == nil {
				resp.Error = true
				resp.ErrorMsg = "IMR engine not available"
				return
			}
			removed := imr.Cache.FlushAll()
			resp.Msg = fmt.Sprintf("IMR cache reset: flushed %d entries (root NS and glue preserved)", removed)

		case "imr-show":
			imr := &Imr{tdns.Globals.ImrEngine}
			if imr.Imr == nil || imr.Cache == nil {
				resp.Error = true
				resp.ErrorMsg = "IMR engine not available"
				return
			}
			identity := string(amp.AgentId)
			if identity == "" {
				resp.Error = true
				resp.ErrorMsg = "agent_id (--id) is required"
				return
			}
			identity = dns.Fqdn(identity)
			if identity == "." {
				// every name is at or below the root (dns.IsSubDomain)
				resp.Error = true
				resp.ErrorMsg = "agent_id (--id) is an agent's identity, not the root"
				return
			}

			// Collect all cache entries related to this identity's discovery names
			var entries []map[string]interface{}
			for item := range imr.Cache.RRsets.IterBuffered() {
				cr := item.Val
				if !dns.IsSubDomain(identity, cr.Name) {
					continue
				}
				entry := map[string]interface{}{
					"name":       cr.Name,
					"rrtype":     dns.TypeToString[cr.RRtype],
					"rcode":      dns.RcodeToString[int(cr.Rcode)],
					"ttl":        cr.Ttl,
					"expiration": cr.Expiration.Format(time.RFC3339),
					"expires_in": time.Until(cr.Expiration).Truncate(time.Second).String(),
				}
				if cr.RRset != nil {
					var rrs []string
					for _, rr := range cr.RRset.RRs {
						rrs = append(rrs, rr.String())
					}
					entry["records"] = rrs
				}
				entries = append(entries, entry)
			}
			resp.Data = entries
			resp.Msg = fmt.Sprintf("Found %d cache entries for identity %s", len(entries), identity)

		default:
			resp.ErrorMsg = fmt.Sprintf("Unknown agent command: %s", amp.Command)
			resp.Error = true
		}
	}
}

// mpConfWithoutKeys is mp as a management response may carry it: a copy
// without the agent API's certificate and private key (Api.CertData,
// Api.KeyData), which SetupAgent reads from their files into the live
// config. config and dump-agentregistry are reports, read-only over TCP, and
// key material is admin in tdns. mp itself is not changed; nil stays nil.
// SetMpConfig makes the copy before the config is shared (mpReport), as
// SetupAgent writes the live config while the API already serves.
func mpConfWithoutKeys(mp *MultiProviderConf) *MultiProviderConf {
	if mp == nil {
		return nil
	}
	c := *mp
	c.Api.CertData = ""
	c.Api.KeyData = ""
	return &c
}

func (conf *Config) APIagentDebug() func(w http.ResponseWriter, r *http.Request) {
	if conf.InternalMp.MsgQs.DebugCommand == nil {
		lgApi.Error("DebugCommand channel is not set, cannot forward debug commands, fatal")
		os.Exit(1)
	}

	return func(w http.ResponseWriter, r *http.Request) {
		mp := conf.MpConfig()
		resp := AgentMgmtResponse{
			Time:     time.Now(),
			Msg:      "Hi there! Using debug commands are we?",
			Identity: AgentId(mp.Identity),
		}
		decoder := json.NewDecoder(r.Body)
		var amp AgentMgmtPost
		err := decoder.Decode(&amp)

		status := http.StatusOK
		defer func() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			sanitizedResp := tdns.SanitizeForJSON(resp)
			err := json.NewEncoder(w).Encode(sanitizedResp)
			if err != nil {
				lgApi.Error("error encoding agent debug response", "err", err)
			}
		}()

		if err != nil {
			lgApi.Warn("error decoding /agent/debug post", "err", err)
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Invalid request format: %v", err)
			return
		}

		lgApi.Debug("received /agent/debug request", "command", amp.Command, "messagetype", AgentMsgToString[amp.MessageType], "from", r.RemoteAddr)

		rch := make(chan *AgentMgmtResponse, 1)

		switch amp.Command {
		case "send-notify", "send-rfi":
			// The engine runs a send-rfi by its RFI type, whatever the
			// message type: the zone's SIG(0) key needs admin here too.
			id, known := tdns.ApiIdentityFrom(r.Context())
			if why := sig0KeyRfiRefusal(id, known, &amp); why != "" {
				lgApi.Info("agent debug send-rfi refused: the zone's SIG(0) key needs admin", "client", id.Name, "role", id.Role, "zone", amp.Zone)
				status = http.StatusForbidden
				resp.Error = true
				resp.ErrorMsg = why
				return
			}
			// XXX: this is a bit bass-ackwards, in the debug case we're not using
			// amp.Command but rather amp.MessageType.
			switch amp.MessageType {
			case AgentMsgNotify, AgentMsgStatus, AgentMsgRfi:
				resp.Status = "ok"
				conf.InternalMp.MsgQs.DebugCommand <- &AgentMgmtPostPlus{
					amp,
					rch,
				}
				select {
				case r := <-rch:
					resp = *r
					resp.Status = "ok"

				case <-time.After(10 * time.Second):
					lgApi.Warn("no response from send-notify after 10 seconds")
					resp.Error = true
					resp.ErrorMsg = "No response from CommandHandler after 10 seconds, state unknown"
				}

			default:
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("Unknown debug message type: %q", AgentMsgToString[amp.MessageType])
			}

		case "dump-agentregistry":
			resp.Status = "ok"
			ar := conf.InternalMp.AgentRegistry
			keys := ar.S.Keys()
			lgApi.Debug("dump-agentregistry", "keys", keys)
			for _, key := range keys {
				if agent, exists := ar.S.Get(key); exists {
					lgApi.Debug("agent registry entry", "identity", agent.ID)
				}
			}
			lgApi.Debug("dump-agentregistry", "numShards", ar.S.NumShards())

			regs := map[AgentId]*AgentInfo{}
			for _, key := range keys {
				if agent, exists := ar.S.Get(key); exists {
					regs[key] = ar.agentInfo(agent)
				}
			}
			// A report, read-only: the config without the agent API's
			// certificate and private key, as config gives it.
			resp.AgentRegistry = &AgentRegistryDump{
				Agents:     regs,
				LocalAgent: ar.localAgentReport,
			}

		case "dump-zonedatarepo":
			sdcmd := &SynchedDataCmd{
				Cmd:      "dump-zonedatarepo",
				Zone:     amp.Zone,
				Response: make(chan *SynchedDataCmdResponse, 1),
			}
			conf.InternalMp.MsgQs.SynchedDataCmd <- sdcmd
			select {
			case response := <-sdcmd.Response:
				resp.Msg = response.Msg
				resp.ZoneDataRepo = response.ZDR

				// Include per-zone KEYSTATE health status
				ksStatus := make(map[ZoneName]KeystateInfo)
				for zone := range response.ZDR {
					if zd, exists := Zones.Get(string(zone)); exists {
						ksStatus[zone] = KeystateInfo{
							OK:        zd.GetKeystateOK(),
							Error:     zd.GetKeystateError(),
							Timestamp: zd.GetKeystateTime().Format(time.RFC3339),
						}
					}
				}
				resp.KeystateStatus = ksStatus
			case <-time.After(2 * time.Second):
				resp.Error = true
				resp.ErrorMsg = "No response from SynchedDataCmd after 2 seconds, state unknown"
			}

		case "show-key-inventory":
			if amp.Zone == "" {
				resp.Error = true
				resp.ErrorMsg = "zone is required for show-key-inventory"
				return
			}
			zd, exists := Zones.Get(string(amp.Zone))
			if !exists {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("zone %q not found", amp.Zone)
				return
			}
			inv := zd.GetLastKeyInventory()
			if inv == nil {
				resp.Msg = fmt.Sprintf("No key inventory received yet for zone %s", amp.Zone)
			} else {
				resp.Data = inv
				resp.Msg = fmt.Sprintf("Key inventory for zone %s: %d keys (received %s from %s)",
					amp.Zone, len(inv.Inventory),
					inv.Received.Format("15:04:05"),
					inv.SenderID)
			}

		case "resync":
			if amp.Zone == "" {
				resp.Error = true
				resp.ErrorMsg = "zone is required"
				return
			}
			sdcmd := &SynchedDataCmd{
				Cmd:      "resync",
				Zone:     amp.Zone,
				Response: make(chan *SynchedDataCmdResponse, 1),
			}
			conf.InternalMp.MsgQs.SynchedDataCmd <- sdcmd
			select {
			case response := <-sdcmd.Response:
				resp.Msg = response.Msg
				resp.Error = response.Error
				resp.ErrorMsg = response.ErrorMsg
			case <-time.After(10 * time.Second):
				resp.Error = true
				resp.ErrorMsg = "timeout waiting for resync"
			}
			resp.Status = "ok"

		// HSYNC debug commands (Phase 5)
		case "hsync-chunk-send":
			resp.Msg = "CHUNK send not yet implemented - requires DNS transport setup"
			resp.Status = "ok"

		case "hsync-chunk-recv":
			resp.Msg = "CHUNK receive log not yet implemented - requires message logging"
			resp.Status = "ok"

		case "hsync-init-db":
			if conf.InternalMp.HsyncDB == nil {
				resp.Error = true
				resp.ErrorMsg = "HsyncDB not available"
				return
			}
			if err := conf.InternalMp.HsyncDB.InitHsyncTables(); err != nil {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("InitHsyncTables failed: %v", err)
				return
			}
			resp.Msg = "HSYNC database tables initialized successfully"
			resp.Status = "ok"

		case "hsync-sync-state":
			// Show sync state for a zone
			if amp.Zone == "" {
				resp.Error = true
				resp.ErrorMsg = "zone is required"
				return
			}

			// Get sync state from ZoneDataRepo via SynchedDataCmd
			sdcmd := &SynchedDataCmd{
				Cmd:      "get-zone-state",
				Zone:     amp.Zone,
				Response: make(chan *SynchedDataCmdResponse, 1),
			}
			conf.InternalMp.MsgQs.SynchedDataCmd <- sdcmd

			select {
			case response := <-sdcmd.Response:
				if response.Error {
					resp.Error = true
					resp.ErrorMsg = response.ErrorMsg
				} else {
					resp.Msg = fmt.Sprintf("Sync state for zone %q", amp.Zone)
					resp.Data = map[string]interface{}{
						"zone":           amp.Zone,
						"zone_data_repo": response.ZDR,
						"message":        response.Msg,
					}
				}
				resp.Status = "ok"
			case <-time.After(2 * time.Second):
				resp.Error = true
				resp.ErrorMsg = "timeout waiting for sync state response"
				resp.Status = "timeout"
			}

		case "show-combiner-data":
			// Show combiner's local modifications store
			zone := amp.Zone
			combinerData := make(map[string]map[string]map[string][]string)

			if zone != "" {
				// Single zone
				zd, exists := Zones.Get(string(zone))
				if !exists {
					resp.Error = true
					resp.ErrorMsg = fmt.Sprintf("zone %q not found", zone)
					return
				}
				if zd.MP != nil && zd.MP.CombinerData != nil {
					zoneData := make(map[string]map[string][]string)
					for item := range zd.MP.CombinerData.IterBuffered() {
						ownerName := item.Key
						ownerData := item.Val
						rrTypeData := make(map[string][]string)
						for _, rrtype := range ownerData.RRtypes.Keys() {
							rrset, _ := ownerData.RRtypes.Get(rrtype)
							var rrs []string
							for _, rr := range rrset.RRs {
								rrs = append(rrs, rr.String())
							}
							rrTypeData[dns.TypeToString[rrtype]] = rrs
						}
						zoneData[ownerName] = rrTypeData
					}
					combinerData[string(zone)] = zoneData
				}
			} else {
				// All zones
				for _, zd := range Zones.Items() {
					if zd.MP != nil && zd.MP.CombinerData != nil {
						zoneData := make(map[string]map[string][]string)
						for item := range zd.MP.CombinerData.IterBuffered() {
							ownerName := item.Key
							ownerData := item.Val
							rrTypeData := make(map[string][]string)
							for _, rrtype := range ownerData.RRtypes.Keys() {
								rrset, _ := ownerData.RRtypes.Get(rrtype)
								var rrs []string
								for _, rr := range rrset.RRs {
									rrs = append(rrs, rr.String())
								}
								rrTypeData[dns.TypeToString[rrtype]] = rrs
							}
							zoneData[ownerName] = rrTypeData
						}
						combinerData[zd.ZoneName] = zoneData
					}
				}
			}

			resp.Data = map[string]interface{}{
				"combiner_data": combinerData,
			}
			resp.Msg = fmt.Sprintf("Combiner data retrieved for %d zone(s)", len(combinerData))
			resp.Status = "ok"

		case "send-sync-to":
			// Send a real SYNC to a remote agent
			if amp.AgentId == "" {
				resp.Error = true
				resp.ErrorMsg = "target agent ID (--to) is required"
				return
			}
			if amp.Zone == "" {
				resp.Error = true
				resp.ErrorMsg = "zone is required"
				return
			}

			// Check if TransportManager is available
			if conf.InternalMp.TransportManager == nil {
				resp.Error = true
				resp.ErrorMsg = "TransportManager not available (DNS transport not configured)"
				return
			}

			// Get peer from agent registry
			agent, exists := conf.InternalMp.AgentRegistry.S.Get(amp.AgentId)
			if !exists {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("target agent %q not found in registry", amp.AgentId)
				return
			}

			// Validate RRs
			for _, rrStr := range amp.RRs {
				_, err := dns.NewRR(rrStr)
				if err != nil {
					resp.Error = true
					resp.ErrorMsg = fmt.Sprintf("failed to parse RR %q: %v", rrStr, err)
					return
				}
			}

			// Convert agent to transport peer
			peer := conf.InternalMp.MPTransport.GetOrCreatePeer(agent)

			// Create sync request
			syncReq, err := debugSyncRequest(mp.Identity, string(amp.Zone), amp.RRs,
				fmt.Sprintf("debug-send-sync-%d", time.Now().Unix()))
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}

			lgApi.Info("sending sync to agent", "target", amp.AgentId, "zone", amp.Zone, "rrs", len(amp.RRs))

			// Send sync with fallback
			ctx := context.Background()
			syncResp, err := conf.InternalMp.MPTransport.SendSyncWithFallback(ctx, peer, syncReq)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("sync failed: %v", err)
			} else {
				resp.Msg = fmt.Sprintf("SYNC sent successfully to %q (distribution: %s)", amp.AgentId, syncReq.DistributionID)
				resp.Data = map[string]interface{}{
					"distribution_id": syncReq.DistributionID,
					"target":          amp.AgentId,
					"zone":            amp.Zone,
					"rr_count":        len(amp.RRs),
					"status":          syncResp.Status,
					"message":         syncResp.Message,
				}
			}
			resp.Status = "ok"

		case "queue-status":
			// Show reliable message queue status and pending messages
			if conf.InternalMp.TransportManager == nil {
				resp.Error = true
				resp.ErrorMsg = "TransportManager not available"
				return
			}

			stats := conf.InternalMp.MPTransport.GetQueueStats()
			pending := conf.InternalMp.MPTransport.GetQueuePendingMessages()

			resp.Data = map[string]interface{}{
				"stats":    stats,
				"messages": pending,
			}
			resp.Msg = fmt.Sprintf("Queue: %d pending, %d delivered, %d failed, %d expired",
				stats.TotalPending, stats.TotalDelivered, stats.TotalFailed, stats.TotalExpired)
			resp.Status = "ok"

		case "inject-named-sender":
			conf.debugInjectNamedSender(amp, &resp)

		case "inject-combiner-origin":
			conf.debugInjectCombinerOrigin(amp, &resp)

		case "inject-peer-keystate":
			conf.debugInjectPeerKeystate(mp, amp, &resp)

		case "inject-hello":
			conf.debugInjectHello(r.Context(), amp, &resp)

		case "inject-replace":
			conf.debugInjectReplace(r.Context(), mp, amp, &resp)

		case "withdraw":
			conf.debugWithdraw(&amp, &resp)

		default:
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Unknown debug command: %q", amp.Command)
		}
	}
}

// distributeRefreshedKeys is the rest of the operator's refresh-keys, once
// the signer's inventory is in: it derives this provider's DNSKEYs from the
// inventory, hands a change to the zone's SyncQ, and says what it did. An
// agent whose provider self has no role in the zone distributes no keys of
// its own, and says so in place of "Key inventory refreshed".
func (mpzd *MPZoneData) distributeRefreshedKeys(ctx context.Context, self AgentId) (string, error) {
	inv := mpzd.GetLastKeyInventory()
	if inv == nil {
		return "", fmt.Errorf("KEYSTATE exchange returned no inventory for zone %s", mpzd.ZoneName)
	}
	nForeign := 0
	for _, entry := range inv.Inventory {
		if entry.State == DnskeyStateForeign {
			nForeign++
		}
	}
	// Derive local DNSKEYs from KEYSTATE and feed changes into SDE
	changed, dskeyStatus, err := mpzd.LocalDnskeysFromKeystate(self, nil)
	if errors.Is(err, errNoRoleInZone) {
		return "", fmt.Errorf("zone %s: %w; its keys are not distributed", mpzd.ZoneName, err)
	}
	if err != nil {
		lgApi.Error("LocalDnskeysFromKeystate failed", "err", err)
	}
	if changed && dskeyStatus != nil {
		select {
		case mpzd.SyncQ <- SyncRequest{
			Command:      "SYNC-DNSKEY-RRSET",
			ZoneName:     ZoneName(mpzd.ZoneName),
			ZoneData:     mpzd.ZoneData,
			DnskeyStatus: dskeyStatus,
		}:
		case <-ctx.Done():
			return "", errors.New("request cancelled while enqueuing SYNC-DNSKEY-RRSET")
		case <-time.After(2 * time.Second):
			return "", errors.New("SyncQ full, SYNC-DNSKEY-RRSET not enqueued")
		}
	}
	msg := fmt.Sprintf("Key inventory refreshed for zone %s: %d keys (%d local, %d foreign)",
		mpzd.ZoneName, len(inv.Inventory), len(inv.Inventory)-nForeign, nForeign)
	if changed {
		msg += fmt.Sprintf(", SDE updated (%d adds, %d removes)", len(dskeyStatus.LocalAdds), len(dskeyStatus.LocalRemoves))
	}
	return msg, nil
}
