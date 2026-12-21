/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Agent distribution management API endpoints
 */
package tdnsmp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	transport "github.com/johanix/tdns-transport/v2/transport"
	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

// Type aliases: AgentDistribPost, DistributionSummary, AgentDistribResponse, PeerInfo
// are defined as aliases in types.go

// distribOpTarget is the peer "distrib op --to" names, as the peer registry
// keys it: trimmed, folded and with its trailing dot (#287). combiner is true
// for the bare keyword "combiner", in any case; "combiner." is a peer's name.
func distribOpTarget(to string) (fqdn string, combiner bool) {
	to = strings.TrimSpace(to)
	return canonicalName(to), strings.EqualFold(to, "combiner") // not-a-name: the keyword
}

func (conf *Config) APIagentDistrib(cache *DistributionCache) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		decoder := json.NewDecoder(r.Body)
		var req AgentDistribPost
		err := decoder.Decode(&req)
		if err != nil {
			lgApi.Warn("error decoding request", "handler", "agentDistrib", "err", err)
			http.Error(w, fmt.Sprintf("Invalid request format: %v", err), http.StatusBadRequest)
			return
		}

		lgApi.Debug("received /agent/distrib request", "cmd", req.Command, "from", r.RemoteAddr)

		resp := AgentDistribResponse{
			Time: time.Now(),
		}

		handledManually := false
		defer func() {
			if !handledManually {
				w.Header().Set("Content-Type", "application/json")
				sanitizedResp := tdns.SanitizeForJSON(resp)
				err := json.NewEncoder(w).Encode(sanitizedResp)
				if err != nil {
					lgApi.Error("json encode failed", "handler", "agentDistrib", "err", err)
				}
			}
		}()

		// Role-independent commands (peer-list, peer-zones,
		// zone-agents) — dispatched via the shared helper, also
		// used by APIauditorDistrib.
		if handled, writeHandled, msg, data, errMsg, agents := handleSharedDistribCommand(conf, w, req.Command, req.Zone, resp.Time); handled {
			if writeHandled {
				handledManually = true
				return
			}
			if errMsg != "" {
				resp.Error = true
				resp.ErrorMsg = errMsg
				return
			}
			resp.Msg = msg
			if data != nil {
				resp.Data = data
			}
			if agents != nil {
				resp.Agents = agents
			}
			return
		}

		// Commands below this point require cache
		if cache == nil {
			resp.Error = true
			resp.ErrorMsg = "Distribution cache not configured"
			return
		}

		switch req.Command {
		case "stamps":
			// Each distribution's stamps per recipient (plan S5b): this
			// agent's at its latest send, the recipient's at its latest
			// confirmation; over both mechanisms
			var rows []DistributionStamps
			if tm := conf.InternalMp.MPTransport; tm != nil {
				rows = tm.stamps.distributionStamps(req.Zone)
			}
			for _, r := range rows {
				resp.Data = append(resp.Data, r)
			}
			resp.Msg = fmt.Sprintf("%d distribution(s) with stamps", len(rows))

		case "list":
			// List all distributions from this agent
			senderID := string(conf.MpConfig().Identity)
			infos := cache.List(senderID)

			summaries := make([]*DistributionSummary, 0, len(infos))
			distIDs := make([]string, 0, len(infos))

			for _, info := range infos {
				summary := &DistributionSummary{
					DistributionID: info.DistributionID,
					SenderID:       info.SenderID,
					ReceiverID:     info.ReceiverID,
					Operation:      info.Operation,
					ContentType:    info.ContentType,
					State:          info.State,
					PayloadSize:    info.PayloadSize,
					CreatedAt:      info.CreatedAt.Format(time.RFC3339),
				}
				if info.CompletedAt != nil {
					summary.CompletedAt = info.CompletedAt.Format(time.RFC3339)
				}
				summaries = append(summaries, summary)
				distIDs = append(distIDs, info.DistributionID)
			}

			resp.Summaries = summaries
			resp.Distributions = distIDs
			resp.Msg = fmt.Sprintf("Found %d distribution(s)", len(summaries))

		case "purge":
			// Delete distributions
			var deleted int
			if req.Force {
				deleted = cache.PurgeAll()
				resp.Msg = fmt.Sprintf("Purged %d distribution(s) (force mode)", deleted)
			} else {
				// Purge completed distributions older than 5 minutes
				deleted = cache.PurgeCompleted(5 * time.Minute)
				resp.Msg = fmt.Sprintf("Purged %d completed distribution(s)", deleted)
			}

		case "op":
			// Run operation toward a peer: distrib op {operation} --to {identity}
			toFqdn, toCombiner := distribOpTarget(req.To)
			if req.Op == "" || toFqdn == "" {
				resp.Error = true
				resp.ErrorMsg = "op and to are required (e.g. op=ping, to=combiner)"
				return
			}
			opName := strings.TrimSpace(strings.ToLower(req.Op)) // not-a-name: an operation name

			switch opName {
			case "ping":
				// The transport the operator named, and that one only: --api
				// or --dns (the default). A name of neither is refused, not
				// read as dns.
				var useAPI bool
				switch strings.TrimSpace(strings.ToLower(req.PingTransport)) { // not-a-name: a transport name
				case "", "dns":
				case "api":
					useAPI = true
				default:
					resp.Error = true
					resp.ErrorMsg = fmt.Sprintf("unknown ping_transport %q (use dns or api)", req.PingTransport)
					return
				}
				if toCombiner {
					pingResp := doPeerPing(conf, toFqdn, useAPI)
					resp.Error = pingResp.Error
					resp.ErrorMsg = pingResp.ErrorMsg
					resp.Msg = pingResp.Msg
				} else {
					// Ping to a peer agent, looked up by FQDN identity (discovered if
					// unknown), over the transport named, as to the combiner (pingOn).
					if conf.InternalMp.TransportManager == nil {
						resp.Error = true
						resp.ErrorMsg = "TransportManager not configured"
						return
					}
					peer, ok := conf.InternalMp.TransportManager.PeerRegistry.Get(toFqdn)
					if !ok {
						// DNS-42: Authorization check BEFORE discovery
						authorized, reason := conf.InternalMp.MPTransport.IsPeerAuthorized(toFqdn, "")
						if !authorized {
							resp.Error = true
							resp.ErrorMsg = fmt.Sprintf("peer %q is not authorized", req.To)
							lgApi.Warn("rejected discovery for unauthorized agent", "agent", toFqdn, "reason", reason)
							return
						}

						// Attempt dynamic discovery for authorized but unknown agents
						lgApi.Info("agent not in PeerRegistry, attempting discovery", "agent", toFqdn, "reason", reason)
						discoveryCtx, discoveryCancel := context.WithTimeout(r.Context(), 10*time.Second)
						defer discoveryCancel()

						discErr := conf.InternalMp.MPTransport.DiscoverAndRegisterAgent(discoveryCtx, toFqdn)
						if discErr != nil {
							resp.Error = true
							resp.ErrorMsg = fmt.Sprintf("peer %q not found and discovery failed", req.To)
							lgApi.Warn("peer discovery failed", "peer", toFqdn, "err", discErr)
							return
						}

						// Try to get peer again after discovery
						peer, ok = conf.InternalMp.TransportManager.PeerRegistry.Get(toFqdn)
						if !ok {
							resp.Error = true
							resp.ErrorMsg = fmt.Sprintf("peer %q discovered but not registered properly", req.To)
							return
						}
						lgApi.Info("discovered and registered agent", "agent", toFqdn)
					}
					ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
					defer cancel()
					msg, err := pingOn(ctx, conf.InternalMp.TransportManager, peer, useAPI, conf.pingOverDNSAllowed(peer.ID))
					if err != nil {
						resp.Error = true
						resp.ErrorMsg = fmt.Sprintf("ping to %s: %v", toFqdn, err)
						return
					}
					resp.Msg = msg
				}
			default:
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("unknown operation %q (supported: ping)", req.Op)
			}

		case "discover":
			// Discover agent contact information via DNS
			if req.AgentId == "" {
				resp.Error = true
				resp.ErrorMsg = "agent_id is required for discover command"
				return
			}
			if conf.InternalMp.TransportManager == nil {
				resp.Error = true
				resp.ErrorMsg = "TransportManager not configured"
				return
			}

			agentId := strings.TrimSpace(req.AgentId)
			agentFqdn := dns.Fqdn(agentId)

			// DNS-42: Authorization check BEFORE discovery
			authorized, reason := conf.InternalMp.MPTransport.IsPeerAuthorized(agentFqdn, "")
			if !authorized {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("agent %q is not authorized", agentId)
				lgApi.Warn("rejected discovery for unauthorized agent", "agent", agentFqdn, "reason", reason)
				return
			}

			lgApi.Info("starting discovery", "agent", agentId, "reason", reason)

			discoveryCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			defer cancel()

			err := conf.InternalMp.MPTransport.DiscoverAndRegisterAgent(discoveryCtx, agentFqdn)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = "discovery failed"
				lgApi.Warn("agent discovery failed", "agent", agentFqdn, "err", err)
				return
			}

			// Get the peer to return discovery information
			peer, ok := conf.InternalMp.TransportManager.PeerRegistry.Get(dns.Fqdn(agentId))
			if !ok {
				resp.Error = true
				resp.ErrorMsg = "agent discovered but not found in registry"
				return
			}

			// Build discovery result for response
			discoveryInfo := map[string]interface{}{
				"identity": peer.ID,
			}
			if apiURI := peer.GetAPIEndpoint(); apiURI != "" {
				discoveryInfo["api_uri"] = apiURI
			}
			// The API's address and the DNS carrier's, each on its own: a
			// peer that offers only the API has no DNS address.
			if addr := peer.MechanismAddress("API"); addr != nil {
				discoveryInfo["api_address"] = addr.HostPort()
			}
			if dnsURI := peer.GetDNSEndpoint(); dnsURI != "" {
				discoveryInfo["dns_uri"] = dnsURI
			}
			if addr := peer.DNSCarrierAddress(); addr != nil {
				discoveryInfo["dns_address"] = addr.HostPort()
			}
			discoveryInfo["state"] = peer.GetState().String()
			discoveryInfo["preferred_transport"] = peer.GetPreferredTransport()

			// Return result through handledManually
			respMap := tdns.SanitizeForJSON(resp).(AgentDistribResponse)
			w.Header().Set("Content-Type", "application/json")

			fullResp := map[string]interface{}{
				"time":      respMap.Time,
				"msg":       fmt.Sprintf("Successfully discovered agent %s", agentId),
				"error":     false,
				"discovery": discoveryInfo,
			}

			handledManually = true
			json.NewEncoder(w).Encode(fullResp)
			return

		default:
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Unknown command: %s", req.Command)
		}
	}
}

// ListKnownPeers returns all peers that have working keys established
func ListKnownPeers(conf *Config) []PeerInfo {
	var peers []PeerInfo
	mp := conf.MpConfig()

	// For combiners: list all configured agents
	if mp != nil && len(mp.Agents) > 0 {
		for _, agent := range mp.Agents {
			peerID := agent.Identity
			if peerID == "" {
				peerID = agent.Address
			}
			peerInfo := PeerInfo{
				PeerID:      peerID,
				PeerType:    "agent",
				Transport:   "DNS",
				Address:     agent.Address,
				CryptoType:  "JOSE",
				DistribSent: 0,
			}
			peers = append(peers, peerInfo)
		}
		return peers
	}

	// For agents: list remote agents from AgentRegistry
	seen := make(map[string]bool)
	for _, p := range peers {
		seen[p.PeerID+":"+p.Transport] = true
	}
	if conf.InternalMp.AgentRegistry != nil {
		ar := conf.InternalMp.AgentRegistry

		ar.S.IterCb(func(agentID AgentId, agent *Agent) {
			agentIDFqdn := dns.Fqdn(string(agent.ID))

			isCombiner := false
			if mp.Combiner != nil && mp.Combiner.Identity != "" {
				isCombiner = string(agent.ID) == mp.Combiner.Identity ||
					dns.Fqdn(string(agent.ID)) == dns.Fqdn(mp.Combiner.Identity)
			} else {
				isCombiner = agent.ID == "combiner"
			}

			isSigner := false
			if mp.Signer != nil && mp.Signer.Identity != "" {
				isSigner = string(agent.ID) == mp.Signer.Identity ||
					dns.Fqdn(string(agent.ID)) == dns.Fqdn(mp.Signer.Identity)
			}

			peerType := "agent"
			switch {
			case isCombiner:
				peerType = "combiner"
			case isSigner:
				peerType = "signer"
			case ar.auditsOnly(agent.ID):
				peerType = "auditor"
			}

			// LEGACY == derived participations == 0 (not stored agent.Zones).
			zeroParticipations := len(ar.sharedParticipantZones(agent.ID)) == 0

			// Add API transport entry when this mechanism is in use
			if agent.ApiMethod {
				key := agentIDFqdn + ":API"
				if !seen[key] {
					seen[key] = true

					// S1b/Phase 2: the connection State is read from the
					// canonical transport.Peer (decayed per-mechanism). A peer
					// not yet in the PeerRegistry shows NEEDED — the
					// AgentDetails fallback is gone with the struct.
					var apiPeer *transport.Peer
					if conf.InternalMp.TransportManager != nil {
						if p, ok := conf.InternalMp.TransportManager.PeerRegistry.Get(agentIDFqdn); ok {
							apiPeer = p
						}
					}
					effectiveState := AgentStateNeeded
					if apiPeer != nil {
						if st, ok := apiPeer.MechanismEffectiveState("API"); ok {
							effectiveState = transportToAgentState(st)
						}
					}
					if !isCombiner && !isSigner && zeroParticipations && (effectiveState == AgentStateOperational || effectiveState == AgentStateIntroduced || effectiveState == AgentStateKnown) {
						effectiveState = AgentStateLegacy
					}

					// S2: address fields from the canonical transport.Peer.
					var apiURI string
					var apiPort uint16
					var apiAddrs []string
					if apiPeer != nil {
						apiURI = apiPeer.GetAPIEndpoint()
						if a := apiPeer.MechanismAddress("API"); a != nil {
							apiPort = a.Port
							apiAddrs = []string{a.Host}
						} else {
							apiAddrs = nil
						}
					}
					apiAddr := apiURI
					if apiAddr == "" {
						apiAddr = "-"
					}
					// Phase 2.5: crypto presence from transport.Peer's slots.
					hasTLSA := apiPeer != nil && apiPeer.HasMechanismTLSA("API")
					peerInfo := PeerInfo{
						PeerID:      agentIDFqdn,
						PeerType:    peerType,
						Transport:   "API",
						Address:     apiAddr,
						CryptoType:  "TLS",
						DistribSent: 0,
						APIUri:      apiURI,
						Port:        apiPort,
						Addresses:   apiAddrs,
						HasTLSA:     hasTLSA,
						State:       AgentStateToString[effectiveState],
					}
					if apiPeer != nil {
						peerInfo.ContactInfo = apiPeer.MechanismContactInfo("API")
						peerInfo.setDiscovery(apiPeer, "API")
						s := apiPeer.Stats.GetDetailedStats()
						peerInfo.HelloSent = s.HelloSent
						peerInfo.HelloReceived = s.HelloReceived
						peerInfo.BeatSent = s.BeatSent
						peerInfo.BeatReceived = s.BeatReceived
						peerInfo.SyncSent = s.SyncSent
						peerInfo.SyncReceived = s.SyncReceived
						peerInfo.PingSent = s.PingSent
						peerInfo.PingReceived = s.PingReceived
						peerInfo.TotalSent = s.TotalSent
						peerInfo.TotalReceived = s.TotalReceived
						peerInfo.DistribSent = int(s.TotalReceived)
						if !s.LastUsed.IsZero() {
							peerInfo.LastUsed = s.LastUsed
						}
						lgApi.Debug("peer stats", "peer", agentIDFqdn, "lastUsed", s.LastUsed.Format("15:04:05"), "sent", s.TotalSent, "received", s.TotalReceived)
					} else {
						lgApi.Debug("peer not found in PeerRegistry", "peer", agentIDFqdn)
					}
					peers = append(peers, peerInfo)
				}
			}

			// Add DNS transport entry when this mechanism is in use
			if agent.DnsMethod {
				key := agentIDFqdn + ":DNS"
				if !seen[key] {
					seen[key] = true

					// S1b/Phase 2: connection State from the canonical
					// transport.Peer (decayed per-mechanism); NEEDED when the
					// peer is not yet in the PeerRegistry.
					var dnsPeer *transport.Peer
					if conf.InternalMp.TransportManager != nil {
						if p, ok := conf.InternalMp.TransportManager.PeerRegistry.Get(agentIDFqdn); ok {
							dnsPeer = p
						}
					}
					effectiveState := AgentStateNeeded
					if dnsPeer != nil {
						if st, ok := dnsPeer.MechanismEffectiveState("DNS"); ok {
							effectiveState = transportToAgentState(st)
						}
					}
					if !isCombiner && !isSigner && zeroParticipations && (effectiveState == AgentStateOperational || effectiveState == AgentStateIntroduced || effectiveState == AgentStateKnown) {
						effectiveState = AgentStateLegacy
					}

					// S2: address fields from the canonical transport.Peer.
					// dnsURI = display URL (DNSEndpoint); dnsPort/dnsAddrs = the address
					// the DNS carrier dials. AgentDetails fallback only when the peer
					// is not yet in the PeerRegistry.
					var dnsURI string
					var dnsPort uint16
					var dnsAddrs []string
					if dnsPeer != nil {
						dnsURI = dnsPeer.GetDNSEndpoint()
						if a := dnsPeer.DNSCarrierAddress(); a != nil {
							dnsPort = a.Port
							dnsAddrs = []string{a.Host}
						} else {
							dnsAddrs = nil
						}
					}
					dnsAddr := dnsURI
					if dnsAddr == "" {
						dnsAddr = "-"
					}
					// Phase 2.5: crypto from transport.Peer's per-mechanism slots.
					var jwkData, keyAlgorithm string
					var hasKEY bool
					if dnsPeer != nil {
						jwkData, keyAlgorithm = dnsPeer.MechanismJWK("DNS")
						hasKEY = dnsPeer.MechanismKeyRR("DNS") != nil
					}
					peerInfo := PeerInfo{
						PeerID:       agentIDFqdn,
						PeerType:     peerType,
						Transport:    "DNS",
						Address:      dnsAddr,
						CryptoType:   "JOSE",
						DistribSent:  0,
						DNSUri:       dnsURI,
						Port:         dnsPort,
						Addresses:    dnsAddrs,
						JWKData:      jwkData,
						KeyAlgorithm: keyAlgorithm,
						HasJWK:       jwkData != "",
						HasKEY:       hasKEY,
						State:        AgentStateToString[effectiveState],
					}
					if dnsPeer != nil {
						peerInfo.ContactInfo = dnsPeer.MechanismContactInfo("DNS")
						peerInfo.setDiscovery(dnsPeer, "DNS")
						s := dnsPeer.Stats.GetDetailedStats()
						peerInfo.HelloSent = s.HelloSent
						peerInfo.HelloReceived = s.HelloReceived
						peerInfo.BeatSent = s.BeatSent
						peerInfo.BeatReceived = s.BeatReceived
						peerInfo.SyncSent = s.SyncSent
						peerInfo.SyncReceived = s.SyncReceived
						peerInfo.PingSent = s.PingSent
						peerInfo.PingReceived = s.PingReceived
						peerInfo.TotalSent = s.TotalSent
						peerInfo.TotalReceived = s.TotalReceived
						peerInfo.DistribSent = int(s.TotalReceived)
						if !s.LastUsed.IsZero() {
							peerInfo.LastUsed = s.LastUsed
						}
						lgApi.Debug("peer stats", "peer", agentIDFqdn, "lastUsed", s.LastUsed.Format("15:04:05"), "sent", s.TotalSent, "received", s.TotalReceived)
					} else {
						lgApi.Debug("peer not found in PeerRegistry", "peer", agentIDFqdn)
					}
					peers = append(peers, peerInfo)
				}
			}
		})
	}

	// Add agents from authorized_peers that haven't been discovered yet
	if mp != nil && len(mp.AuthorizedPeers) > 0 {
		for _, peerID := range mp.AuthorizedPeers {
			peerIDFqdn := dns.Fqdn(peerID)

			alreadyListed := false
			for _, p := range peers {
				if p.PeerID == peerIDFqdn {
					alreadyListed = true
					break
				}
			}

			if !alreadyListed {
				peerInfo := PeerInfo{
					PeerID:      peerIDFqdn,
					PeerType:    "agent",
					Transport:   "-",
					Address:     "-",
					CryptoType:  "-",
					State:       "CONFIG",
					ContactInfo: "config only",
					DistribSent: 0,
				}
				if conf.InternalMp.TransportManager != nil {
					if peer, ok := conf.InternalMp.TransportManager.PeerRegistry.Get(peerIDFqdn); ok {
						s := peer.Stats.GetDetailedStats()
						peerInfo.HelloSent = s.HelloSent
						peerInfo.HelloReceived = s.HelloReceived
						peerInfo.BeatSent = s.BeatSent
						peerInfo.BeatReceived = s.BeatReceived
						peerInfo.SyncSent = s.SyncSent
						peerInfo.SyncReceived = s.SyncReceived
						peerInfo.PingSent = s.PingSent
						peerInfo.PingReceived = s.PingReceived
						peerInfo.TotalSent = s.TotalSent
						peerInfo.TotalReceived = s.TotalReceived
						peerInfo.DistribSent = int(s.TotalReceived)
						if !s.LastUsed.IsZero() {
							peerInfo.LastUsed = s.LastUsed
						}
						lgApi.Debug("config-only peer stats", "peer", peerIDFqdn, "lastUsed", s.LastUsed.Format("15:04:05"), "sent", s.TotalSent, "received", s.TotalReceived)
					}
				}
				peers = append(peers, peerInfo)
			}
		}
	}

	// Add all peers from PeerRegistry that we haven't listed yet
	if conf.InternalMp.TransportManager != nil {
		allPeersFromRegistry := conf.InternalMp.TransportManager.PeerRegistry.All()
		for _, peer := range allPeersFromRegistry {
			peerID := peer.ID

			alreadyListed := false
			for _, p := range peers {
				if p.PeerID == peerID {
					alreadyListed = true
					break
				}
			}

			if !alreadyListed {
				s := peer.Stats.GetDetailedStats()

				state := "UNKNOWN"
				if s.TotalReceived > 0 || s.TotalSent > 0 {
					if s.BeatReceived > 0 || s.BeatSent > 0 {
						state = "CONTACTED"
					} else if s.HelloReceived > 0 || s.HelloSent > 0 {
						state = "HELLO"
					} else {
						state = "CONTACTED"
					}
				}

				peerInfo := PeerInfo{
					PeerID:        peerID,
					PeerType:      "agent",
					Transport:     "-",
					Address:       "-",
					CryptoType:    "-",
					State:         state,
					ContactInfo:   "peer registry only",
					HelloSent:     s.HelloSent,
					HelloReceived: s.HelloReceived,
					BeatSent:      s.BeatSent,
					BeatReceived:  s.BeatReceived,
					SyncSent:      s.SyncSent,
					SyncReceived:  s.SyncReceived,
					PingSent:      s.PingSent,
					PingReceived:  s.PingReceived,
					TotalSent:     s.TotalSent,
					TotalReceived: s.TotalReceived,
					DistribSent:   int(s.TotalReceived),
				}
				if !s.LastUsed.IsZero() {
					peerInfo.LastUsed = s.LastUsed
				}

				peers = append(peers, peerInfo)
				lgApi.Debug("added peer from PeerRegistry only", "peer", peerID, "state", state, "sent", s.TotalSent, "received", s.TotalReceived)
			}
		}
	}

	return peers
}

// listPeerSharedZones returns shared zones for each peer agent
func listPeerSharedZones(conf *Config) []interface{} {
	data := make([]interface{}, 0)
	mp := conf.MpConfig()

	if conf.InternalMp.AgentRegistry == nil {
		return data
	}

	conf.InternalMp.AgentRegistry.S.IterCb(func(agentID AgentId, agent *Agent) {
		agent.Mu.RLock()
		identity := agent.ID
		agent.Mu.RUnlock()

		// The state the transport's per-mechanism store derives: the same
		// source `peer list` and gossip read.
		state := conf.InternalMp.AgentRegistry.effectiveAgentState(identity)

		// Skip combiner
		if mp != nil && mp.Combiner != nil {
			combinerID := mp.Combiner.Identity
			if combinerID == "" {
				combinerID = "combiner"
			}
			if dns.Fqdn(string(identity)) == dns.Fqdn(combinerID) {
				return
			}
		}

		// Shared zones are derived from participants, not stored agent.Zones.
		zoneNames := conf.InternalMp.AgentRegistry.sharedParticipantZones(identity)

		zoneDetails := make([]map[string]interface{}, 0, len(zoneNames))
		for _, zoneName := range zoneNames {
			zoneInfo := map[string]interface{}{
				"name": string(zoneName),
			}

			if zd, exists := Zones.Get(string(zoneName)); exists {
				if soa, err := zd.GetSOA(); err == nil {
					zoneInfo["serial"] = soa.Serial
				}
			}

			zoneDetails = append(zoneDetails, zoneInfo)
		}

		entry := map[string]interface{}{
			"peer_id": string(identity),
			"zones":   zoneDetails,
			"state":   AgentStateToString[state],
		}
		data = append(data, entry)
	})

	return data
}

// listAgentsForZone returns peer agents that are members of a specific zone
func listAgentsForZone(conf *Config, zoneName string) []string {
	agents := make([]string, 0)
	mp := conf.MpConfig()

	if conf.InternalMp.AgentRegistry == nil {
		return agents
	}

	members := participantFQDNSet(zoneName, instructionsFor(ZoneName(zoneName)))
	conf.InternalMp.AgentRegistry.S.IterCb(func(agentID AgentId, agent *Agent) {
		identity := agent.ID

		// Skip combiner
		if mp != nil && mp.Combiner != nil {
			combinerID := mp.Combiner.Identity
			if combinerID == "" {
				combinerID = "combiner"
			}
			if dns.Fqdn(string(identity)) == dns.Fqdn(combinerID) {
				return
			}
		}

		if members.has(string(identity)) {
			agents = append(agents, string(identity))
		}
	})

	return agents
}
