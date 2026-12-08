/*
 * Copyright (c) 2025 Johan Stenstam, johani@johani.org
 *
 * Transport integration for HsyncEngine.
 * Bridges the transport abstraction package with the existing hsyncengine.
 */

package tdnsmp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/johanix/tdns-transport/v2/transport"
	tdns "github.com/johanix/tdns/v2"
	"github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

var lgTransport = tdns.Logger("transport")
var lgConnRetry = tdns.Logger("conn-retry")

// MPTransportBridge manages multiple transports for agent communication.
// MPTransportBridge aggregates MP-specific transport state and methods.
// It holds a reference to the generic transport.TransportManager and
// adds multi-provider functionality (message routing, authorization,
// agent discovery, DNSKEY propagation, reliable delivery wrappers).
type MPTransportBridge struct {
	role                        string // agent|auditor|signer|combiner (D3: selects the startup wiring)
	beatInterval                uint32 // D2: LivenessInterval stamped on discovered agent peers
	*transport.TransportManager        // generic (fields promoted via embedding)

	agentRegistry *AgentRegistry
	msgQs         *MsgQs

	// keyAsks: the requests out for a zone's SIG(0) key or a serial of its
	// instructions, whose answers are let in (keyHandOverAdmits)
	keyAsks keyAskTable
	// rollKEYs: the new KEY of each roll of a zone's SIG(0) key this agent
	// runs, and its recipients' final words (plan S17a)
	rollKEYs rollKEYBook
	// keyPurges: the drops of KEYs held under another name asked of this
	// agent's combiner, until they are made (plan S17a)
	keyPurges keyPurgeBook

	// catchUp is the agent's catch-up tracker (catchup.go), as
	// conf.InternalMp.CatchUp; nil on every other role.
	catchUp *catchUpTracker
	// stamps is what the agent or the auditor tells of its zones'
	// instructions in its beats, and what its members tell (instr_stamp.go);
	// nil on the combiner and the signer.
	stamps *stampTable

	// SupportedMechanisms lists active transports ("api", "dns")
	SupportedMechanisms []string

	// combinerID is the AgentId of the combiner (from config), used by EnqueueForCombiner.
	combinerID AgentId
	// combinerConfigured: the agent's config names a combiner; combinerID
	// has a default either way (ownCombiner).
	combinerConfigured bool

	// signerID is the identity of the local signer (tdns-auth) for KEYSTATE signaling.
	signerID string
	// signerAddress is the DNS address (host:port) of the local signer.
	signerAddress string

	// pendingDnskeyPropagations tracks DNSKEY distributions awaiting confirmation from all remote agents.
	// Key: distributionID. When all expected agents confirm, KEYSTATE "propagated" is sent to signer.
	pendingDnskeyPropagations map[string]*PendingDnskeyPropagation
	dnskeyPropMu              sync.Mutex
	// supersededBy: a DNSKEY propagation that a resend of its keys took
	// over (foldIntoResend), to the resend's distribution ID, so that a late
	// answer to it still counts there. Under dnskeyPropMu.
	supersededBy map[string]supersession
	// answersSent: the answers to requests for a zone's state that this
	// agent sent, by distribution ID, with the keys of their DNSKEY
	// operation (noteCatchUpAnswer); answerTo: the distribution ID of the
	// latest one per zone and asker, the only one remembered. Under
	// dnskeyPropMu.
	answersSent map[string]*sentAnswer
	answerTo    map[ZoneName]map[AgentId]string
	// what the other providers said about their keys, per zone and
	// sending agent, for our signer (tdns-mp #58)
	foreignKeyStatesMu sync.Mutex
	foreignKeyStates   map[ZoneName]map[AgentId][]core.KeyState
	// the DNSKEY records the same providers' operations carried, under the
	// same lock: with the key states they are the DS set of a zone our own
	// signer does not own (design Amendment 2, mp_s5_computed_ds.go)
	foreignDnskeys map[ZoneName]map[AgentId][]*dns.DNSKEY
	// onKeyInventory records an inventory that answered this agent's own
	// request as a pushed one is recorded (Config.noteKeyInventory); set
	// where the agent's bridge is made. False: an older inventory than the
	// one recorded, not recorded.
	onKeyInventory    func(ctx context.Context, zd *MPZoneData, msg *KeystateInventoryMsg) bool
	foreignSilentSaid map[ZoneName]string // the silent agents last logged, per zone

	// authorizedPeers returns the list of peer identities authorized via config.
	// Injected at config time; role-specific (each role provides its own list).
	authorizedPeers func() []string

	// messageRetention returns retention seconds for a given message type.
	// Used by distribution cache for expiration. If nil, default retention is used.
	messageRetention func(operation string) int

	// getImrEngine returns the IMR resolver for DNS-based agent discovery (optional).
	// Uses a closure because ImrEngine starts asynchronously after TM creation.
	getImrEngine func() *Imr

	// getZone returns zone data by name. Injected to avoid coupling to global Zones.
	// Used by HSYNC3-based authorization in agent_authorization.go.
	getZone func(name string) (*tdns.ZoneData, bool)
	// getZoneNames returns all known zone names. Same purpose as getZone.
	getZoneNames func() []string

	keystateRfiMu    sync.Mutex
	keystateRfiState map[string]chan *KeystateInventoryMsg // key: zone name

	// refusedHellos is, per peer, the run of our DNS hellos and beats that
	// the peer has refused and when the peer was last looked up past the
	// resolver's cache (noteRefused, freshLookupDue, agent_discovery.go).
	refusedHellosMu sync.Mutex
	refusedHellos   map[string]*refusedHellos
	// rediscoveryInterval is the least time between two such lookups of one
	// peer; zero means peerRediscoveryInterval.
	rediscoveryInterval time.Duration
	// noRoleTimeout is how long a DNSKEY distribution waits for a member
	// with no vote (multi-provider.transitions.no-role-timeout, plan S12);
	// zero means its default.
	noRoleTimeout time.Duration

	// confirmFallbackLogged is, per peer and mechanism, when a confirmation
	// that failed on that mechanism and went on the other was last logged
	// loudly (noteConfirmFallback).
	confirmFallbackMu     sync.Mutex
	confirmFallbackLogged map[string]time.Time

	// handover is the agent's side of the hand-over to its combiner
	// (acting_handover.go, plan S10), which EnqueueForCombiner's gate asks;
	// nil on every other role and on an agent with no combiner.
	handover *handoverTracker
	// notYets: this agent's distributions that a peer answered "not yet",
	// to be sent again once the two are in step (instr_receive.go, plan
	// S8).
	notYets notYetBook
}

func (tm *MPTransportBridge) setKeystateRfi(zone string, ch chan *KeystateInventoryMsg) {
	tm.keystateRfiMu.Lock()
	defer tm.keystateRfiMu.Unlock()
	if tm.keystateRfiState == nil {
		tm.keystateRfiState = make(map[string]chan *KeystateInventoryMsg)
	}
	tm.keystateRfiState[zone] = ch
}

func (tm *MPTransportBridge) deleteKeystateRfi(zone string) {
	tm.keystateRfiMu.Lock()
	defer tm.keystateRfiMu.Unlock()
	delete(tm.keystateRfiState, zone)
}

// isTransportReady reports whether the named mechanism on the canonical
// transport.Peer is in a state where the peer can receive app messages — the
// same handshaked-state OR as the beat send gates. Reads the RAW (non-decayed)
// mechanism state via mechStateForGate: readiness is "have we handshaked", not
// liveness — the ReliableMessageQueue's own retry/backoff owns delivery
// failures, so DEGRADED/INTERRUPTED stay eligible. LEGACY needs no case here:
// it is the MP display overlay; at mechanism level such a peer reads
// OPERATIONAL.
func isTransportReady(peer *transport.Peer, mech string) bool {
	st, ok := mechStateForGate(peer, mech)
	if !ok {
		return false
	}
	switch st {
	case AgentStateOperational, AgentStateIntroduced,
		AgentStateDegraded, AgentStateInterrupted:
		return true
	default:
		return false
	}
}

// recipientTransportReady is the ReliableMessageQueue's IsRecipientReady
// predicate: the recipient must be a known agent AND have at least one
// handshaked mechanism on the canonical transport.Peer store. It must NOT
// read agent.{Api,Dns}Details.State — that sidecar stopped being written at
// END.0/D2.5, so gating on it deferred every queued message to an agent
// recipient until the 24h expiry (a reader the END.0 census missed).
func recipientTransportReady(ar *AgentRegistry, peers *transport.PeerRegistry, recipientID string) bool {
	if ar == nil {
		// Roles constructed without an AgentRegistry (combiner/signer) keep
		// the pre-existing always-ready behavior.
		return true
	}
	if _, exists := ar.S.Get(AgentId(recipientID)); !exists {
		return false
	}
	peer, ok := peers.Get(recipientID)
	if !ok {
		return false
	}
	// API counts only with a TLSA to check the peer against: a hello on
	// the unauthenticated /hello introduces API without one.
	return isTransportReady(peer, "DNS") || (isTransportReady(peer, "API") && peer.APIUsable())
}

func (tm *MPTransportBridge) getKeystateRfi(zone string) (chan *KeystateInventoryMsg, bool) {
	tm.keystateRfiMu.Lock()
	defer tm.keystateRfiMu.Unlock()
	ch, ok := tm.keystateRfiState[zone]
	return ch, ok
}

// MPTransportBridgeConfig holds configuration for creating a MPTransportBridge.
type MPTransportBridgeConfig struct {
	// Role selects the application verb set registered on the router
	// (C3): "agent", "auditor", "signer" or "combiner". Empty means agent.
	Role          string
	LocalID       string
	ControlZone   string
	APITimeout    time.Duration
	DNSTimeout    time.Duration
	AgentRegistry *AgentRegistry
	MsgQs         *MsgQs
	// BeatInterval is our beat interval towards agent peers (seconds); it
	// is stamped as LivenessInterval on every discovered agent peer (D2).
	// Zero keeps transport's default.
	BeatInterval uint32
	// ChunkMode: "edns0" or "query"; when "query", the transport keeps the
	// payload's records and answers CHUNK queries for them, and the NOTIFY
	// is sent without an EDNS0 payload.
	ChunkMode string
	// ChunkQueryEndpoint: for query mode, address (host:port) where agent answers CHUNK queries
	ChunkQueryEndpoint string
	// ChunkQueryEndpointInNotify: when true, include endpoint in NOTIFY (EDNS0 option 65005); when false, receiver uses static config (e.g. combiner.agents[].address)
	ChunkQueryEndpointInNotify bool
	// ChunkMaxSize: maximum data chunk size in bytes for PrepareDistributionChunks.
	// 0 = default (60000). Set small (e.g. 500) for fragmentation testing.
	ChunkMaxSize int

	// PayloadCrypto enables JWS/JWE encryption for CHUNK payloads (optional)
	// If set and Enabled, all outgoing CHUNK payloads will be encrypted and signed
	PayloadCrypto *transport.PayloadCrypto

	// DistributionCache: when set, outgoing CHUNK operations (ping, hello, etc.) are registered for "agent distrib list"
	DistributionCache *DistributionCache

	// SupportedMechanisms lists active transports ("api", "dns"); default: both if configured
	SupportedMechanisms []string

	// CombinerID is the identity of the combiner for this agent (from config).
	// Used by EnqueueForCombiner to know which AgentRegistry entry is the combiner.
	CombinerID string
	// CombinerConfigured says whether the agent's config names a combiner
	// (multi-provider.combiner). CombinerID is "combiner" when the config
	// gives no identity, whether or not it names a combiner: only a
	// configured one is the agent's own (hasLocalDaemons, isLocalDaemon).
	CombinerConfigured bool

	// SignerID is the identity of the local signer for KEYSTATE signaling (Phase 6).
	SignerID string
	// SignerAddress is the DNS address (host:port) of the local signer.
	SignerAddress string

	// AuthorizedPeers returns the list of peer identities authorized via config.
	// Called at runtime during authorization. Each role provides its own implementation.
	// If nil, only HSYNC-based and LEGACY-based authorization is used.
	AuthorizedPeers func() []string

	// MessageRetention returns retention seconds for a given message type (operation).
	// Used by distribution cache for expiration. If nil, default retention is used.
	MessageRetention func(operation string) int

	// GetImrEngine returns the IMR resolver for DNS-based agent discovery (optional).
	// Uses a closure because ImrEngine starts asynchronously after TM creation.
	// Only the agent needs this; combiner/signer/external apps pass nil.
	GetImrEngine func() *Imr

	// GetZone returns zone data by name. Injected to decouple from global Zones.
	// Only needed by roles that use HSYNC3-based authorization (agent).
	GetZone func(name string) (*tdns.ZoneData, bool)
	// GetZoneNames returns all known zone names.
	GetZoneNames func() []string

	// ClientCertFile and ClientKeyFile are the TLS client certificate presented when
	// connecting to peers' sync API servers. Required when peers enforce mutual TLS
	// (e.g. combiner/signer sync routers verify client cert against agent's TLSA record).
	ClientCertFile string
	ClientKeyFile  string
}

// NewTransportManager creates a new MPTransportBridge with both API and DNS transports.
func NewMPTransportBridge(cfg *MPTransportBridgeConfig) (*MPTransportBridge, error) {
	// Default to both transports if not specified (backward compatibility for tests)
	// Production configs MUST specify supported_mechanisms explicitly (validated at config load)
	supportedMechanisms := cfg.SupportedMechanisms
	if len(supportedMechanisms) == 0 {
		lgTransport.Warn("created without supported_mechanisms, defaulting to [api, dns]")
		supportedMechanisms = []string{"api", "dns"}
	}

	// Hoisted so the IsRecipientReady predicate can read the canonical
	// per-mechanism peer state (the literal below has no name to close over).
	peerRegistry := transport.NewPeerRegistry()

	tm := &MPTransportBridge{
		role:         cfg.Role,
		beatInterval: cfg.BeatInterval,
		TransportManager: &transport.TransportManager{
			PeerRegistry: peerRegistry,
			Router:       transport.NewDNSMessageRouter(),
			ReliableQueue: transport.NewReliableMessageQueue(&transport.ReliableMessageQueueConfig{
				IsRecipientReady: func(recipientID string) bool {
					return recipientTransportReady(cfg.AgentRegistry, peerRegistry, recipientID)
				},
			}),
			LocalID:     cfg.LocalID,
			ControlZone: cfg.ControlZone,
		},
		agentRegistry:             cfg.AgentRegistry,
		msgQs:                     cfg.MsgQs,
		SupportedMechanisms:       supportedMechanisms,
		combinerID:                AgentId(cfg.CombinerID),
		combinerConfigured:        cfg.CombinerConfigured,
		signerID:                  cfg.SignerID,
		signerAddress:             cfg.SignerAddress,
		pendingDnskeyPropagations: make(map[string]*PendingDnskeyPropagation),
		authorizedPeers:           cfg.AuthorizedPeers,
		messageRetention:          cfg.MessageRetention,
		getImrEngine:              cfg.GetImrEngine,
		getZone:                   cfg.GetZone,
		getZoneNames:              cfg.GetZoneNames,
	}

	// Always create API client transport — it's a pure HTTP client with no server-side
	// implications. An agent that only serves DNS can still act as an API client to
	// remote agents that serve API. supported_mechanisms controls the server role, not
	// the client role.
	apiTLSConfig := &tls.Config{
		// Self-signed certificates are the norm here: the transport checks
		// each peer's certificate against the peer's TLSA RRset (DANE-EE),
		// not against a CA.
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tls.VersionTLS13,
	}
	if cfg.ClientCertFile != "" || cfg.ClientKeyFile != "" {
		clientCert, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("API client certificate (cert %q, key %q): %w", cfg.ClientCertFile, cfg.ClientKeyFile, err)
		}
		apiTLSConfig.Certificates = []tls.Certificate{clientCert}
		lgTransport.Info("API client certificate loaded", "certFile", cfg.ClientCertFile)
	} else if tm.role == "" || tm.role == roleAgent || tm.role == roleAuditor {
		lgTransport.Warn("no API client certificate: every peer refuses this node's HTTPS (401), and each such send falls back to DNS")
	}
	// The resolver starts after the bridge: late-bound, for discovery and
	// for the TLSA checks.
	var getImr func() *transport.Imr
	if cfg.GetImrEngine != nil {
		getImrEngine := cfg.GetImrEngine
		getImr = func() *transport.Imr {
			mpImr := getImrEngine()
			if mpImr == nil || mpImr.Imr == nil {
				return nil
			}
			return &transport.Imr{Imr: mpImr.Imr}
		}
	}
	tm.APITransport = transport.NewAPITransport(&transport.APITransportConfig{
		LocalID:        cfg.LocalID,
		DefaultTimeout: cfg.APITimeout,
		TLSConfig:      apiTLSConfig,
		GetImr:         getImr,
	})
	// A peer's HTTPS client goes with the peer.
	peerRegistry.OnRemove = tm.APITransport.ForgetPeer
	lgTransport.Info("API client transport enabled")

	// The DNS transport is created when the DNS mechanism is supported, and
	// for an agent with a signer or combiner of its own whatever the
	// mechanisms: those two speak only DNS, so an agent's link to them is
	// DNS. supported_mechanisms governs what goes between agents (dnsWith).
	if cfg.ControlZone != "" && (tm.isTransportSupported("dns") || tm.hasLocalDaemons()) {
		dnsCfg := &transport.DNSTransportConfig{
			LocalID:                    cfg.LocalID,
			ControlZone:                cfg.ControlZone,
			Timeout:                    cfg.DNSTimeout,
			ChunkMode:                  cfg.ChunkMode,
			ChunkQueryEndpoint:         cfg.ChunkQueryEndpoint,
			ChunkQueryEndpointInNotify: cfg.ChunkQueryEndpointInNotify,
			ChunkMaxSize:               cfg.ChunkMaxSize,
			PayloadCrypto:              cfg.PayloadCrypto,
		}
		if cfg.DistributionCache != nil {
			cache := cfg.DistributionCache
			dnsCfg.DistributionAdd = func(qname string, senderID string, receiverID string, operation string, distributionID string, payloadSize int) {
				now := time.Now()

				// Calculate expiration time based on message type (operation)
				// Use config retention times with sensible defaults
				var retentionSecs int
				if tm.messageRetention != nil {
					retentionSecs = tm.messageRetention(operation)
				} else {
					var m MessageRetentionConf
					retentionSecs = m.GetRetentionForMessageType(operation)
				}
				expiresAt := now.Add(time.Duration(retentionSecs) * time.Second)

				cache.Add(qname, &DistributionInfo{
					DistributionID: distributionID,
					SenderID:       senderID,
					ReceiverID:     receiverID,
					Operation:      operation,
					ContentType:    "",
					State:          "pending",
					PayloadSize:    payloadSize,
					CreatedAt:      now,
					CompletedAt:    nil,
					ExpiresAt:      &expiresAt,
					QNAME:          qname,
				})
			}
			dnsCfg.DistributionMarkCompleted = func(qname string) { cache.MarkCompleted(qname) }
		}
		tm.DNSTransport = transport.NewDNSTransport(dnsCfg)
		if cfg.ChunkMode == "query" {
			// F2b: the transport owns the whole chunk chain; it serves the
			// records it stored when the receiver asks for them.
			if err := tm.DNSTransport.ServeChunkQueries(); err != nil {
				return nil, fmt.Errorf("serve CHUNK queries: %w", err)
			}
		}

		if tm.isTransportSupported("dns") {
			lgTransport.Info("DNS transport enabled")
		} else {
			lgTransport.Info("DNS transport enabled for this agent's own signer and combiner only: the DNS mechanism is not enabled between agents")
		}
	} else if cfg.ControlZone == "" {
		lgTransport.Info("DNS transport not configured (no control zone)")
	} else {
		lgTransport.Info("DNS transport disabled by configuration")
	}

	// The receive pipeline and the router serve both mechanisms (cleanup
	// step 5): a NOTIFY(CHUNK) enters through RouteViaRouter, an HTTPS
	// request through RouteAPIPayload, and one verb table answers both.
	// Without DNS the handler has no transport and fetches nothing by query.
	tm.ChunkHandler = transport.NewChunkNotifyHandler(
		cfg.ControlZone,
		cfg.LocalID,
		tm.DNSTransport,
	)
	tm.ChunkHandler.ParseApp = parseAppPayload // C5: the application parses its own payloads
	// Attach router to handler for new routing path
	tm.ChunkHandler.Router = tm.Router

	// In chunk_mode=query without EDNS0 CHUNK_QUERY_ENDPOINT, use configured peer address (e.g. agent.peers)
	tm.ChunkHandler.GetPeerAddress = peerAddressLookup(tm.PeerRegistry)

	// DoS mitigation: Check authorization BEFORE expensive operations (decryption, query fetch)
	tm.ChunkHandler.IsPeerAuthorized = func(senderID string, zone string) (bool, string) {
		return tm.IsPeerAuthorized(senderID, zone)
	}

	// Wire confirmation callback for reliable message queue and per-RR tracking
	tm.ChunkHandler.OnConfirmationReceived = func(c *transport.IncomingConfirmation) {
		distributionID, senderID, status, zone := c.DistributionID, c.PeerID, c.Status, c.Zone
		applied, removed, rejected, ignored := c.AppliedRecords, c.RemovedRecords, c.RejectedItems, c.IgnoredRecords
		lgTransport.Debug("confirmation received", "distributionID", distributionID, "sender", senderID, "nonce", c.Nonce)
		instr := confirmStamp(c.App) // the confirmer's stamp (S5b)
		// a peer at other instructions than the send has decided nothing
		// yet (rule 6, plan S8); judged before the confirmation is noted
		notYet := tm.notYetFrom(distributionID, senderID, status, c.Message, instr)
		tm.noteConfirmation(c, instr)

		// the queue's entry is settled whatever the answer: a "not yet" is
		// sent again when the two are in step, not as the old send
		if tm.ReliableQueue != nil {
			settleQueuedMessage(tm.ReliableQueue, distributionID, senderID, status)
		}

		// The combiner's word on a hand-over is the hand-over's alone, and
		// its refusal of an update sent under another serial is not final:
		// the update goes again (plan S10). It tells the serial it acts by
		// in "acting" (plan S8). What it removed on a word that was not
		// final is named in the final word (carried).
		if tm.combinerID != "" && core.EqualNames(dns.Fqdn(senderID), dns.Fqdn(string(tm.combinerID))) {
			handled, carried := tm.handover.confirmation(distributionID, status, confirmActing(c.App), removed)
			if handled {
				return
			}
			for _, rr := range carried {
				if !slices.Contains(removed, rr) {
					removed = append(slices.Clip(removed), rr)
				}
			}
			// its word on the drop of a KEY held under another name (plan
			// S17a), which no other peer can give; only now is it final
			tm.keyPurges.heard(distributionID, status.String(), c.Message, notYet)
		}
		// a recipient's word on a roll's new KEY (plan S17a); a word the
		// hand-over sends again has gone no further than the above
		tm.rollKEYs.heard(distributionID, senderID, status.String(), c.Message, notYet)
		if notYet {
			tm.noteNotYetAfter(ZoneName(zone), AgentId(senderID), distributionID, instr, notYetWait(c.Message))
		}

		// Phase 6: Check if this confirmation is for a pending DNSKEY propagation
		var rejItems []RejectedItemInfo
		for _, ri := range rejected {
			rejItems = append(rejItems, RejectedItemInfo{Record: ri.Record, Reason: ri.Reason})
		}
		tm.processDnskeyConfirmation(distributionID, senderID, status.String(), append(append([]string(nil), applied...), removed...), ignored, rejItems, notYet, instr)

		// Forward per-RR detail to SynchedDataEngine
		if tm.msgQs != nil && tm.msgQs.Confirmation != nil {
			detail := &ConfirmationDetail{
				DistributionID: distributionID,
				Zone:           ZoneName(zone),
				Source:         senderID,
				Status:         status.String(),
				Message:        c.Message,
				AppliedRecords: applied,
				RemovedRecords: removed,
				RejectedItems:  rejItems,
				IgnoredRecords: ignored,
				Truncated:      c.Truncated,
				Instr:          instr,
				NotYet:         notYet,
				Timestamp:      time.Now(),
			}
			select {
			case tm.msgQs.Confirmation <- detail:
			default:
				lgTransport.Warn("confirmation channel full, dropping detail", "distributionID", distributionID)
			}
		}
	}

	// Wire remote confirmation callback (two-phase protocol: Phase 7).
	// When this agent's combiner confirms a sync that originated from another agent,
	// send the final confirmation back to the originating agent.
	if tm.msgQs != nil {
		tm.msgQs.OnRemoteConfirmationReady = func(detail *RemoteConfirmationDetail) {
			go func() {
				tm.sendRemoteConfirmation(detail)
				// The zone's auditors get a copy, whatever became of the
				// originator's (tdns-mp #152).
				tm.copyConfirmationToAuditors(detail)
			}()
		}
	}

	// Trigger discovery when we receive messages from authorized but undiscovered peers.
	// This is the "discovery kick" (Phase 4 gossip): when a beat arrives from a sender
	// whose verification key we don't have, flush IMR cache for that identity's discovery
	// names and retry. This unsticks the UNKNOWN→KNOWN transition when cached NXDOMAIN
	// is blocking discovery.
	tm.ChunkHandler.OnPeerDiscoveryNeeded = func(peerID string) {
		lgTransport.Info("discovery kick: flushing IMR cache and triggering discovery", "peer", peerID)
		tm.flushAndDiscover(peerID)
	}

	// Provide gossip for beat responses: when we receive a beat,
	// include our gossip state in the response so peers get
	// bidirectional state exchange on every beat round-trip.
	tm.ChunkHandler.GossipForPeer = func(peerID string) json.RawMessage {
		if tm.agentRegistry == nil || tm.agentRegistry.GossipStateTable == nil || tm.agentRegistry.ProviderGroupManager == nil {
			return nil
		}
		gossipMsgs := tm.agentRegistry.GossipStateTable.BuildGossipForPeer(
			peerID, tm.agentRegistry.ProviderGroupManager, tm.agentRegistry.LeaderElectionManager)
		if len(gossipMsgs) == 0 {
			return nil
		}
		data, _ := json.Marshal(gossipMsgs)
		return data
	}

	// Initialize router with handlers and middleware
	// Authorization and crypto are not router concerns: RouteViaRouter
	// runs them before the router is entered (cleanup plan, step 1).
	routerCfg := &transport.RouterConfig{
		PeerRegistry:  tm.PeerRegistry,
		VerboseStats:  false, // Set to true for verbose statistics logging
		Confirmations: true,
	}
	lgTransport.Debug("router config", "peerRegistry", routerCfg.PeerRegistry, "peerRegistryNil", routerCfg.PeerRegistry == nil)
	if err := transport.InitializeRouter(tm.Router, routerCfg); err != nil {
		return nil, fmt.Errorf("router initialization: %w", err)
	}
	if tm.role == "" {
		tm.role = roleAgent
	}
	// A half-registered verb table would look like a live process with
	// no application receive path; refuse to construct instead (the
	// signer and combiner already fail main_init on the same errors).
	if err := tm.RegisterAppVerbs(tm.Router, tm.role); err != nil {
		return nil, fmt.Errorf("application verb registration (%s): %w", tm.role, err)
	}
	tm.Router.Use(logConfirmationReceived)

	// Phase 2.6: the discovery-completion callback is now LIVE — transport's
	// RegisterDiscoveredPeer fires it after the process completes (it was
	// installed-but-never-invoked before; the ar-work happened inline in the
	// deleted RegisterDiscoveredAgent). MP's residue: materialize the *Agent
	// view and derive its capability flags from the per-mechanism discovery
	// outcome recorded on the peer (ContactInfo: "complete"/"partial" ⇒
	// mechanism offered, absent ⇒ not offered/not probed). The guarded KNOWN
	// promotions and preferred-transport derivation are kept here too —
	// idempotent after transport's own writes, and they keep the callback
	// self-sufficient for tests that drive it directly.
	tm.TransportManager.OnPeerDiscovered = func(peer *transport.Peer) {
		if tm.agentRegistry == nil {
			return
		}
		// A registration that held a transport peer since removed, or
		// replaced under its identity, does not speak for the identity: its
		// flags are not the current peer's.
		if reg := tm.TransportManager.PeerRegistry; reg != nil {
			if cur, ok := reg.Get(peer.ID); !ok || cur != peer {
				lgTransport.Debug("discovered peer is no longer the transport's peer for its identity, ignored", "peer", peer.ID)
				return
			}
		}
		// Discovery runs only for an identity that a zone names (design
		// 3.3). A discovery that completes for one no zone names any more
		// puts nothing in the registry and leaves the transport's peer as
		// it is: a peer named only by authorized_peers too. A peer the
		// engine holds already, kept for the hold time or found by the
		// operator, completes its discovery: nothing new is stored. The
		// removed object itself is never stored again: agentViewForIdentity
		// stores only a new peer.
		if !tm.zoneNamesPeer(peer.ID) && !tm.engineHolds(peer.ID) {
			lgTransport.Info("discovered peer is named by no zone this agent holds, not registered", "peer", peer.ID)
			return
		}
		agent := tm.agentRegistry.agentViewForIdentity(AgentId(peer.ID),
			tm.isTransportSupported("api"), tm.isTransportSupported("dns"))
		if agent == nil {
			return
		}
		apiOffered := peer.MechanismContactInfo("API") != ""
		dnsOffered := peer.MechanismContactInfo("DNS") != ""
		agent.Mu.Lock()
		agent.ApiMethod = apiOffered
		agent.DnsMethod = dnsOffered
		agent.Mu.Unlock()
		// D2: stamp our beat interval as the peer's liveness interval so
		// decay-on-read uses the real cadence, not transport's default.
		if tm.beatInterval > 0 {
			peer.SetLivenessInterval(tm.beatInterval)
		}

		// Promote each usable ("complete") mechanism to KNOWN, but never
		// regress one already past KNOWN (a re-discovery must not knock an
		// OPERATIONAL/INTRODUCED transport back down).
		anyUsable := false
		for _, name := range []string{"API", "DNS"} {
			if peer.MechanismContactInfo(name) != "complete" {
				continue
			}
			anyUsable = true
			if s, present := peer.MechanismRawState(name); !present || s < transport.PeerStateKnown {
				peer.SetMechanismState(name, transport.PeerStateKnown, "discovery complete")
			}
		}

		// Set preferred transport based on what's offered
		switch {
		case apiOffered && dnsOffered:
			peer.SetPreferredTransport("API")
			lgTransport.Info("agent has both API and DNS, preferring API", "agent", agent.ID)
		case apiOffered:
			peer.SetPreferredTransport("API")
		case dnsOffered:
			peer.SetPreferredTransport("DNS")
		}

		// Top-level State must agree with the per-mechanism truth:
		// EffectiveState() falls back to p.State when no mechanism is yet
		// OPERATIONAL+, so an unconditional SetState(KNOWN) here would make
		// gossip report KNOWN for a peer whose only mechanism never resolved
		// an address (the KNOWN/NEEDED contradiction, Fix C). Only declare
		// KNOWN if a mechanism actually became usable, never regressing.
		if anyUsable && peer.GetState() < transport.PeerStateKnown {
			peer.SetState(transport.PeerStateKnown, "discovery complete")
		}

		lgTransport.Info("agent discovery complete, view materialized", "agent", agent.ID, "anyUsable", anyUsable, "preferredTransport", peer.GetPreferredTransport())
	}

	// Symmetric failure-side seam (Bite D). Fired by MP's
	// attemptDiscovery when a discovery round fails; the loop
	// retries on the next tick, so this can fire repeatedly for
	// the same peer. Body mirrors the existing failure logging in
	// agent_utils.go so behaviour stays unchanged.
	tm.TransportManager.OnDiscoveryFailed = func(peer *transport.Peer, err error) {
		// Do NOT regress a peer that is already established. Discovery
		// attempts race: a chunk-notify "missing key" kick triggers a
		// discovery while a startup/retry discovery is still in flight, so
		// a STALE failing leg (e.g. a resolver i/o timeout) can fire
		// OnDiscoveryFailed AFTER a concurrent attempt already succeeded
		// and registered the peer's address. Slamming ERROR here then
		// clobbers a peer that is demonstrably reachable (EffectiveState
		// falls back to this top-level State, so the bogus ERROR surfaces
		// in the gossip matrix). A failure only means "not established" for
		// a peer that was never established — same truth-model principle as
		// Fix A/C: a failure on one path must not assert state over a peer
		// another path just proved good.
		// ERROR sorts above KNOWN, and is no sign of an established peer:
		// it is what this hook wrote for an earlier failure.
		st := peer.GetState()
		if (st >= transport.PeerStateKnown && st != transport.PeerStateError) || peer.Addressable() {
			lgTransport.Warn("peer discovery failed but peer already established; not regressing to ERROR",
				"peer", peer.ID, "state", st, "err", err)
			return
		}
		// A refusal for want of DNSSEC validation is an answer about the
		// peer, not a failure to find it: the peer is NEEDED until its
		// chain validates, as peer list and the gossip matrix show it
		// (NEEDED(-), #260), and the retrier asks for it again.
		var de *transport.DiscoveryError
		if errors.As(err, &de) && de.Failure() == transport.FailureNotValidated {
			if peer.GetState() != transport.PeerStateNeeded {
				peer.SetState(transport.PeerStateNeeded, err.Error())
			}
			lgTransport.Warn("peer discovery refused: its DNS data is not DNSSEC-validated", "peer", peer.ID, "err", err)
			return
		}
		peer.SetState(transport.PeerStateError, err.Error())
		lgTransport.Warn("peer discovery failed", "peer", peer.ID, "err", err)
	}

	// Phase 2.6: the transport-owned discovery process needs the local
	// mechanism set (Fix E — only supported transports are probed; the TM
	// literal above cannot set the unexported field) and a late-bound IMR
	// accessor (the resolver starts asynchronously). The TEMPORARY
	// DiscoveryDriver seam and MP's RunDiscovery are gone.
	tm.TransportManager.SetSupportedMechanisms(supportedMechanisms)
	tm.TransportManager.GetImr = getImr

	return tm, nil
}

// hasLocalDaemons says whether this is an agent with a signer or combiner of
// its own.
func (tm *MPTransportBridge) hasLocalDaemons() bool {
	return (tm.role == "" || tm.role == roleAgent) && (tm.ownCombiner() != "" || tm.signerID != "")
}

// ownCombiner is the identity of this agent's own combiner: "" when its
// config names none, though combinerID is then the default "combiner". That
// default is no daemon of this agent's, and a peer of that name is not heard
// over DNS for it.
func (tm *MPTransportBridge) ownCombiner() string {
	if !tm.combinerConfigured {
		return ""
	}
	return string(tm.combinerID)
}

// isLocalDaemon says whether id is this agent's own signer or combiner.
func (tm *MPTransportBridge) isLocalDaemon(id string) bool {
	if id == "" || !tm.hasLocalDaemons() {
		return false
	}
	id = dns.Fqdn(id)
	combiner := tm.ownCombiner()
	return (combiner != "" && core.EqualNames(id, dns.Fqdn(combiner))) ||
		(tm.signerID != "" && core.EqualNames(id, dns.Fqdn(tm.signerID)))
}

// dnsWith says whether DNS may carry a message to or from id: always when
// the DNS mechanism is supported, and otherwise only to and from this
// agent's own signer and combiner, which speak only DNS. Between agents,
// supported_mechanisms decides.
func (tm *MPTransportBridge) dnsWith(id string) bool {
	return tm.isTransportSupported("dns") || tm.isLocalDaemon(id)
}

// isTransportSupported checks if a transport mechanism is enabled in configuration.
func (tm *MPTransportBridge) isTransportSupported(mechanism string) bool {
	if len(tm.SupportedMechanisms) == 0 {
		return true // Default: all transports supported
	}
	for _, m := range tm.SupportedMechanisms {
		if m == mechanism {
			return true
		}
	}
	return false
}

// RegisterChunkNotifyHandler registers the CHUNK NOTIFY handler with tdns.
// This should be called during agent initialization.
func (tm *MPTransportBridge) RegisterChunkNotifyHandler() error {
	if tm.ChunkHandler == nil || tm.DNSTransport == nil {
		return fmt.Errorf("DNS transport not configured (no control zone)")
	}

	// Register the handler for CHUNK type NOTIFYs
	// RouteViaRouter routes through the DNSMessageRouter with middleware
	err := tdns.RegisterNotifyHandler(core.TypeCHUNK, tm.chunkNotify)
	if err != nil {
		return fmt.Errorf("failed to register CHUNK NOTIFY handler: %w", err)
	}

	lgTransport.Info("registered CHUNK NOTIFY handler", "controlZone", tm.ControlZone)
	return nil
}

// chunkNotify takes a NOTIFY(CHUNK) to an agent or an auditor. Without the
// DNS mechanism only the agent's own signer and combiner are heard over DNS:
// a NOTIFY from anyone else is refused before anything in it is read.
func (tm *MPTransportBridge) chunkNotify(ctx context.Context, req *tdns.DnsNotifyRequest) error {
	if sender := chunkNotifySender(req.Qname); !tm.dnsWith(sender) {
		lgTransport.Debug("NOTIFY(CHUNK) refused: the DNS mechanism is not enabled, and the sender is not this agent's signer or combiner", "sender", sender)
		if req.ResponseWriter == nil {
			return nil
		}
		resp := new(dns.Msg)
		resp.SetRcode(req.Msg, dns.RcodeRefused)
		return req.ResponseWriter.WriteMsg(resp)
	}
	return tm.ChunkHandler.RouteViaRouter(ctx, req.Qname, req.Msg, req.ResponseWriter)
}

// chunkNotifySender is the sender a NOTIFY(CHUNK)'s query name names: the
// name after its first label, the distribution ID. "" if it names none.
func chunkNotifySender(qname string) string {
	labels := dns.SplitDomainName(qname)
	if len(labels) < 2 {
		return ""
	}
	return dns.Fqdn(strings.Join(labels[1:], "."))
}

// StartIncomingMessageRouter starts a goroutine that routes incoming DNS messages
// to the appropriate hsyncengine channels.
// ctx is intentionally unused: kept in the signature for API stability and future use.
func (tm *MPTransportBridge) StartIncomingMessageRouter(ctx context.Context) {
	if tm.ChunkHandler == nil {
		lgTransport.Info("no receive pipeline, skipping incoming message router")
		return
	}

	// Register RouteToCallback middleware on the Router.
	// When a message arrives, over either mechanism, the Router runs the
	// handler chain and then calls our callback with the parsed
	// IncomingMessage. The callback dispatches to typed MsgQs channels
	// based on message type.
	//
	// Each message type fans out directly to its own MsgQs channel; the
	// single IncomingChan this replaced was deleted (C3.0).
	// A message let in for a zone's SIG(0) key alone is refused before any
	// verb handler takes it, unless it is the request for the key or its
	// answer (keyHandOverGate).
	// On an agent and an auditor a payload that names another sender than
	// the one the transport established is refused first, before anything
	// judges the message by that name (refuseNamedSender).
	for _, mw := range tm.routerMiddleware() {
		tm.Router.Use(mw)
	}
	tm.Router.Use(transport.RouteToCallback(func(msg *transport.IncomingMessage) {
		tm.routeIncomingMessage(msg)
	}))

	lgTransport.Info("incoming message router registered via RouteToCallback")
}

// routerMiddleware is this role's middleware before the verb handlers, in
// the order the router runs it: the refusals first, and what a message's
// stamp tells noted only once every one of them has let it through
// (noteMessageStamp): a refused message changes nothing.
func (tm *MPTransportBridge) routerMiddleware() []transport.MiddlewareFunc {
	var mws []transport.MiddlewareFunc
	if tm.role == roleAgent || tm.role == roleAuditor {
		mws = append(mws, tm.refuseNamedSender)
	}
	// On an agent a KEYSTATE is taken only from its own signer, and on a
	// signer only from its own agents (refuseForeignKeystate).
	if tm.role == roleAgent || tm.role == roleSigner {
		mws = append(mws, tm.refuseForeignKeystate)
	}
	mws = append(mws, tm.keyHandOverGate)
	if tm.role == roleAgent || tm.role == roleAuditor {
		mws = append(mws, tm.noteMessageStamp)
	}
	return mws
}

// messageMechanism is the mechanism a message arrived on, as the pipeline
// stamped it; a message from an older pipeline that stamped none is DNS.
func messageMechanism(msg *transport.IncomingMessage) string {
	if msg.Mechanism != "" {
		return msg.Mechanism
	}
	return transport.MechanismDNS
}

// kickBeats brings the hsync engine's next beat round forward, after an
// inbound message moved a peer's state (hsync.Engine.KickBeats).
func (tm *MPTransportBridge) kickBeats() {
	if tm.agentRegistry != nil && tm.agentRegistry.HsyncEngine != nil {
		tm.agentRegistry.HsyncEngine.KickBeats()
	}
}

// beatBack has the hsync engine beat one peer now, outside its rounds
// (hsync.Engine.BeatPeer).
func (tm *MPTransportBridge) beatBack(peerID string) {
	if tm.agentRegistry != nil && tm.agentRegistry.HsyncEngine != nil {
		tm.agentRegistry.HsyncEngine.BeatPeer(AgentId(peerID))
	}
}

// introduceByHello moves a peer's mechanism to INTRODUCING on a hello we
// accepted from it, and brings the next beat round forward.
func (tm *MPTransportBridge) introduceByHello(peer *transport.Peer, mech string) {
	peer.SetMechanismState(mech, transport.PeerStateIntroducing, mech+" hello accepted and authorized")
	// The hello moved the peer: beat it back soon, so that this side
	// reaches OPERATIONAL too. Only here: a hello that finds the mechanism
	// already introduced changes nothing, and a peer that never gets our
	// accept repeats its hello every helloretry for as long as that lasts.
	tm.kickBeats()
}

// routeHelloMessage routes a hello message to the hello channel.
func (tm *MPTransportBridge) routeHelloMessage(msg *transport.IncomingMessage) {
	payload, err := transport.ParseHelloPayload(msg.Payload)
	if err != nil {
		lgTransport.Error("failed to parse hello payload", "err", err)
		return
	}

	// Authorization already verified by AuthorizationMiddleware in the router.
	// Messages reaching routeHelloMessage have passed middleware auth. The
	// sender is the one the parser and refuseNamedSender checked.
	senderID := msg.SenderID
	lgTransport.Debug("processing authorized DNS hello", "sender", senderID)

	// DNS-37: inbound DNS hello accepted → INTRODUCING on the canonical
	// transport.Peer per-mechanism store. END.0: the top-level SetState is NOT
	// written on inbound receipt — top-level peer.State is the discovery-phase
	// marker (NEEDED/KNOWN/ERROR), set only by the discovery paths; INTRODUCING
	// is a per-mechanism fact. (Marker model; mirrors the truth-fix rule that
	// inbound receipt must not assert top-level state.)
	mech := messageMechanism(msg)
	peer := tm.PeerRegistry.GetOrCreate(senderID)
	helloAt := time.Now()
	noAddress := false
	if raw, ok := peer.MechanismRawState(mech); !ok || raw < transport.PeerStateIntroducing {
		// An inbound hello shows that the peer reaches us, not that we reach
		// it. A mechanism that discovery left without an address (the peer's
		// URI found and no address, or the peer not looked up yet) is not
		// moved: at INTRODUCING nothing would discover the peer again, and
		// every send to it would fail for want of an address until a restart
		// (#84). It stays where it is, the hello starts a discovery below,
		// and the mechanism is introduced once that has found the address.
		if peer.HasMechanism(mech) {
			tm.introduceByHello(peer, mech)
		} else {
			noAddress = true
		}
	} else {
		// The peer is introducing itself again: it restarted, or never got
		// our accept. Our reading of it is from before, and a beat that
		// failed while it was away is not sent again before the next round,
		// by which time the last success may be two intervals old and the
		// peer reads DEGRADED. One beat back, to this peer alone: not a kick
		// of the rounds, so a repeated hello still leaves their pace alone.
		tm.beatBack(senderID)
	}
	peer.SetMechanismLastHelloRecv(mech, helloAt)

	// For an unknown (but authorized) sender, and for one whose mechanism has
	// no address, trigger discovery so we can beat back. Contact timestamps
	// live on transport.Peer above — the AgentDetails telemetry mirror is gone
	// (Phase 2).
	if tm.agentRegistry != nil {
		_, exists := tm.agentRegistry.S.Get(AgentId(senderID))
		if !exists || noAddress {
			// DNS-56: Agent not in registry but authorized - trigger discovery
			// This ensures receiver can send beats back to sender
			if !exists {
				lgTransport.Info("authorized Hello from unknown agent, triggering discovery", "agent", senderID)
			} else {
				lgTransport.Info("authorized Hello from an agent with no address, triggering discovery", "agent", senderID, "mechanism", mech)
			}
			go func(peerID string) {
				// The resolver may hold the answer that the sender's address
				// is not there, from a lookup before it could be found, and
				// a discovery through the cache gets that answer again until
				// it expires. The hello says that the sender's records can
				// be found now, so a sender with no address is looked up
				// past the cache. Once per peer and interval, so that hellos
				// cannot drive flushes; within the interval the discovery
				// goes through the cache.
				if noAddress && tm.freshLookupDue(peerID) {
					tm.flushAndDiscover(peerID)
				} else {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					err := tm.DiscoverAndRegisterAgent(ctx, peerID)
					cancel()
					if err != nil {
						lgTransport.Error("discovery failed for agent", "agent", peerID, "err", err)
					} else {
						lgTransport.Info("successfully discovered agent, now in registry", "agent", peerID)
					}
				}
				// The hello was accepted before there was an address to
				// answer it at. If there is one now, it introduces the
				// mechanism as it would have then; if not, the mechanism
				// still needs discovery and the engine's retry has it.
				if !noAddress {
					return
				}
				p, ok := tm.PeerRegistry.Get(peerID)
				if !ok || !p.HasMechanism(mech) {
					return
				}
				if raw, ok := p.MechanismRawState(mech); !ok || raw < transport.PeerStateIntroducing {
					tm.introduceByHello(p, mech)
				}
			}(senderID)
		}
	}

	// Convert to AgentMsgReport for the existing hsyncengine.
	// Use the first shared zone from the payload as the report's
	// Zone. The auditor's hello adapter (adaptHelloReports) writes
	// it into the hello row of its event log; without it the row
	// has no zone and a per-zone event query misses it.
	report := &AgentMsgReport{
		Transport:      mech,
		MessageType:    AgentMsgHello,
		Identity:       AgentId(senderID),
		DistributionID: msg.DistributionID,
	}
	if zones := payload.GetSharedZones(); len(zones) > 0 {
		report.Zone = ZoneName(zones[0])
	}

	if tm.msgQs == nil {
		lgTransport.Debug("hello authorized but no agent queues (signer mode), ignoring", "sender", senderID)
		return
	}

	select {
	case tm.msgQs.Hello <- report:
		state, _ := peer.MechanismRawState(mech)
		lgTransport.Debug("routed hello to hsyncengine", "mechanism", mech, "sender", senderID, "state", state.String(), "distributionID", msg.DistributionID)
	default:
		lgTransport.Warn("hello channel full, dropping message", "sender", senderID)
	}
}

// routeBeatMessage routes a beat message to the heartbeat channel.
func (tm *MPTransportBridge) routeBeatMessage(msg *transport.IncomingMessage) {
	payload, err := transport.ParseBeatPayload(msg.Payload)
	if err != nil {
		lgTransport.Error("failed to parse beat payload", "err", err)
		return
	}

	senderID := msg.SenderID // the sender the parser and refuseNamedSender checked

	// DNS-51: Authorization check for Beat messages
	// Beat includes Zones field (list of zones sender believes are shared)
	// Authorization already verified by AuthorizationMiddleware in the router.
	// Messages reaching routeBeatMessage have passed middleware auth.
	lgTransport.Debug("processing authorized DNS beat", "sender", senderID, "zones", payload.Zones)

	// Record inbound liveness ONLY. Receiving a beat proves the peer can
	// reach us — it does NOT prove we can reach them, which is what
	// OPERATIONAL means (a successful OUTBOUND beat round-trip; set in
	// SendBeatWithFallback). So we update LastBeatRecv evidence but do
	// not touch the connection state. The election trigger likewise
	// lives on the outbound success edge, not here.
	mech := messageMechanism(msg)
	peer := tm.PeerRegistry.GetOrCreate(senderID)
	peer.SetMechanismLastBeatRecv(mech, time.Now())

	// Inbound-liveness evidence lives on transport.Peer above (Phase 2: the
	// AgentDetails telemetry mirror is gone; the NG beat-age scanner it once
	// fed was already retired in D2.5).

	// Process gossip data if present
	if len(payload.Gossip) > 0 && tm.agentRegistry != nil && tm.agentRegistry.GossipStateTable != nil {
		var gossipMsgs []GossipMessage
		if err := json.Unmarshal(payload.Gossip, &gossipMsgs); err == nil {
			// the sender's stamps, first hand, before the groups' rows
			for i := range gossipMsgs {
				if gossipMsgs[i].GroupHash == stampGroupHash {
					tm.stamps.note(&gossipMsgs[i], senderID, mech)
				}
			}
			for i := range gossipMsgs {
				if gossipMsgs[i].GroupHash == stampGroupHash {
					continue
				}
				var group *ProviderGroup
				if pgm := tm.agentRegistry.ProviderGroupManager; pgm != nil {
					group = pgm.GetGroup(gossipMsgs[i].GroupHash)
				}
				tm.agentRegistry.GossipStateTable.MergeGossip(&gossipMsgs[i], senderID, group, false)
			}
			lgTransport.Debug("merged gossip from incoming DNS beat", "sender", senderID, "groups", len(gossipMsgs))

			// Check group operational state after merge
			if tm.agentRegistry.ProviderGroupManager != nil {
				for i := range gossipMsgs {
					pg := tm.agentRegistry.ProviderGroupManager.GetGroup(gossipMsgs[i].GroupHash)
					if pg != nil {
						tm.agentRegistry.GossipStateTable.CheckGroupState(pg.GroupHash, pg.VotingMembers)
					}
				}
			}
		}
	}

	beatInterval := payload.MyBeatInterval
	if beatInterval == 0 {
		beatInterval = 30 // Default if not provided
	}

	// Propagate distribution ID from CHUNK qname into the report
	// (same pattern as DNS-87 fix for sync messages).
	distributionID := msg.DistributionID

	// Set Zone from the payload's Zones list so downstream consumers
	// (notably the auditor's beat adapter, adaptBeatReports, which
	// gates StateManager updates on zone != "") can attribute the
	// beat to its zone. Without this, the auditor dashboard's
	// provider list stays empty even though beats are flowing — a
	// hello creates no provider entry, and a sync creates one only
	// when zone data changes, while beats arrive continuously.
	report := &AgentMsgReport{
		Transport:      mech,
		MessageType:    AgentMsgBeat,
		Identity:       AgentId(senderID),
		BeatInterval:   beatInterval,
		DistributionID: distributionID,
	}
	if len(payload.Zones) > 0 {
		report.Zone = ZoneName(payload.Zones[0])
		// The beat names every zone its sender shares with us, in no
		// particular order (beatZones). Zone alone would book it for
		// whichever came first; the report carries them all, for the
		// consumer that keeps liveness per zone (tdns-mp #153).
		report.Zones = make([]ZoneName, len(payload.Zones))
		for i, z := range payload.Zones {
			report.Zones[i] = ZoneName(z)
		}
	}

	if tm.msgQs == nil {
		lgTransport.Debug("beat authorized but no agent queues (signer mode), ignoring", "sender", senderID)
		return
	}

	select {
	case tm.msgQs.Beat <- report:
		lgTransport.Debug("routed beat to hsyncengine", "mechanism", mech, "sender", senderID, "state", "OPERATIONAL", "distributionID", distributionID)
	default:
		lgTransport.Warn("beat channel full, dropping message", "sender", senderID)
	}
}

// routePingMessage updates peer liveness and routes to MsgQs.Ping.
// The DNS response was already sent synchronously by SendResponseMiddleware;
// this routing is for peer liveness tracking and counting.
func (tm *MPTransportBridge) routePingMessage(msg *transport.IncomingMessage) {
	senderID := msg.SenderID
	lgTransport.Debug("processing ping", "sender", senderID)

	// Record inbound liveness ONLY (a received ping proves they can reach
	// us, not that we can reach them). State is set by the outbound beat
	// path, not here.
	mech := messageMechanism(msg)
	peer := tm.PeerRegistry.GetOrCreate(senderID)
	peer.SetMechanismLastBeatRecv(mech, time.Now())

	report := &AgentMsgReport{
		Transport:      mech,
		MessageType:    AgentMsgPing,
		Identity:       AgentId(senderID),
		DistributionID: msg.DistributionID,
	}

	if tm.msgQs == nil {
		return
	}

	select {
	case tm.msgQs.Ping <- report:
		lgTransport.Debug("routed ping to MsgQs", "sender", senderID)
	default:
		lgTransport.Warn("ping channel full, dropping message", "sender", senderID)
	}
}

// routeSyncMessage routes a sync message to the message channel.
func (tm *MPTransportBridge) routeSyncMessage(msg *transport.IncomingMessage) {
	payload, err := ParseSyncPayload(msg.Payload)
	if err != nil {
		lgTransport.Error("failed to parse sync payload", "err", err)
		return
	}

	// The sender puts its distribution ID in the payload (syncWirePayload).
	// Over DNS it is also the one in the query name; over HTTPS the
	// transport made the message an ID of its own, which the sender does
	// not know. A payload with none takes the transport's, so that
	// downstream code (AgentMsgPost, sendImmediateConfirmation) can read it
	// in one place.
	if msg.DistributionID != "" && payload.DistributionID == "" {
		payload.DistributionID = msg.DistributionID
	}

	// The sender the parser and refuseNamedSender checked. On an agent or
	// an auditor a payload that names none is refused before this; on a
	// combiner or a signer, where no such check runs, the deliverer is the
	// only sender such a payload has.
	senderID := msg.SenderID
	if senderID == "" && msg.TransportSender != "" {
		senderID = msg.TransportSender // Fallback to transport-level sender (from QNAME)
		lgTransport.Debug("payload had empty sender, using transport sender", "sender", senderID)
	}
	records := payload.GetRecords() // Use helper method to get records from either format
	zone := payload.Zone

	// Determine message type (sync, update, rfi, or status)
	messageType := AgentMsgNotify // Default to sync
	if payload.MessageType != "" {
		messageType = AgentMsg(payload.MessageType)
	}
	msgTypeStr := core.AgentMsgToString[core.AgentMsg(messageType)]

	// Authorization already verified by AuthorizationMiddleware in the router.
	// Messages reaching routeSyncMessage have passed middleware auth.
	lgTransport.Debug("processing authorized DNS message", "msgType", msgTypeStr, "sender", senderID, "zone", zone, "transportSender", msg.TransportSender)

	// The transport names the sender of every message it routes: on the DNS
	// mechanism the identity whose key opened the payload. A message without
	// one did not come through that, and all there is to go on is the name
	// its payload gives. That is not enough: what is done with the message
	// depends on who sent it (a CSYNC is taken only from the zone's leader),
	// and a payload can name anybody. It is dropped.
	if msg.TransportSender == "" {
		lgTransport.Warn("sync message with no transport sender, dropped", "msgType", msgTypeStr, "sender", senderID, "zone", zone)
		return
	}

	// Record inbound liveness ONLY — receiving a message proves they can
	// reach us, not that we can reach them. State is set by the outbound
	// beat path (SendBeatWithFallback), never on inbound receipt.
	peer := tm.PeerRegistry.GetOrCreate(senderID)
	peer.SetLastBeatReceived(time.Now())

	// DeliveredBy is the transport-level sender (from QNAME), which may differ from
	// the originator for forwarded messages. The combiner needs this to send confirmations
	// back to the agent that actually delivered the message, not the original author.
	deliveredBy := msg.TransportSender

	// Ensure the transport sender (deliverer) has a PeerRegistry entry with an address
	// to send to: a DNS carrier address or a usable API (Addressable).
	// For forwarded messages, the deliverer may be a remote agent not pre-registered in this
	// combiner's config. Trigger async discovery so the address is available for confirmation.
	if deliveredBy != senderID {
		deliverPeer := tm.PeerRegistry.GetOrCreate(deliveredBy)
		// Inbound liveness only — do not assert OPERATIONAL on a delivery.
		deliverPeer.SetLastBeatReceived(time.Now())
		if !deliverPeer.Addressable() {
			lgTransport.Info("transport sender has no address, triggering async discovery", "sender", deliveredBy)
			go func(peerID string) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				if err := tm.DiscoverAndRegisterAgent(ctx, peerID); err != nil {
					lgTransport.Error("discovery failed for transport sender", "sender", peerID, "err", err)
				} else {
					lgTransport.Info("discovered transport sender", "sender", peerID)
				}
			}(deliveredBy)
		}
	}

	// The sender's time: the RFC3339 Time the payload carries (the sender's
	// enqueue time, stable across its retries); the legacy unix-seconds
	// Timestamp is only there when nothing else is. Without either, epoch
	// zero, and the ordering guard falls back to distribution ids alone.
	sentAt := time.Unix(payload.Timestamp, 0)
	if payload.Time != "" {
		if t, err := time.Parse(time.RFC3339Nano, payload.Time); err == nil {
			sentAt = t
		}
	}
	// A withdrawal is the named provider's update, delivered by the leader
	// that sent it (plan S16). An agent's update to its combiner, already
	// in the provider's name, keeps the field as the combiner's flag. Any
	// other message keeps its authenticated sender, and the field is
	// dropped.
	originator := senderID
	if payload.Withdraw != nil {
		switch messageType {
		case AgentMsgNotify:
			originator = payload.Withdraw.Provider
		case AgentMsg("update"):
		default:
			payload.Withdraw = nil
		}
	}
	msgPost := &AgentMsgPostPlus{
		AgentMsgPost: AgentMsgPost{
			MessageType:    messageType,
			OriginatorID:   AgentId(originator),
			DeliveredBy:    AgentId(deliveredBy),
			Zone:           ZoneName(zone),
			Records:        records,
			Operations:     payload.GetOperations(),
			Time:           sentAt,
			RfiType:        payload.RfiType,        // Include RfiType for RFI messages
			RfiSubtype:     payload.RfiSubtype,     // Include RfiSubtype for CONFIG RFI messages
			DistributionID: payload.DistributionID, // Originating distID from sending agent
			Nonce:          msg.Nonce,              // Echo nonce from incoming message for confirmation
			Instr:          payload.Instr,
			ZoneClass:      payload.ZoneClass,
			Publish:        payload.GetPublish(),
			CatchUp:        payload.CatchUp,
			Acting:         payload.Acting,
			Withdraw:       payload.Withdraw,
		},
		Mechanism: msg.Mechanism,
	}

	if tm.msgQs == nil {
		lgTransport.Debug("message authorized but no agent queues (signer mode), ignoring", "msgType", msgTypeStr, "sender", senderID)
		return
	}

	select {
	case tm.msgQs.Msg <- msgPost:
		lgTransport.Debug("routed DNS message to hsyncengine", "msgType", msgTypeStr, "sender", senderID, "zone", zone)

		// Send immediate "pending" confirmation back to originating agent (two-phase protocol).
		// This tells the originator "I received your sync" so it doesn't need to resend.
		// Only agents acting as relay (with an agentRegistry) send this — the combiner already
		// returned a "pending" ACK inline in the DNS response.
		if tm.agentRegistry != nil {
			go tm.sendImmediateConfirmation(payload, senderID, msg.Mechanism)
		}
	default:
		lgTransport.Warn("message channel full, dropping message", "msgType", msgTypeStr, "sender", senderID)
	}
}

// routeKeystateMessage routes an incoming KEYSTATE message.
// For "inventory" signals, delivers the full key inventory to MsgQs.KeystateInventory
// so RequestAndWaitForKeyInventory can pick it up.
func (tm *MPTransportBridge) routeKeystateMessage(msg *transport.IncomingMessage) {
	var payload DnsKeystatePayload
	if err := json.Unmarshal(msg.Payload, &payload); err != nil {
		lgTransport.Error("failed to parse keystate payload", "err", err)
		return
	}

	senderID := payload.GetSenderID()
	lgTransport.Debug("processing KEYSTATE", "signal", payload.Signal, "sender", senderID, "zone", payload.Zone)

	if payload.Signal != "inventory" {
		// Per-key signals (propagated/rejected/removed) go to the dedicated KeystateSignal channel
		// so the SignerMsgHandler can process them. Falls back to routeSyncMessage if the channel
		// is not available (e.g. on an agent where this signal doesn't apply).
		if tm.msgQs != nil && tm.msgQs.KeystateSignal != nil {
			sigMsg := &KeystateSignalMsg{
				SenderID: senderID,
				Zone:     payload.Zone,
				KeyTag:   payload.KeyTag,
				Signal:   payload.Signal,
				Message:  payload.Message,

				ForeignKeys:   payload.ForeignKeys,
				ForeignSpoken: payload.ForeignSpoken,
				Acting:        payload.Acting,
			}
			if payload.Time != "" {
				if at, err := time.Parse(time.RFC3339Nano, payload.Time); err == nil {
					sigMsg.At = at
				}
			}
			select {
			case tm.msgQs.KeystateSignal <- sigMsg:
				lgTransport.Info("routed KEYSTATE signal", "signal", payload.Signal, "sender", senderID, "zone", payload.Zone, "keyTag", payload.KeyTag)
			default:
				lgTransport.Warn("KeystateSignal channel full, dropping", "zone", payload.Zone, "signal", payload.Signal, "sender", senderID, "keyTag", payload.KeyTag, "handover", payload.Acting.String())
			}
		} else {
			lgTransport.Debug("non-inventory KEYSTATE, no KeystateSignal channel, routing to Msg queue", "signal", payload.Signal, "sender", senderID)
			tm.routeSyncMessage(msg)
		}
		return
	}

	if tm.msgQs == nil {
		lgTransport.Debug("KEYSTATE inventory but no MsgQs, ignoring", "sender", senderID)
		return
	}

	inventoryMsg := &KeystateInventoryMsg{
		SenderID:   senderID,
		Zone:       payload.Zone,
		Inventory:  inventoryItemsOf(payload.KeyInventory),
		Owned:      payload.Owned,
		Resend:     payload.Resend,
		Acting:     payload.Acting,
		NotSigning: payload.NotSigning,
		Rollover:   payload.Rollover,
		WaitsOn:    payload.WaitsOn,
		Hold:       payload.Hold,
		Signs:      payload.Signs,
		Withheld:   payload.Withheld,
		seq:        keystateInventorySeq.Add(1),
	}
	// a signer that runs the zone's key lifecycle gets what the other
	// providers said about their keys again with every inventory it sends:
	// it may have restarted, or taken the zone, since the word came
	if payload.Owned && tm.agentRegistry != nil {
		go tm.sendForeignKeysToSigner(ZoneName(payload.Zone))
	}

	// If there's a pending RFI request waiting for this zone's inventory,
	// route there. Zone mismatches fall through to the shared channel. An
	// inventory with keys marked as sent again is the signer's push, not an
	// RFI's answer: it goes to the agent's handler, which distributes them
	// (#256); a waiter would record it and drop the mark.
	// A requester that has its answer already gets no second one: this
	// newer inventory goes to the agent's handler, as a pushed one does.
	if ch, ok := tm.getKeystateRfi(payload.Zone); ok && len(payload.Resend) == 0 {
		select {
		case ch <- inventoryMsg:
			lgTransport.Info("routed KEYSTATE inventory to RFI requester", "sender", senderID, "zone", payload.Zone, "keys", len(inventoryMsg.Inventory))
			return
		default:
		}
	}

	// Never dropped (#210): one that finds the queue full waits, the newest
	// of each zone
	switch waits, replaced := tm.msgQs.offerKeystateInventory(inventoryMsg); {
	case !waits:
		lgTransport.Info("routed KEYSTATE inventory to agent", "sender", senderID, "zone", payload.Zone, "keys", len(inventoryMsg.Inventory))
	case replaced:
		lgTransport.Info("the KEYSTATE inventory queue is full; this inventory replaces the zone's older one that waits", "sender", senderID, "zone", payload.Zone, "keys", len(inventoryMsg.Inventory))
	default:
		lgTransport.Info("the KEYSTATE inventory queue is full; the inventory waits for room", "sender", senderID, "zone", payload.Zone, "keys", len(inventoryMsg.Inventory))
	}
}

// routeEditsMessage routes an incoming EDITS message from the combiner
// to the RequestAndWaitForEdits that asked this sender for this zone.
func (tm *MPTransportBridge) routeEditsMessage(msg *transport.IncomingMessage) {
	var payload DnsEditsPayload
	if err := json.Unmarshal(msg.Payload, &payload); err != nil {
		lgTransport.Error("failed to parse edits payload", "err", err)
		return
	}

	senderID, ok := rfiAnswerSender(msg, payload.GetSenderID())
	if !ok {
		lgTransport.Warn("EDITS response not from the agent it names, dropping", "sender", senderID, "names", payload.GetSenderID(), "zone", payload.Zone)
		return
	}
	lgTransport.Debug("processing EDITS", "sender", senderID, "zone", payload.Zone)

	if tm.msgQs == nil {
		lgTransport.Debug("EDITS received but no MsgQs, ignoring", "sender", senderID)
		return
	}

	editsMsg := &EditsResponseMsg{
		SenderID:     senderID,
		Zone:         payload.Zone,
		AgentRecords: payload.AgentRecords,
		Message:      payload.Message,
		Acting:       payload.Acting,
	}

	if tm.msgQs.editsWaiters.deliver(rfiWaitKey(senderID, payload.Zone, "", payload.Nonce), editsMsg) {
		lgTransport.Info("routed EDITS response to agent", "sender", senderID, "zone", payload.Zone, "agents", len(payload.AgentRecords))
	} else {
		lgTransport.Warn("EDITS response matches no pending request, dropping", "sender", senderID, "zone", payload.Zone)
	}
}

// routeConfigMessage routes an incoming CONFIG response message from a peer agent
// to the RequestAndWaitForConfig that asked this sender for this zone and subtype.
func (tm *MPTransportBridge) routeConfigMessage(msg *transport.IncomingMessage) {
	var payload DnsConfigPayload
	if err := json.Unmarshal(msg.Payload, &payload); err != nil {
		lgTransport.Error("failed to parse config payload", "err", err)
		return
	}

	senderID, ok := rfiAnswerSender(msg, payload.GetSenderID())
	if !ok {
		lgTransport.Warn("CONFIG response not from the agent it names, dropping", "sender", senderID, "names", payload.GetSenderID(), "zone", payload.Zone, "subtype", payload.Subtype)
		return
	}
	lgTransport.Debug("processing CONFIG response", "sender", senderID, "zone", payload.Zone, "subtype", payload.Subtype)

	if tm.msgQs == nil {
		lgTransport.Debug("CONFIG received but no MsgQs, ignoring", "sender", senderID)
		return
	}

	configMsg := &ConfigResponseMsg{
		SenderID:   senderID,
		Zone:       payload.Zone,
		Subtype:    payload.Subtype,
		ConfigData: payload.ConfigData,
		Instr:      payload.Instr,
	}

	if tm.msgQs.configWaiters.deliver(rfiWaitKey(senderID, payload.Zone, payload.Subtype, payload.Nonce), configMsg) {
		lgTransport.Info("routed CONFIG response to agent", "sender", senderID, "zone", payload.Zone, "subtype", payload.Subtype)
	} else {
		lgTransport.Warn("CONFIG response matches no pending request, dropping", "sender", senderID, "zone", payload.Zone, "subtype", payload.Subtype)
	}
}

// sendConfigToAgent gathers config data for the given subtype and sends it as a separate
// CONFIG message back to the requesting agent. Called asynchronously from MsgHandler when
// an RFI CONFIG is received. mechanism is the one the RFI arrived on: the answer
// goes there first, then the other (tdns-mp #238).
// answerConfigRequest sends the answer to a CONFIG request (sendConfigToAgent).
// A test puts itself in its place to see the answer.
var answerConfigRequest = sendConfigToAgent

func sendConfigToAgent(tm *MPTransportBridge, ar *AgentRegistry, requesterID string, zone string, subtype string, nonce string, mechanism string, configData map[string]string) {
	if tm == nil || (tm.DNSTransport == nil && tm.APITransport == nil) {
		lgTransport.Warn("sendConfigToAgent: no transport available", "requester", requesterID)
		return
	}

	peer, peerExists := tm.PeerRegistry.Get(requesterID)
	if !peerExists || peer == nil {
		lgTransport.Warn("sendConfigToAgent: requester not in PeerRegistry", "requester", requesterID)
		return
	}

	req := &PeerConfigRequest{
		SenderID:   ar.LocalAgent.Identity,
		Zone:       zone,
		Subtype:    subtype,
		ConfigData: configData,
		Nonce:      nonce,
		Timestamp:  time.Now(),
	}
	// The answer about the zone's SIG(0) key may go to a peer that is no
	// member of the zone here, which then lets this agent in for the key
	// alone (keyHandOverAdmits): its delivery confirmation is let in by its
	// distribution id.
	if subtype == "sig0key" {
		req.DistributionID = transport.GenerateDistributionID()
		tm.keyAsks.expectConfirm(requesterID, req.DistributionID)
	}

	sendCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := tm.sendConfig(sendCtx, peer, mechanism, req)
	if err != nil {
		lgTransport.Error("sendConfigToAgent: failed to send", "requester", requesterID, "zone", zone, "subtype", subtype, "err", err)
		return
	}

	if !resp.Accepted {
		lgTransport.Error("sendConfigToAgent: config not accepted", "requester", requesterID, "zone", zone, "subtype", subtype, "mechanism", resp.Mechanism, "msg", resp.Message)
		return
	}
	lgTransport.Info("sendConfigToAgent: sent config to requester", "requester", requesterID, "zone", zone, "subtype", subtype, "mechanism", resp.Mechanism)
}

// routeAuditMessage routes an incoming AUDIT response message from a peer agent
// to the RequestAndWaitForAudit that asked this sender for this zone.
func (tm *MPTransportBridge) routeAuditMessage(msg *transport.IncomingMessage) {
	var payload DnsAuditPayload
	if err := json.Unmarshal(msg.Payload, &payload); err != nil {
		lgTransport.Error("failed to parse audit payload", "err", err)
		return
	}

	senderID, ok := rfiAnswerSender(msg, payload.GetSenderID())
	if !ok {
		lgTransport.Warn("AUDIT response not from the agent it names, dropping", "sender", senderID, "names", payload.GetSenderID(), "zone", payload.Zone)
		return
	}
	lgTransport.Debug("processing AUDIT response", "sender", senderID, "zone", payload.Zone)

	if tm.msgQs == nil {
		lgTransport.Debug("AUDIT received but no MsgQs, ignoring", "sender", senderID)
		return
	}

	auditMsg := &AuditResponseMsg{
		SenderID:  senderID,
		Zone:      payload.Zone,
		AuditData: payload.AuditData,
	}

	if tm.msgQs.auditWaiters.deliver(rfiWaitKey(senderID, payload.Zone, "", payload.Nonce), auditMsg) {
		lgTransport.Info("routed AUDIT response to agent", "sender", senderID, "zone", payload.Zone)
	} else {
		lgTransport.Warn("AUDIT response matches no pending request, dropping", "sender", senderID, "zone", payload.Zone)
	}
}

// routeStatusUpdateMessage routes an incoming STATUS-UPDATE notification.
// Delivers to MsgQs.StatusUpdate for processing by the role-specific message handler.
func (tm *MPTransportBridge) routeStatusUpdateMessage(msg *transport.IncomingMessage) {
	var payload DnsStatusUpdatePayload
	if err := json.Unmarshal(msg.Payload, &payload); err != nil {
		lgTransport.Error("failed to parse status-update payload", "err", err)
		return
	}

	senderID := payload.GetSenderID()
	lgTransport.Debug("processing STATUS-UPDATE", "sender", senderID, "zone", payload.Zone, "subtype", payload.SubType)

	if tm.msgQs == nil {
		lgTransport.Debug("STATUS-UPDATE received but no MsgQs, ignoring", "sender", senderID)
		return
	}

	statusMsg := &StatusUpdateMsg{
		SenderID:  senderID,
		Zone:      payload.Zone,
		SubType:   payload.SubType,
		NSRecords: payload.NSRecords,
		DSRecords: payload.DSRecords,
		Result:    payload.Result,
		Msg:       payload.Msg,
	}

	select {
	case tm.msgQs.StatusUpdate <- statusMsg:
		lgTransport.Info("routed STATUS-UPDATE to handler", "sender", senderID, "zone", payload.Zone, "subtype", payload.SubType)
	default:
		lgTransport.Warn("StatusUpdate channel full, dropping status-update", "zone", payload.Zone, "subtype", payload.SubType, "sender", senderID)
	}
}

// sendAuditToAgent gathers audit data and sends it as a separate AUDIT message
// back to the requesting agent. Called asynchronously from MsgHandler when
// an RFI AUDIT is received. mechanism is the one the RFI arrived on: the
// answer goes there first, then the other (tdns-mp #238).
func sendAuditToAgent(tm *MPTransportBridge, ar *AgentRegistry, requesterID string, zone string, nonce string, mechanism string, auditData interface{}) {
	if tm == nil || (tm.DNSTransport == nil && tm.APITransport == nil) {
		lgTransport.Warn("sendAuditToAgent: no transport available", "requester", requesterID)
		return
	}

	peer, peerExists := tm.PeerRegistry.Get(requesterID)
	if !peerExists || peer == nil {
		lgTransport.Warn("sendAuditToAgent: requester not in PeerRegistry", "requester", requesterID)
		return
	}

	req := &PeerAuditRequest{
		SenderID:  ar.LocalAgent.Identity,
		Zone:      zone,
		AuditData: auditData,
		Nonce:     nonce,
		Timestamp: time.Now(),
	}

	sendCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := tm.sendAudit(sendCtx, peer, mechanism, req)
	if err != nil {
		lgTransport.Error("sendAuditToAgent: failed to send", "requester", requesterID, "zone", zone, "err", err)
		return
	}

	if !resp.Accepted {
		lgTransport.Error("sendAuditToAgent: audit not accepted", "requester", requesterID, "zone", zone, "mechanism", resp.Mechanism, "msg", resp.Message)
		return
	}
	lgTransport.Info("sendAuditToAgent: sent audit to requester", "requester", requesterID, "zone", zone, "mechanism", resp.Mechanism)
}

// routeRelocateMessage handles a relocate request.
func (tm *MPTransportBridge) routeRelocateMessage(msg *transport.IncomingMessage) {
	payload, err := ParseRelocatePayload(msg.Payload)
	if err != nil {
		lgTransport.Error("failed to parse relocate payload", "err", err)
		return
	}

	// Authorization already verified by AuthorizationMiddleware in the router.
	// Messages reaching routeRelocateMessage have passed middleware auth. The
	// sender is the one the parser and refuseNamedSender checked, whichever
	// field of the payload named it: a relocate moves its sender's own
	// address, and no other.
	senderID := msg.SenderID
	lgTransport.Debug("processing authorized DNS relocate", "sender", senderID)

	// Update peer's operational address
	peer, exists := tm.PeerRegistry.Get(senderID)
	if !exists {
		peer = tm.PeerRegistry.GetOrCreate(senderID)
	}

	// The DNS carrier dials the relocated address, so it must be one it can
	// dial: udp or tcp, no path. The setter refuses any other, and the
	// address held stays.
	if err := peer.SetOperationalAddress(&transport.Address{
		Host:      payload.NewAddress.Host,
		Port:      payload.NewAddress.Port,
		Transport: payload.NewAddress.Transport,
		Path:      payload.NewAddress.Path,
	}); err != nil {
		lgTransport.Warn("relocate refused: not an address the DNS carrier dials", "peer", senderID, "err", err, "reason", payload.Reason)
		return
	}

	lgTransport.Info("updated operational address", "peer", senderID, "host", payload.NewAddress.Host, "port", payload.NewAddress.Port, "reason", payload.Reason)
}

// settleQueuedMessage tells the reliable queue what a confirmation means
// for the message it answers. A final word (SUCCESS, FAILED, REJECTED,
// IGNORED, or PARTIAL: the recipient did what it will do) closes the
// message, so no resend follows. A PENDING says the recipient has it and
// is still working: the queue's wait for the final word starts over. The
// queue sends the message again, same distribution ID, when that wait
// runs out with no final word (tdns-mp #101).
func settleQueuedMessage(q *transport.ReliableMessageQueue, distributionID, senderID string, status transport.ConfirmStatus) {
	switch status {
	case transport.ConfirmSuccess, transport.ConfirmFailed, transport.ConfirmRejected, transport.ConfirmIgnored, transport.ConfirmPartial:
		q.MarkConfirmed(distributionID, senderID)
	case transport.ConfirmPending:
		q.MarkPending(distributionID, senderID)
	}
}

// sendImmediateConfirmation sends a "pending" confirmation back to the originating agent
// to indicate that the sync was received and is being processed. This is the first of two
// confirmations in the two-phase remote confirmation protocol (Phase 5). It goes to
// senderID, back on mechanism, the one the sync arrived on (confirmOn).
func (tm *MPTransportBridge) sendImmediateConfirmation(payload *DnsSyncPayload, senderID, mechanism string) {
	if tm.DNSTransport == nil && tm.APITransport == nil {
		return
	}

	if payload.DistributionID == "" {
		lgTransport.Warn("cannot send immediate confirmation, no distribution ID", "sender", senderID)
		return
	}

	peer, exists := tm.PeerRegistry.Get(senderID)
	if !exists {
		lgTransport.Warn("cannot send immediate confirmation, peer not in registry", "peer", senderID)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := tm.confirmOn(ctx, mechanism, peer, &transport.ConfirmRequest{
		SenderID:       tm.LocalID,
		Zone:           payload.Zone,
		DistributionID: payload.DistributionID,
		Nonce:          payload.Nonce,
		Status:         transport.ConfirmPending,
		Message:        "Sync received, forwarding to combiner",
		Timestamp:      time.Now(),
	})

	if err != nil {
		lgTransport.Error("failed to send immediate confirmation", "distributionID", payload.DistributionID, "peer", senderID, "err", err)
	} else {
		lgTransport.Debug("sent immediate (pending) confirmation", "distributionID", payload.DistributionID, "peer", senderID)
	}
}

// sendRemoteConfirmation sends the final confirmation back to the originating agent
// after the remote agent's combiner has confirmed the sync. This is the second of two
// confirmations in the two-phase remote confirmation protocol (Phase 7). It goes back on
// the mechanism the sync arrived on (confirmOn).
func (tm *MPTransportBridge) sendRemoteConfirmation(detail *RemoteConfirmationDetail) {
	if tm.DNSTransport == nil && tm.APITransport == nil {
		return
	}

	peer, exists := tm.PeerRegistry.Get(detail.OriginatingSender)
	if !exists {
		lgTransport.Warn("cannot send remote confirmation, peer not in registry", "peer", detail.OriginatingSender)
		return
	}

	var rejItems []transport.RejectedItemDTO
	for _, ri := range detail.RejectedItems {
		rejItems = append(rejItems, transport.RejectedItemDTO{Record: ri.Record, Reason: ri.Reason})
	}

	status := remoteConfirmStatus(detail.Status)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := tm.confirmOn(ctx, detail.Mechanism, peer, &transport.ConfirmRequest{
		SenderID:       tm.LocalID,
		Zone:           string(detail.Zone),
		DistributionID: detail.OriginatingDistID, // Use the originating agent's distID
		Status:         status,
		Message:        detail.Message,
		AppliedRecords: detail.AppliedRecords,
		RemovedRecords: detail.RemovedRecords,
		RejectedItems:  rejItems,
		IgnoredRecords: detail.IgnoredRecords,
		Truncated:      detail.Truncated,
		Timestamp:      time.Now(),
	})

	if err != nil {
		lgTransport.Error("failed to send remote confirmation", "distributionID", detail.OriginatingDistID, "peer", detail.OriginatingSender, "err", err)
	} else {
		lgTransport.Info("sent remote confirmation", "distributionID", detail.OriginatingDistID, "peer", detail.OriginatingSender,
			"applied", len(detail.AppliedRecords), "removed", len(detail.RemovedRecords), "rejected", len(detail.RejectedItems))
	}
}

// remoteConfirmStatus maps the status of a final confirmation, as its
// RemoteConfirmationDetail words it, back to the transport's ConfirmStatus.
func remoteConfirmStatus(s string) transport.ConfirmStatus {
	switch s {
	case "PENDING":
		return transport.ConfirmPending // a kept distribution (plan S8)
	case "SUCCESS", "ok":
		return transport.ConfirmSuccess
	case "PARTIAL":
		return transport.ConfirmPartial
	case "REJECTED":
		return transport.ConfirmRejected
	case "IGNORED":
		return transport.ConfirmIgnored
	}
	return transport.ConfirmFailed
}

// copyConfirmationToAuditors sends a copy of this agent's final confirmation
// of a distribution to every auditor of the zone (tdns-mp #152). Without it
// only the originator knew who had answered: an auditor saw the distribution
// start and could not say that it was blocked, for how long, or on whom.
// With each member's final word it can, from its own clock, without asking
// anybody and whether or not the originator is still up.
//
// The copy is the confirmation itself with the originator named
// (DnsConfirmCopyPayload). DNSTransport.Confirm builds its payload from a
// fixed set of fields, so the copy is built here and travels the same way:
// one NOTIFY(CHUNK) with the confirm verb, answered by nothing and sent
// once. A copy that is lost is not sent again. It goes over DNS alone, not
// by the mechanism the distribution came on (confirmOn): an agent without a
// DNS transport sends no copy. Nothing waits for a copy, here or at the
// originator: it is sent after the originator's confirmation, from that
// goroutine.
//
// The immediate PENDING is not copied: it says only that the message
// arrived. Nor is a kept distribution's PENDING (plan S8): the final word
// follows when the instructions it was made under are active here. An
// auditor copies nothing, its own confirmation is no member's answer. A
// provider that the zone lists as an auditor too gets the distribution in
// its own right and no copy (AuditorsForZone), and neither do the
// originator or we ourselves.
func (tm *MPTransportBridge) copyConfirmationToAuditors(detail *RemoteConfirmationDetail) {
	if tm.DNSTransport == nil || tm.role != roleAgent {
		return
	}
	status := remoteConfirmStatus(detail.Status)
	if status == transport.ConfirmPending {
		return
	}
	auditors := AuditorsForZone(detail.Zone)
	if len(auditors) == 0 {
		return
	}

	var rejItems []transport.RejectedItemDTO
	for _, ri := range detail.RejectedItems {
		rejItems = append(rejItems, transport.RejectedItemDTO{Record: ri.Record, Reason: ri.Reason})
	}
	body, err := json.Marshal(&DnsConfirmCopyPayload{
		DnsConfirmPayload: transport.DnsConfirmPayload{
			Type:           transport.VerbConfirm,
			SenderID:       tm.LocalID,
			Zone:           string(detail.Zone),
			DistributionID: detail.OriginatingDistID,
			Status:         status.String(),
			Message:        detail.Message,
			AppliedCount:   len(detail.AppliedRecords),
			RemovedCount:   len(detail.RemovedRecords),
			RejectedCount:  len(rejItems),
			AppliedRecords: detail.AppliedRecords,
			RemovedRecords: detail.RemovedRecords,
			RejectedItems:  rejItems,
			IgnoredCount:   len(detail.IgnoredRecords),
			IgnoredRecords: detail.IgnoredRecords,
			Truncated:      detail.Truncated,
			Timestamp:      time.Now().Unix(),
		},
		Originator: detail.OriginatingSender,
	})
	if err != nil {
		lgTransport.Error("failed to build the auditors' copy of a confirmation", "distributionID", detail.OriginatingDistID, "err", err)
		return
	}

	for _, auditor := range auditors {
		id := string(auditor)
		if dns.Fqdn(id) == dns.Fqdn(tm.LocalID) || dns.Fqdn(id) == dns.Fqdn(detail.OriginatingSender) {
			continue
		}
		peer, exists := tm.PeerRegistry.Get(id)
		if !exists {
			lgTransport.Warn("cannot copy the confirmation to the auditor, peer not in registry", "distributionID", detail.OriginatingDistID, "auditor", id)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := tm.DNSTransport.SendApp(ctx, peer, &transport.AppMessage{
			Scope:          string(detail.Zone),
			TypeToken:      transport.VerbConfirm,
			Payload:        body,
			DistributionID: detail.OriginatingDistID,
			FireAndForget:  true,
		})
		cancel()
		if err != nil {
			lgTransport.Warn("failed to copy the confirmation to the auditor", "distributionID", detail.OriginatingDistID, "auditor", id, "err", err)
		} else {
			lgTransport.Debug("copied the confirmation to the auditor", "distributionID", detail.OriginatingDistID, "auditor", id, "originator", detail.OriginatingSender)
		}
	}
}

// routeConfirmMessage is the auditor's part in a confirmation (tdns-mp
// #152). The verb is the transport's own: its handler has already run the
// confirmation through OnConfirmationReceived, and on an agent that is all
// there is to do, so this returns at once. An auditor distributes nothing
// and has nothing of its own to be confirmed; a confirmation that reaches it
// is a member's copy of its final word on somebody else's distribution, and
// names that originator (DnsConfirmCopyPayload). The auditor books it for
// that distribution.
//
// Who confirmed is the copy's sender as the transport established it, and
// only that: a copy that comes with no transport sender is not believed,
// whatever its payload says of itself. A payload that names another sender
// is not believed, and neither is one whose originator is no voting member
// of the zone, or is the confirming member itself.
func (tm *MPTransportBridge) routeConfirmMessage(msg *transport.IncomingMessage) {
	if tm.agentRegistry == nil || tm.agentRegistry.AuditState == nil {
		return
	}
	var copied DnsConfirmCopyPayload
	if err := json.Unmarshal(msg.Payload, &copied); err != nil {
		lgTransport.Error("failed to parse confirmation payload", "err", err)
		return
	}
	if copied.Originator == "" || copied.DistributionID == "" || copied.Zone == "" {
		return // a plain confirmation, not a copy
	}
	confirmer := msg.TransportSender
	if confirmer == "" {
		lgTransport.Warn("confirmation copy without a transport sender, ignoring",
			"named", copied.SenderID, "zone", copied.Zone, "distributionID", copied.DistributionID)
		return
	}
	if dns.Fqdn(confirmer) != dns.Fqdn(copied.SenderID) {
		lgTransport.Warn("confirmation copy names a sender other than the one that sent it, ignoring",
			"sender", confirmer, "named", copied.SenderID, "zone", copied.Zone, "distributionID", copied.DistributionID)
		return
	}
	zone := ZoneName(dns.Fqdn(copied.Zone))
	originator := dns.Fqdn(copied.Originator)
	if originator == dns.Fqdn(confirmer) || !isVotingMember(zone, originator) {
		lgTransport.Warn("confirmation copy does not name another voting member of the zone as originator, ignoring",
			"sender", confirmer, "originator", copied.Originator, "zone", copied.Zone, "distributionID", copied.DistributionID)
		return
	}
	var rejItems []RejectedItemInfo
	for _, ri := range copied.RejectedItems {
		rejItems = append(rejItems, RejectedItemInfo{Record: ri.Record, Reason: ri.Reason})
	}
	tm.agentRegistry.AuditState.NoteConfirmation(string(zone),
		copied.DistributionID, originator, confirmer, copied.Status, copied.Message, rejItems)
	lgTransport.Debug("booked a member's confirmation copy", "zone", zone, "distributionID", copied.DistributionID,
		"originator", originator, "member", confirmer, "status", copied.Status)
}

// logConfirmationReceived logs every confirmation the router handles, with
// the mechanism it arrived on, so that which way a confirmation went shows at
// both ends ("confirmation sent" at the other).
func logConfirmationReceived(ctx *transport.MessageContext, next transport.MessageHandlerFunc) error {
	err := next(ctx)
	in, ok := ctx.Incoming()
	if !ok || in.Token() != transport.VerbConfirm || err != nil {
		return err
	}
	var c transport.DnsConfirmPayload
	if json.Unmarshal(ctx.ChunkPayload, &c) == nil {
		lgTransport.Info("confirmation received", "distributionID", c.DistributionID, "sender", c.SenderID,
			"status", c.Status, "mechanism", in.Mechanism)
	}
	return err
}

// confirmOn sends a confirmation of a SYNC that arrived on mechanism. The
// first choice of path is the one the SYNC came on: a SYNC over DNS is
// confirmed by NOTIFY, a SYNC over HTTPS over HTTPS, whatever else the
// originator offers, so two agents that share a mechanism use that path both
// ways. When the mechanism is not known, or does not reach the peer, the
// first choice is what the peer offers: a confirmation that is not sent
// leaves the sender sending its SYNC again.
//
// The transport's SendOn does the rest. A failure to deliver, or a /msg that
// does not take confirmations, goes on the other mechanism when that reaches
// the peer (DNS with an address, HTTPS with an endpoint and a usable TLSA),
// and the first try then gets half the time, so a peer that hangs on it
// leaves the other mechanism the rest. A refusal the recipient judged is not
// sent again (tdns-transport #36). A failure to deliver on the first choice
// counts against that mechanism, so the gossip matrix shows a pair that works
// one way only, and the mechanism that carries the confirmation has its count
// cleared (#236). A confirmation sent is logged with the mechanism that
// carried it.
func (tm *MPTransportBridge) confirmOn(ctx context.Context, mechanism string, peer *transport.Peer, req *transport.ConfirmRequest) error {
	if req.App == nil {
		req.App = tm.stamps.confirmAppFor(req.Zone) // the confirmer's stamp, when sent (S5b)
	}
	_, out, err := tm.TransportManager.SendOn(ctx, peer, mechanism, req)
	if out.First != "" && out.First != mechanism {
		lgTransport.Debug("the sync's mechanism is not known or does not reach the peer; the confirmation goes by what the peer offers",
			"peer", peer.ID, "distributionID", req.DistributionID, "mechanism", mechanism, "first", out.First)
	}
	if err != nil {
		return err
	}
	if out.Carrier != out.First {
		tm.noteConfirmFallback(peer.ID, out.First, out.Carrier, out.FirstErr)
	}
	lgTransport.Info("confirmation sent", "distributionID", req.DistributionID, "peer", peer.ID,
		"status", req.Status.String(), "mechanism", out.Carrier)
	return nil
}

// transportErrorAnswered reports whether err is a TransportError whose
// recipient answered with an application-level refusal (no fallback, no
// mechanism-failure count).
func transportErrorAnswered(err error) bool {
	var te *transport.TransportError
	return errors.As(err, &te) && te.Answered
}

// noteConfirmFallback logs a confirmation to peer that failed on the
// mechanism its SYNC came on and went on the other: loudly the first time
// for that peer and mechanism and then at most hourly, quietly in between,
// so a pair that works one way only shows without a line per confirmation.
// It reports whether it logged loudly.
func (tm *MPTransportBridge) noteConfirmFallback(peerID, failed, used string, err error) bool {
	key := peerID + "|" + failed
	now := time.Now()
	tm.confirmFallbackMu.Lock()
	last, seen := tm.confirmFallbackLogged[key]
	loud := !seen || now.Sub(last) >= time.Hour
	if loud {
		if tm.confirmFallbackLogged == nil {
			tm.confirmFallbackLogged = make(map[string]time.Time)
		}
		tm.confirmFallbackLogged[key] = now
	}
	tm.confirmFallbackMu.Unlock()
	if loud {
		lgTransport.Warn("confirmations to the peer fail on the mechanism their SYNC came on; sent on the other (logged again in an hour)",
			"peer", peerID, "failed", failed, "used", used, "err", err)
	} else {
		lgTransport.Debug("confirmation sent on the other mechanism", "peer", peerID, "failed", failed, "used", used, "err", err)
	}
	return loud
}

// SendWithFallback sends a message using the preferred transport, falling back if it fails.
func (tm *MPTransportBridge) SendSyncWithFallback(ctx context.Context, peer *transport.Peer, req *PeerSyncRequest) (*PeerSyncResponse, error) {
	// Bite 3: delegate to the generic primary-then-fallback path on
	// transport.TransportManager. Hello and Beat are NOT migrated to
	// tm.Send because their wrappers send on all transports in
	// parallel rather than primary-then-fallback, with extensive
	// MP-side state mutation; that is Phase 5 of the main refactor.
	//
	// C2: the wire payload is built here (syncAppMessage, the same
	// core.AgentMsgPost the typed DNSTransport.Sync marshalled) and
	// travels as one opaque AppMessage; the manager picks the mechanism.
	// The stamp is set here, at every send: a resend carries its own
	// (rule 6).
	req.Instr = tm.stamps.messageStamp(req.Zone)
	tm.stamps.sent(req.DistributionID, peer.ID, req.Zone, req.Instr)
	msg, err := syncAppMessage(req, peer.ID)
	if err != nil {
		return nil, err
	}
	resp, err := tm.TransportManager.Send(ctx, peer, msg)
	if err != nil {
		return nil, err
	}
	appResp, ok := resp.(*transport.AppResponse)
	if !ok {
		return nil, fmt.Errorf("SendSyncWithFallback: unexpected response type %T", resp)
	}
	return syncResponseFromApp(req, appResp), nil
}

// GetOrCreatePeer returns the transport.Peer keyed by agent.ID,
// creating it (in PeerStateNeeded) if it does not already exist.
//
// transport.Peer is the canonical per-mechanism state store: receipt
// and send sites write it directly, so there is no Agent->Peer state
// pull. (S4 removed the SyncPeerFromAgent snapshot path; discovery
// completion writes the peer directly in the OnPeerDiscovered closure.)
func (tm *MPTransportBridge) GetOrCreatePeer(agent *Agent) *transport.Peer {
	peer := tm.PeerRegistry.GetOrCreate(string(agent.ID))
	// S2: the AgentDetails->transport address restore is removed.
	// transport.Peer is the sole address source: discovered peers write
	// it during registration (RegisterDiscoveredAgent), config-infra
	// peers (combiner/signer/config-listed agents) write it at startup
	// (Initialize*AsPeer / main_init / apihandler_peer). No peer reaches a
	// send path without its transport address already populated.
	return peer
}

// SendHelloWithFallback sends a Hello handshake to a peer with transport fallback (legacy name).
// UPDATED: Now sends Hello on ALL supported transports independently when both are configured.
// Returns success if ANY transport succeeds. Updates per-transport state in Agent struct.
func (tm *MPTransportBridge) SendHelloWithFallback(ctx context.Context, agent *Agent, sharedZones []string) (*transport.HelloResponse, error) {
	peer := tm.GetOrCreatePeer(agent)
	// The mechanism flags are written under agent.Mu by discovery; read
	// them once under the same lock instead of racing the writer.
	agent.Mu.RLock()
	apiMethod, dnsMethod := agent.ApiMethod, agent.DnsMethod
	agent.Mu.RUnlock()

	req := &transport.HelloRequest{
		SenderID:     tm.LocalID,
		Capabilities: []string{"sync", "beat", "relocate"},
		SharedZones:  sharedZones,
		Timestamp:    time.Now(),
	}

	var apiResp *transport.HelloResponse
	var dnsResp *transport.HelloResponse
	var apiErr error
	var dnsErr error

	// Try API transport if locally supported, available, has valid endpoint, and actually needs Hello (state == KNOWN).
	// Skip if already INTRODUCED or OPERATIONAL — no point sending Hello to an already-established transport.
	// State gate reads the canonical transport.Peer mechanism state (raw).
	// D1: eligibility (the gates) is decided here; the fan-out itself is
	// transport's SendAll — every eligible mechanism is tried, in order,
	// and each outcome is applied below exactly as before.
	apiGate, _ := mechStateForGate(peer, "API")
	apiEligible := tm.APITransport != nil && tm.isTransportSupported("api") && apiMethod && peer.APIUsable() && apiGate == AgentStateKnown
	dnsGate, _ := mechStateForGate(peer, "DNS")
	dnsEligible := tm.DNSTransport != nil && dnsMethod && tm.dnsWith(peer.ID) && dnsGate == AgentStateKnown
	results := tm.TransportManager.SendAll(ctx, peer, eligibleMechanisms(apiEligible, dnsEligible), req)
	if apiEligible {
		apiResp, apiErr = helloResult(results["API"])
		if apiErr != nil {
			lgConnRetry.Warn("API Hello failed", "peer", peer.ID, "err", apiErr)
		} else if apiResp != nil && !apiResp.Accepted {
			lgTransport.Warn("API Hello not accepted", "peer", peer.ID, "reason", apiResp.RejectReason)
		} else {
			lgTransport.Info("API Hello succeeded", "peer", peer.ID)
		}
		if apiErr == nil && apiResp != nil && apiResp.Accepted {
			if raw, ok := peer.MechanismRawState("API"); !ok || raw < transport.PeerStateIntroducing {
				peer.SetMechanismState("API", transport.PeerStateIntroducing, "API hello accepted")
				lgTransport.Info("updated API mechanism state to INTRODUCING after successful Hello", "agent", peer.ID)
			}
		}
	}
	if dnsEligible {
		dnsResp, dnsErr = helloResult(results["DNS"])
		if dnsErr != nil {
			lgConnRetry.Warn("DNS Hello failed", "peer", peer.ID, "err", dnsErr)
			// A peer that keeps answering REFUSED may be one whose key we
			// hold wrong: it is looked up again (#145).
			if answeredRefused(dnsErr) {
				tm.noteHelloRefused(peer.ID)
			}
		} else if dnsResp != nil && !dnsResp.Accepted {
			lgTransport.Warn("DNS Hello not accepted", "peer", peer.ID, "reason", dnsResp.RejectReason)
		} else {
			lgTransport.Info("DNS Hello succeeded", "peer", peer.ID)
		}
		if dnsErr == nil && dnsResp != nil && dnsResp.Accepted {
			tm.noteHelloAccepted(peer.ID)
			if raw, ok := peer.MechanismRawState("DNS"); !ok || raw < transport.PeerStateIntroducing {
				peer.SetMechanismState("DNS", transport.PeerStateIntroducing, "DNS hello accepted")
				lgTransport.Info("updated DNS mechanism state to INTRODUCING after successful Hello", "agent", peer.ID)
			}
		}
	}
	if apiErr == nil && apiResp != nil && apiResp.Accepted {
		return apiResp, nil
	}
	if dnsErr == nil && dnsResp != nil && dnsResp.Accepted {
		return dnsResp, nil
	}

	// If a transport was skipped (already past KNOWN) and no transport actively
	// failed, treat that as success — the peer is already introduced on that
	// transport. Read the canonical transport.Peer mechanism state (raw).
	dnsMech, _ := mechStateForGate(peer, "DNS")
	apiMech, _ := mechStateForGate(peer, "API")
	if dnsMech >= AgentStateIntroduced && dnsErr == nil {
		return nil, nil
	}
	if apiMech >= AgentStateIntroduced && apiErr == nil {
		return nil, nil
	}

	// Both failed or skipped with nothing established
	apiState := AgentStateToString[apiMech]
	dnsState := AgentStateToString[dnsMech]
	if apiResp == nil && dnsResp == nil && apiErr == nil && dnsErr == nil {
		// No transport was in KNOWN state — nothing to do
		return nil, fmt.Errorf("no transports in KNOWN state for Hello to peer %s (API: %s, DNS: %s)",
			peer.ID, apiState, dnsState)
	}
	return nil, fmt.Errorf("all transports failed for Hello to peer %s (API: %v, DNS: %v)", peer.ID, apiErr, dnsErr)
}

// SendBeatWithFallback sends a heartbeat to a peer with transport fallback.
// SendBeatWithFallback sends a Beat heartbeat to a peer (legacy name).
// UPDATED: Now sends Beat on ALL supported transports independently when both are configured.
// Returns success if ANY transport succeeds. Updates per-transport LastContactTime in Agent struct.
func (tm *MPTransportBridge) SendBeatWithFallback(ctx context.Context, agent *Agent, sequence uint64) (*transport.BeatResponse, error) {
	peer := tm.GetOrCreatePeer(agent)
	// The mechanism flags are written under agent.Mu by discovery; read
	// them once under the same lock instead of racing the writer.
	agent.Mu.RLock()
	apiMethod, dnsMethod := agent.ApiMethod, agent.DnsMethod
	agent.Mu.RUnlock()

	// Build gossip for this peer, and this agent's stamps, which ride in its
	// beats only: an answer's would count for nothing (design rule 4)
	var gossipData json.RawMessage
	var beatGossip []GossipMessage
	if tm.agentRegistry != nil && tm.agentRegistry.GossipStateTable != nil && tm.agentRegistry.ProviderGroupManager != nil {
		beatGossip = tm.agentRegistry.GossipStateTable.BuildGossipForPeer(
			string(agent.ID), tm.agentRegistry.ProviderGroupManager, tm.agentRegistry.LeaderElectionManager)
	}
	stampEntry := tm.stamps.entryFor(string(agent.ID))
	if stampEntry != nil {
		beatGossip = append(beatGossip, *stampEntry)
	}
	if len(beatGossip) > 0 {
		gossipData, _ = json.Marshal(beatGossip)
	}

	// The state we report in the beat is what the transport's per-mechanism
	// store derives (effectiveAgentState); without a registry (the harness)
	// there is none to report.
	var beatState AgentState
	if tm.agentRegistry != nil {
		beatState = tm.agentRegistry.effectiveAgentState(agent.ID)
	}

	req := &transport.BeatRequest{
		SenderID:  tm.LocalID,
		Timestamp: time.Now(),
		Sequence:  sequence,
		State:     string(beatState),
		Zones:     tm.beatZones(agent.ID),
		Gossip:    gossipData,
	}

	var apiResp *transport.BeatResponse
	var dnsResp *transport.BeatResponse
	var apiErr error
	var dnsErr error

	// Try API transport if locally supported, available, and has valid endpoint.
	// Send on any active state including DEGRADED/INTERRUPTED — beats are how we recover.
	// State gate reads the canonical transport.Peer mechanism state (raw).
	// D1: eligibility (the gates) is decided here; the fan-out itself is
	// transport's SendAll — every eligible mechanism is beaten, in order,
	// and each outcome is applied below exactly as before.
	beatable := func(st AgentState) bool {
		return st == AgentStateOperational || st == AgentStateIntroduced || st == AgentStateLegacy || st == AgentStateDegraded || st == AgentStateInterrupted
	}
	apiBeatGate, _ := mechStateForGate(peer, "API")
	apiBeatEligible := tm.APITransport != nil && tm.isTransportSupported("api") && apiMethod && peer.APIUsable() && beatable(apiBeatGate)
	dnsBeatGate, _ := mechStateForGate(peer, "DNS")
	dnsBeatEligible := tm.DNSTransport != nil && dnsMethod && tm.dnsWith(peer.ID) && beatable(dnsBeatGate)
	apiRaw, _ := peer.MechanismRawState("API")
	apiWasOperational := apiRaw == transport.PeerStateOperational
	dnsRaw, _ := peer.MechanismRawState("DNS")
	dnsWasOperational := dnsRaw == transport.PeerStateOperational
	results := tm.TransportManager.SendAll(ctx, peer, eligibleMechanisms(apiBeatEligible, dnsBeatEligible), req)
	if apiBeatEligible {
		apiResp, apiErr = beatResult(results["API"])
		if apiErr != nil {
			lgConnRetry.Debug("API Beat failed", "peer", peer.ID, "err", apiErr)
		} else if apiResp != nil && !apiResp.Ack {
			lgTransport.Debug("API Beat no confirmation (Ack=false)", "peer", peer.ID)
		} else {
			lgTransport.Debug("API Beat succeeded", "peer", peer.ID)
			peer.SetMechanismState("API", transport.PeerStateOperational, "API beat round-trip succeeded")
			peer.SetMechanismLastBeatSent("API", time.Now())
			if !apiWasOperational && tm.agentRegistry != nil && tm.agentRegistry.LeaderElectionManager != nil {
				tm.agentRegistry.LeaderElectionManager.NotifyPeerOperational(
					tm.agentRegistry.sharedParticipantZones(agent.ID))
			}
		}
	}
	if dnsBeatEligible {
		dnsResp, dnsErr = beatResult(results["DNS"])
		if dnsErr != nil {
			lgConnRetry.Debug("DNS Beat failed", "peer", peer.ID, "err", dnsErr)
			// A peer that keeps answering our beats with REFUSED may be
			// one whose key we hold wrong, as a refused hello may (#145).
			if answeredRefused(dnsErr) {
				tm.noteBeatRefused(peer.ID)
			}
		} else if dnsResp != nil && !dnsResp.Ack {
			lgTransport.Debug("DNS Beat no confirmation (Ack=false)", "peer", peer.ID)
		} else {
			lgTransport.Debug("DNS Beat succeeded", "peer", peer.ID)
			tm.noteHelloAccepted(peer.ID)
			peer.SetMechanismState("DNS", transport.PeerStateOperational, "DNS beat round-trip succeeded")
			peer.SetMechanismLastBeatSent("DNS", time.Now())
			if !dnsWasOperational && tm.agentRegistry != nil && tm.agentRegistry.LeaderElectionManager != nil {
				tm.agentRegistry.LeaderElectionManager.NotifyPeerOperational(
					tm.agentRegistry.sharedParticipantZones(agent.ID))
			}
		}
	}
	// A beat that succeeded, on one mechanism or both, is one successful
	// beat to the peer for the catch-up tracker, and has told the zones its
	// stamp entry carried (plan S22).
	if (apiBeatEligible && beatSucceeded(apiResp, apiErr)) || (dnsBeatEligible && beatSucceeded(dnsResp, dnsErr)) {
		tm.catchUp.PeerOperational(agent.ID)
		tm.stamps.acknowledged(string(agent.ID), stampEntry)
	}
	if tm.agentRegistry != nil && tm.agentRegistry.GossipStateTable != nil && tm.agentRegistry.ProviderGroupManager != nil {
		for _, resp := range []*transport.BeatResponse{apiResp, dnsResp} {
			if resp == nil || len(resp.Gossip) == 0 {
				continue
			}
			var gossipMsgs []GossipMessage
			if err := json.Unmarshal(resp.Gossip, &gossipMsgs); err == nil {
				for i := range gossipMsgs {
					if gossipMsgs[i].GroupHash == stampGroupHash {
						// an answer's stamps count for nothing (rule 4)
						lgGossip.Debug("a stamp in the answer to a beat is not noted", "peer", peer.ID)
						continue
					}
					// the answer of the peer that was beaten: rows only
					pg := tm.agentRegistry.ProviderGroupManager.GetGroup(gossipMsgs[i].GroupHash)
					tm.agentRegistry.GossipStateTable.MergeGossip(&gossipMsgs[i], string(agent.ID), pg, true)
					// Re-evaluate group state after merge (may trigger elections)
					if pg != nil {
						tm.agentRegistry.GossipStateTable.CheckGroupState(gossipMsgs[i].GroupHash, pg.VotingMembers)
					}
				}
				lgTransport.Debug("merged gossip from beat response EDNS(0) CHUNK", "peer", peer.ID, "groups", len(gossipMsgs))
			}
		}
	}

	// Return success if ANY transport succeeded
	if apiErr == nil && apiResp != nil {
		return apiResp, nil
	}
	if dnsErr == nil && dnsResp != nil {
		return dnsResp, nil
	}

	// Both failed
	return nil, fmt.Errorf("all transports failed for Beat to peer %s (API: %v, DNS: %v)", peer.ID, apiErr, dnsErr)
}

// GetPreferredTransportName returns the preferred transport name for an agent.
//
// Bite 7 (inherited from Bite 1 step 5): delegates to
// peer.PreferredMechanism() when the peer is in the registry, with a
// fallback to the agent.ApiMethod / agent.DnsMethod flags for peers
// not yet in the registry (e.g. during early startup). Returns "none"
// for the no-mechanism case to preserve the original contract.
func (tm *MPTransportBridge) GetPreferredTransportName(agent *Agent) string {
	if peer, ok := tm.PeerRegistry.Get(string(agent.ID)); ok {
		if pref := peer.PreferredMechanism(); pref != "" {
			return pref
		}
	}
	// Fallback for peers not yet in the registry. API is preferred
	// when both are available, otherwise pick whichever is set.
	if agent.ApiMethod {
		return "API"
	}
	if agent.DnsMethod {
		return "DNS"
	}
	return "none"
}

// HasDNSTransport returns true if DNS transport is available for an agent.
//
// Bite 7: delegates to peer.HasMechanism("DNS") when the peer is in
// the registry; falls back to the agent flag for peers not yet
// synced. The local-side check (tm.DNSTransport != nil) is preserved
// — both ends must be configured for the transport to be usable.
func (tm *MPTransportBridge) HasDNSTransport(agent *Agent) bool {
	if tm.DNSTransport == nil {
		return false
	}
	if peer, ok := tm.PeerRegistry.Get(string(agent.ID)); ok {
		return peer.HasMechanism("DNS")
	}
	return agent.DnsMethod
}

// HasAPITransport returns true if API transport is available for an agent.
//
// Bite 7: delegates to peer.HasMechanism("API") when the peer is in
// the registry; falls back to the agent flag for peers not yet
// synced.
func (tm *MPTransportBridge) HasAPITransport(agent *Agent) bool {
	if tm.APITransport == nil {
		return false
	}
	if peer, ok := tm.PeerRegistry.Get(string(agent.ID)); ok {
		return peer.HasMechanism("API")
	}
	return agent.ApiMethod
}

// --- Reliable message queue integration ---

// StartReliableQueue wires up the sendFunc and starts the queue's background worker.
// Must be called after MPTransportBridge is fully initialized (transports, combiner peer, etc.).
func (tm *MPTransportBridge) StartReliableQueue(ctx context.Context) {
	if tm.ReliableQueue == nil {
		lgTransport.Info("no reliable queue configured, skipping")
		return
	}

	// Wire sendFunc: adapts generic transport.OutgoingMessage to MP delivery logic.
	tm.TransportManager.StartReliableQueue(ctx, func(ctx context.Context, msg *transport.OutgoingMessage) error {
		return tm.deliverGenericMessage(ctx, msg)
	})
}

// deliverGenericMessage is the sendFunc for the generic RMQ.
// It adapts a transport.OutgoingMessage to the existing MP delivery logic.
func (tm *MPTransportBridge) deliverGenericMessage(ctx context.Context, msg *transport.OutgoingMessage) error {
	update, ok := msg.Payload.(*ZoneUpdate)
	if !ok {
		return fmt.Errorf("deliverGenericMessage: payload is not *ZoneUpdate (recipient=%q, payloadType=%T)", msg.RecipientID, msg.Payload)
	}

	if tm.agentRegistry == nil {
		return fmt.Errorf("no agent registry")
	}

	agent, exists := tm.agentRegistry.S.Get(AgentId(msg.RecipientID))
	if !exists {
		return fmt.Errorf("recipient %q not found in AgentRegistry", msg.RecipientID)
	}

	peer := tm.GetOrCreatePeer(agent)
	isCombiner := AgentId(msg.RecipientID) == tm.combinerID

	// Build sync request
	senderID := tm.LocalID
	messageType := "sync"
	if isCombiner {
		messageType = "update"
		if update != nil && update.AgentId != "" {
			senderID = string(update.AgentId)
		}
	}

	syncReq := &PeerSyncRequest{
		SenderID:       senderID,
		Zone:           msg.Zone,
		Timestamp:      msg.CreatedAt,
		DistributionID: msg.DistributionID,
		Nonce:          msg.Nonce,
		MessageType:    messageType,
	}
	if update != nil {
		syncReq.Operations = update.Operations
		// the leader's KEY goes to the other agents with its publish
		// instruction too, for their combiners (#206)
		syncReq.Publish = update.Publish
		// to the agents from the leader, which sends it; to the combiner
		// in the provider's name, as the flag it takes from its own agent
		// only (S16)
		syncReq.Withdraw = update.Withdraw
		if !isCombiner {
			syncReq.CatchUp = update.CatchUp // an answer's marker is for the asker, not the combiner it is passed on to
		}
		if isCombiner {
			syncReq.ZoneClass = update.ZoneClass
			syncReq.Acting = update.Acting
		}
	}

	syncResp, err := tm.SendSyncWithFallback(ctx, peer, syncReq)

	// Forward per-RR detail from inline confirmation to SynchedDataEngine
	// (combiner only; a hand-over has none, and is the tracker's)
	if isCombiner && syncResp != nil && tm.msgQs != nil && tm.msgQs.Confirmation != nil && (update == nil || update.Acting == nil) {
		var rejItems []RejectedItemInfo
		for _, ri := range syncResp.RejectedItems {
			rejItems = append(rejItems, RejectedItemInfo{Record: ri.Record, Reason: ri.Reason})
		}
		detail := &ConfirmationDetail{
			DistributionID: msg.DistributionID,
			Zone:           ZoneName(msg.Zone),
			Source:         msg.RecipientID,
			Status:         syncResp.Status.String(),
			Message:        syncResp.Message,
			AppliedRecords: syncResp.AppliedRecords,
			RemovedRecords: syncResp.RemovedRecords,
			RejectedItems:  rejItems,
			Truncated:      syncResp.Truncated,
			Timestamp:      time.Now(),
		}
		select {
		case tm.msgQs.Confirmation <- detail:
		default:
			lgTransport.Warn("confirmation channel full, dropping inline detail", "distributionID", msg.DistributionID)
		}
	}

	return err
}

// EnqueueForCombiner enqueues a zone update for reliable delivery to the combiner.
// Called by SynchedDataEngine when a zone update needs to reach the combiner.
// If distID is non-empty, it is used as the distribution ID; otherwise a new one is generated.
// Returns the distributionID for tracking and any error.
//
// Nothing goes to the combiner under a serial and step it has not confirmed
// holding (plan S10): an update for a zone whose combiner does not hold what
// this agent hands it waits, in order, and goes out once it does
// (handoverTracker.gate).
func (tm *MPTransportBridge) EnqueueForCombiner(zone ZoneName, update *ZoneUpdate, distID string) (string, error) {
	if _, err := tm.getCombinerID(); err != nil {
		return "", fmt.Errorf("EnqueueForCombiner: %w", err)
	}
	if distID == "" {
		distID = transport.GenerateDistributionID()
	}
	if waiting, err := tm.handover.gate(zone, update, distID); waiting || err != nil {
		return distID, err
	}
	id, err := tm.enqueueToCombiner(zone, update, distID)
	if err != nil {
		tm.handover.unsent(distID) // not sent: no final word will come
	}
	return id, err
}

// enqueueToCombiner puts a message on the queue to the combiner, past the
// hand-over's gate: the hand-over itself, and what the gate lets through.
func (tm *MPTransportBridge) enqueueToCombiner(zone ZoneName, update *ZoneUpdate, distID string) (string, error) {
	combinerID, err := tm.getCombinerID()
	if err != nil {
		return "", fmt.Errorf("EnqueueForCombiner: %w", err)
	}

	if distID == "" {
		distID = transport.GenerateDistributionID()
	}
	msg := &transport.OutgoingMessage{
		DistributionID: distID,
		RecipientID:    string(combinerID),
		Zone:           string(zone),
		Payload:        update,
		Priority:       transport.PriorityHigh,
	}

	return distID, tm.ReliableQueue.Enqueue(msg)
}

// EnqueueForZoneAgents enqueues a zone update for reliable delivery to all
// remote agents involved with this zone (as determined by AgentRegistry).
// Called by SynchedDataEngine when a locally-originated update needs to
// reach all peer agents. Uses the same distID for all agents so the
// originating agent can correlate confirmations from combiner and agents.
func (tm *MPTransportBridge) EnqueueForZoneAgents(zone ZoneName, update *ZoneUpdate, distID string) error {
	agents, err := tm.getAllAgentsForZone(zone)
	if err != nil {
		return fmt.Errorf("EnqueueForZoneAgents: %w", err)
	}

	if len(agents) == 0 {
		lgTransport.Debug("no remote agents for zone, nothing to enqueue", "zone", zone)
		return nil
	}

	var enqueueErrors []string
	for _, agentID := range agents {
		msg := &transport.OutgoingMessage{
			DistributionID: distID,
			RecipientID:    string(agentID),
			Zone:           string(zone),
			Payload:        update,
			Priority:       transport.PriorityNormal,
		}

		if err := tm.ReliableQueue.Enqueue(msg); err != nil {
			enqueueErrors = append(enqueueErrors, fmt.Sprintf("%s: %v", agentID, err))
		}
	}

	if len(enqueueErrors) > 0 {
		return fmt.Errorf("failed to enqueue for some agents: %v", enqueueErrors)
	}

	lgTransport.Info("enqueued zone update for agents", "count", len(agents), "zone", zone, "distributionID", distID)
	return nil
}

// EnqueueForSpecificAgent enqueues a zone update for a single agent.
// Used by "resync-targeted" to respond only to the requesting agent.
func (tm *MPTransportBridge) EnqueueForSpecificAgent(zone ZoneName, agentID AgentId, update *ZoneUpdate, distID string) error {
	if tm.ReliableQueue == nil {
		return fmt.Errorf("EnqueueForSpecificAgent: reliable queue not configured")
	}

	msg := &transport.OutgoingMessage{
		DistributionID: distID,
		RecipientID:    string(agentID),
		Zone:           string(zone),
		Payload:        update,
		Priority:       transport.PriorityNormal,
	}

	if err := tm.ReliableQueue.Enqueue(msg); err != nil {
		return fmt.Errorf("EnqueueForSpecificAgent: %s: %w", agentID, err)
	}

	lgTransport.Info("enqueued zone update for specific agent", "agent", agentID, "zone", zone, "distributionID", distID)
	return nil
}

// GetQueueStats returns statistics from the reliable message queue.
func (tm *MPTransportBridge) GetQueueStats() transport.QueueStats {
	if tm.ReliableQueue == nil {
		return transport.QueueStats{}
	}
	return tm.ReliableQueue.GetStats()
}

// GetQueuePendingMessages returns a snapshot of all pending messages in the queue.
func (tm *MPTransportBridge) GetQueuePendingMessages() []transport.PendingMessageInfo {
	if tm.ReliableQueue == nil {
		return nil
	}
	return tm.ReliableQueue.GetPendingMessages()
}

// MarkDeliveryConfirmed marks a queued message as confirmed by the recipient.
// senderID is the identity of the confirming party (= the original message recipient).
func (tm *MPTransportBridge) MarkDeliveryConfirmed(distributionID string, senderID string) bool {
	if tm.ReliableQueue == nil {
		return false
	}
	return tm.ReliableQueue.MarkConfirmed(distributionID, senderID)
}

// --- Helper methods ---

// getCombinerID returns the combiner's AgentId, set at construction time from config.
func (tm *MPTransportBridge) getCombinerID() (AgentId, error) {
	if tm.combinerID != "" {
		return tm.combinerID, nil
	}
	return "", fmt.Errorf("combiner ID not configured")
}

// getAllAgentsForZone returns the AgentIds of all remote agents for a zone.
// Uses AgentRegistry.GetZoneAgentData() which reads the HSYNC RRset.
func (tm *MPTransportBridge) getAllAgentsForZone(zone ZoneName) ([]AgentId, error) {
	if tm.agentRegistry == nil {
		return nil, fmt.Errorf("no agent registry")
	}

	zad, err := tm.agentRegistry.GetZoneAgentData(zone)
	if err != nil {
		return nil, err
	}

	var agents []AgentId
	for _, agent := range zad.Agents {
		agents = append(agents, agent.ID)
	}

	return agents, nil
}

// GetDistributionRecipients returns the list of recipient identities that will
// receive an update for the given zone. This is used by the SynchedDataEngine to
// populate TrackedRR.ExpectedRecipients so that ProcessConfirmation knows who
// must confirm before transitioning Pending → Accepted.
// If skipCombiner is true, the combiner is excluded from the list.
func (tm *MPTransportBridge) GetDistributionRecipients(zone ZoneName, skipCombiner bool) []string {
	var recipients []string

	// Add combiner unless skipped
	if !skipCombiner && tm.combinerID != "" {
		recipients = append(recipients, string(tm.combinerID))
	}

	// Add all remote agents for this zone
	agents, err := tm.getAllAgentsForZone(zone)
	if err != nil {
		lgTransport.Error("failed to get zone agents", "zone", zone, "err", err)
	} else {
		for _, a := range agents {
			recipients = append(recipients, string(a))
		}
	}

	return recipients
}

// --- Phase 6: DNSKEY Propagation Tracking and KEYSTATE Signaling ---

// PendingDnskeyPropagation tracks a DNSKEY distribution awaiting confirmation from all remote agents.
type PendingDnskeyPropagation struct {
	Zone           ZoneName
	DistributionID string
	KeyTags        []uint16         // DNSKEY key tags being propagated
	Removed        map[uint16]bool  // those of KeyTags the distribution removes
	ExpectedAgents map[AgentId]bool // Agents we're waiting for (true = confirmed)
	// Results is each agent's answer per key: "applied", "rejected" or
	// "ignored"; an agent has answered once every key has one.
	Results map[AgentId]map[uint16]string
	// Signing are those of ExpectedAgents whose provider signs the zone
	// (its HSYNC identity's label is among the HSYNCPARAM signers); nil
	// when the zone is not here to ask.
	Signing  map[AgentId]bool
	Rejected bool // True if a rejection was noted (noteRejectionLocked); only logged
	// Reasons is, per agent and key, the reason of a rejection by an agent
	// that could hold a key when it rejected (noteRejectionLocked). outcome
	// reads those of agents that still can.
	Reasons   map[AgentId]map[uint16]string
	CreatedAt time.Time
	// Stamps is each of ExpectedAgents' stamp per key: that of the answer
	// that gave the key its result (Results), carried with the result by a
	// resend (S5b). A later confirmation moves none: an agent's keys may
	// have their results from different answers, and S8 judges each result
	// by its own answer's stamp.
	Stamps map[AgentId]map[uint16]*MsgStamp
}

// foldIntoResend lets the resend of keys (#256), tracked as resendID, take
// over the zone's pending DNSKEY propagations of the same distribution: the
// same key tags, removing the same of them. Each such tracking ends here,
// which a final word that credited nothing left open: otherwise one more
// stayed with every resend. What its agents had answered positively
// (applied, ignored) is carried over, and its ID points at the resend's
// (supersededBy), so an answer to it that comes late still counts. An agent
// slower than the resend interval is then not asked over and over to no
// end. A rejection is not carried: the resend asks again, and its answer
// decides. Any other tracking is left to finish on its own: an add's
// "applied" is not a removal's, and a late success is scored against every
// key of the resend, so a tracking of fewer keys would credit the rest.
func (tm *MPTransportBridge) foldIntoResend(zone ZoneName, resendID string) {
	tm.dnskeyPropMu.Lock()
	defer tm.dnskeyPropMu.Unlock()
	resend := tm.pendingDnskeyPropagations[resendID]
	if resend == nil {
		return
	}
	tm.pruneSupersededLocked(time.Now())
	for distID, prop := range tm.pendingDnskeyPropagations {
		if distID == resendID || prop.Zone != zone || len(prop.KeyTags) == 0 {
			continue
		}
		if !sameDistribution(prop, resend) {
			continue
		}
		for agent, results := range prop.Results {
			for kt, r := range results {
				// a result carried goes with the stamp of the answer that
				// gave it (S8 judges it by that); a member with no vote that
				// timed out is not waited for again (design 4)
				if r == "applied" || r == "ignored" || r == "timed out" {
					resend.setResultLocked(agent, kt, r, prop.Stamps[agent][kt])
				}
			}
		}
		delete(tm.pendingDnskeyPropagations, distID)
		if tm.supersededBy == nil {
			tm.supersededBy = map[string]supersession{}
		}
		for old, s := range tm.supersededBy {
			if s.to == distID {
				tm.supersededBy[old] = supersession{to: resendID, at: s.at}
			}
		}
		tm.supersededBy[distID] = supersession{to: resendID, at: time.Now()}
		lgTransport.Info("a DNSKEY propagation is superseded by a resend of its keys", "zone", zone, "distributionID", distID, "resend", resendID, "keyTags", len(prop.KeyTags))
	}
	tm.finishDnskeyPropagationLocked(resendID, resend)
}

// supersession: the resend that took a DNSKEY propagation over, and when.
// No answer to the earlier distribution comes after the reliable queue has
// given it up (noteMaxAge), so the alias is dropped then: a key that is
// resent for as long as its tracking stays open leaves no more aliases than
// a day's resends.
type supersession struct {
	to string
	at time.Time
}

// pruneSupersededLocked drops the aliases no late answer can use any more.
// Under dnskeyPropMu.
func (tm *MPTransportBridge) pruneSupersededLocked(now time.Time) {
	for old, s := range tm.supersededBy {
		if now.Sub(s.at) > noteMaxAge {
			delete(tm.supersededBy, old)
		}
	}
}

// sameDistribution is whether two DNSKEY propagations carry the same key
// tags and remove the same of them.
func sameDistribution(a, b *PendingDnskeyPropagation) bool {
	if len(a.KeyTags) != len(b.KeyTags) {
		return false
	}
	for _, kt := range a.KeyTags {
		if !slices.Contains(b.KeyTags, kt) || a.Removed[kt] != b.Removed[kt] {
			return false
		}
	}
	for _, kt := range b.KeyTags {
		if !slices.Contains(a.KeyTags, kt) {
			return false
		}
	}
	return true
}

// setResultLocked records an agent's answer for a key of the propagation,
// with the answer's stamp, unless it has one, and marks the agent answered
// once every key has one. Under dnskeyPropMu.
func (prop *PendingDnskeyPropagation) setResultLocked(agent AgentId, kt uint16, result string, ms *MsgStamp) {
	if _, expected := prop.ExpectedAgents[agent]; !expected || !slices.Contains(prop.KeyTags, kt) {
		return
	}
	if prop.Results == nil {
		prop.Results = map[AgentId]map[uint16]string{}
	}
	if prop.Results[agent] == nil {
		prop.Results[agent] = map[uint16]string{}
	}
	if prop.Results[agent][kt] == "" {
		prop.Results[agent][kt] = result
		prop.stampResultLocked(agent, kt, ms)
	}
	if len(prop.Results[agent]) == len(prop.KeyTags) {
		prop.ExpectedAgents[agent] = true
	}
}

// TrackDnskeyPropagation registers a DNSKEY distribution for confirmation tracking.
// Called by SynchedDataEngine after enqueueing DNSKEY changes for remote agents,
// with its ctx, which ends the wait for members with no vote.
func (tm *MPTransportBridge) TrackDnskeyPropagation(ctx context.Context, zone ZoneName, distID string, keyTags, removedTags []uint16, agents []AgentId) {
	tm.dnskeyPropMu.Lock()
	defer tm.dnskeyPropMu.Unlock()

	expected := make(map[AgentId]bool, len(agents))
	for _, a := range agents {
		expected[a] = false // false = not yet confirmed
	}
	removed := map[uint16]bool{}
	for _, kt := range removedTags {
		removed[kt] = true
	}

	tm.pendingDnskeyPropagations[distID] = &PendingDnskeyPropagation{
		Zone:           zone,
		DistributionID: distID,
		KeyTags:        keyTags,
		Removed:        removed,
		ExpectedAgents: expected,
		Signing:        signingAgents(zone, agents),
		CreatedAt:      time.Now(),
	}

	lgTransport.Info("tracking DNSKEY propagation", "zone", zone, "distributionID", distID, "agents", len(agents), "keyTags", len(keyTags))
	// A member with no vote is waited for up to the time-out (design 4). A
	// voting member may come to have none while the distribution waits (a
	// thaw), so the look is always made, and made again while it waits.
	tm.noRoleAfter(ctx, distID)
}

// noRoleAfter has dnskeyNoRoleTimedOut look at the distribution after the
// time-out, unless ctx ends first.
func (tm *MPTransportBridge) noRoleAfter(ctx context.Context, distID string) {
	go func() {
		timer := time.NewTimer(tm.noRoleWait())
		defer timer.Stop()
		select {
		case <-timer.C:
			tm.dnskeyNoRoleTimedOut(ctx, distID)
		case <-ctx.Done():
		}
	}()
}

// noRoleWait is how long a DNSKEY distribution waits for a member with no
// vote.
func (tm *MPTransportBridge) noRoleWait() time.Duration {
	if tm.noRoleTimeout > 0 {
		return tm.noRoleTimeout
	}
	return noRoleTimeoutDefault
}

// dnskeyNoRoleTimedOut ends the wait of a DNSKEY distribution for the
// members with no vote that have not answered by the time-out (design 4):
// each counts as answered, neither applying the keys nor rejecting them,
// with one log line, and the distribution goes on without it. A member that
// can hold a key (canHoldAKey) is waited for as before, and looked at again
// after another time-out, in case it cannot by then.
func (tm *MPTransportBridge) dnskeyNoRoleTimedOut(ctx context.Context, distID string) {
	tm.dnskeyPropMu.Lock()
	defer tm.dnskeyPropMu.Unlock()
	distID, ok := tm.dnskeyNoRoleLookLocked(distID, "")
	if !ok {
		return
	}
	if _, waits := tm.pendingDnskeyPropagations[distID]; waits {
		tm.noRoleAfter(ctx, distID)
	}
}

// dnskeyNoRoleLookLocked is the look itself, with dnskeyPropMu held, at every
// member that has run out its time, or at only that one member, when named.
// Reported is the distribution looked at, a resend that took distID over; false
// for none.
func (tm *MPTransportBridge) dnskeyNoRoleLookLocked(distID string, only AgentId) (string, bool) {
	prop, ok := tm.pendingDnskeyPropagations[distID]
	if !ok {
		// folded into a resend (foldIntoResend), which a signer sends sooner
		// than the time-out: the time-out counts from the first, so the
		// resend that took it over is looked at now
		if s, folded := tm.supersededBy[distID]; folded {
			distID = s.to
			prop, ok = tm.pendingDnskeyPropagations[distID]
		}
	}
	if !ok {
		return distID, false
	}
	for _, a := range slices.Sorted(maps.Keys(prop.ExpectedAgents)) {
		if prop.ExpectedAgents[a] || canHoldAKey(prop.Zone, a) {
			continue
		}
		if only != "" && !sameName(string(a), string(only)) {
			continue
		}
		lgTransport.Warn("a member with no vote did not confirm in time, going on", "zone", prop.Zone, "member", a, "what", "the DNSKEY distribution "+distID)
		for _, kt := range prop.KeyTags {
			prop.setResultLocked(a, kt, "timed out", nil) // no answer, no stamp
		}
	}
	tm.finishDnskeyPropagationLocked(distID, prop)
	return distID, true
}

// lookAgainAtDnskeyPropagations has every DNSKEY distribution of the zone
// look again at the provider that left the key confirmers (S17b): each that
// waits only for it goes on now. A distribution's other members wait out its
// own time-out, however long it has run.
func (tm *MPTransportBridge) lookAgainAtDnskeyPropagations(zone ZoneName, left AgentId) {
	tm.dnskeyPropMu.Lock()
	defer tm.dnskeyPropMu.Unlock()
	var ids []string
	for id, prop := range tm.pendingDnskeyPropagations {
		if sameName(string(prop.Zone), string(zone)) {
			ids = append(ids, id)
		}
	}
	for _, id := range ids {
		tm.dnskeyNoRoleLookLocked(id, left)
	}
}

// signingAgents: those of a zone's agents whose confirmations a key's
// distribution expects, by the identities of the step's KeyConfirmers (plan
// S13): a leaving signer counts until it leaves them. nil when the zone or its
// HSYNCPARAM is not here to ask; the tracker then takes every answer as it
// comes.
func signingAgents(zone ZoneName, agents []AgentId) map[AgentId]bool {
	mpzd, ok := Zones.Get(dns.Fqdn(string(zone)))
	if !ok || mpzd == nil {
		return nil
	}
	if in := mpzd.instructions(); in == nil || !in.HasParam {
		return nil
	}
	signing := identities(mpzd.roles().KeyConfirmers)
	out := map[AgentId]bool{}
	for _, a := range agents {
		if isAmong(signing, a) {
			out[a] = true
		}
	}
	return out
}

// outcome: each key's result once every agent has answered. A key any
// agent rejected is rejected. So is a key a signing provider ignored: its
// combiner applies no key of ours though HSYNCPARAM names it a signer (the
// two sides disagree about who signs), so the key is not at a provider
// whose answers it would sign (design §5.4: every signing provider has
// applied the key). An ignored answer from a provider that does not sign
// the zone is no obstacle. When who signs is not known here (Signing nil),
// an ignored answer counts as it comes. What a member that cannot hold a key
// answers decides nothing (canHoldAKey): it stays in Results, and rejects no
// key. This is read here, at the end, so what a leaving provider answered
// stops counting when it leaves the key confirmers. A rejection counts only if
// the agent could hold a key when it rejected too: a member with no role that
// gains a vote is not asked again, and what it rejected before decides nothing.
// The reason given is that of a rejection that counts, or else of a signing
// provider's ignoring the key.
func (prop *PendingDnskeyPropagation) outcome() (propagated, removed, rejected []uint16, rejectionMsg string) {
	agents := make([]string, 0, len(prop.Results))
	for a := range prop.Results {
		agents = append(agents, string(a))
	}
	sort.Strings(agents)
	var ignoredMsg string
	for _, kt := range prop.KeyTags {
		bad := false
		for _, a := range agents {
			switch r := prop.Results[AgentId(a)][kt]; {
			case r == "rejected" && canHoldAKey(prop.Zone, AgentId(a)):
				if reason, noted := prop.Reasons[AgentId(a)][kt]; noted {
					bad = true
					if rejectionMsg == "" {
						rejectionMsg = reason
					}
				}
			case r == "ignored" && prop.Signing[AgentId(a)] && canHoldAKey(prop.Zone, AgentId(a)):
				bad = true
				if ignoredMsg == "" {
					ignoredMsg = fmt.Sprintf("%s ignored the key, though its provider is one of the zone's signers", a)
				}
			}
		}
		switch {
		case bad:
			rejected = append(rejected, kt)
		case prop.Removed[kt]:
			removed = append(removed, kt)
		default:
			propagated = append(propagated, kt)
		}
	}
	if rejectionMsg == "" {
		rejectionMsg = ignoredMsg
	}
	return propagated, removed, rejected, rejectionMsg
}

// noteRejectionLocked: an agent has rejected a key. What a member that cannot
// hold a key rejects decides nothing, then or later (outcome), so only what
// another agent rejects is noted, with its reason. Under dnskeyPropMu.
func (prop *PendingDnskeyPropagation) noteRejectionLocked(agent AgentId, kt uint16, reason string) {
	if !canHoldAKey(prop.Zone, agent) {
		return
	}
	prop.Rejected = true
	if prop.Reasons == nil {
		prop.Reasons = map[AgentId]map[uint16]string{}
	}
	if prop.Reasons[agent] == nil {
		prop.Reasons[agent] = map[uint16]string{}
	}
	prop.Reasons[agent][kt] = reason
}

// ProcessDnskeyConfirmation checks if a confirmation is for a pending DNSKEY propagation.
// If so, marks the agent as confirmed. When all agents have confirmed, sends KEYSTATE
// "propagated" to the signer. If any agent rejects, sends KEYSTATE "rejected".
// Returns true if this confirmation was for a DNSKEY propagation (handled here).
// dnskeyKeyTagsOf: the key tags among a confirmation's record strings.
func dnskeyKeyTagsOf(records []string) map[uint16]bool {
	out := map[uint16]bool{}
	for _, r := range records {
		rr, err := dns.NewRR(r)
		if err != nil {
			continue
		}
		if dk, ok := rr.(*dns.DNSKEY); ok {
			out[dk.KeyTag()] = true
		}
	}
	return out
}

// ProcessDnskeyConfirmation reads what a remote agent's confirmation says
// about each DNSKEY being propagated (tdns-mp #57, design §5.4), per key:
// applied when the key is among the records applied (or removed, for a
// removal), whatever the status says beside that (success, or a partial
// that applied ours and rejected someone else's); rejected when the key is
// among the rejected items, or the whole answer is a rejection (status
// rejected, or failed with rejected items: the combiner's "error" for an
// all-rejected update), which rejects every key of the distribution the
// answer does not apply. A plain success naming no record (a relay's
// summary) applies every key. An "ignored" answer (a provider that does not
// sign the zone applies no DNSKEY of ours) is final too, neither applied
// nor rejected, and so is a key a partial names as ignored. Pending, and a
// partial that says nothing about a key, leave that key waiting; the
// signer's resend timer sends again. An agent has answered once every key
// has a result from it. Once every expected agent answered, each key's
// result goes to the signer: "rejected" when any agent rejected it, else
// "propagated" (or "removed" for a key the distribution removed), with the
// distribution's send time. Each result keeps the stamp of the answer
// that gave it (S5b).
// Returns true if the confirmation was for a DNSKEY propagation.
func (tm *MPTransportBridge) ProcessDnskeyConfirmation(distID string, source string, status string, done []string, rejectedItems []RejectedItemInfo) bool {
	return tm.processDnskeyConfirmation(distID, source, status, done, nil, rejectedItems, false, nil)
}

// processDnskeyConfirmation is ProcessDnskeyConfirmation with the records
// the confirmation names as ignored (#288), whether the answer is "not
// yet" (notYet: a peer at other instructions than the send, rule 6, plan
// S8), and its stamp, ms (S5b). A key such an answer does not apply gets no
// result: its rejection or its "ignored" is no decision, and the key
// machine reads the key as pending.
func (tm *MPTransportBridge) processDnskeyConfirmation(distID string, source string, status string, done, ignoredRecords []string, rejectedItems []RejectedItemInfo, notYet bool, ms *MsgStamp) bool {
	tm.dnskeyPropMu.Lock()
	defer tm.dnskeyPropMu.Unlock()

	prop, exists := tm.pendingDnskeyPropagations[distID]
	// a late answer to a propagation a resend of its keys took over counts
	// there, but only for what it applied: the resend's own answer decides
	// a rejection (foldIntoResend)
	late := false
	if !exists {
		if s, ok := tm.supersededBy[distID]; ok {
			if prop, exists = tm.pendingDnskeyPropagations[s.to]; exists {
				late = true
				distID = s.to
			}
		}
	}
	if !exists {
		// an asker at other instructions than the answer decided nothing
		// yet about the keys it overtook
		if ans := tm.answersSent[distID]; ans != nil && ans.asker == AgentId(source) && !notYet {
			tm.creditFromAnswerLocked(ans, AgentId(source), status, ignoredRecords, rejectedItems, ms)
		}
		return false // Not a DNSKEY propagation confirmation
	}
	agentID := AgentId(source)
	if _, expected := prop.ExpectedAgents[agentID]; !expected {
		return true
	}
	// who signs is asked again while it is not known: the zone, or its
	// HSYNC data, may not have been here yet when the tracking started
	if prop.Signing == nil {
		agents := make([]AgentId, 0, len(prop.ExpectedAgents))
		for a := range prop.ExpectedAgents {
			agents = append(agents, a)
		}
		prop.Signing = signingAgents(prop.Zone, agents)
	}
	if prop.Results == nil {
		prop.Results = map[AgentId]map[uint16]string{}
	}
	results := prop.Results[agentID]
	if results == nil {
		results = map[uint16]string{}
		prop.Results[agentID] = results
	}

	var rejectedRecords []string
	for _, ri := range rejectedItems {
		rejectedRecords = append(rejectedRecords, ri.Record)
	}
	rejectedTags, doneTags, ignoredTags := dnskeyKeyTagsOf(rejectedRecords), dnskeyKeyTagsOf(done), dnskeyKeyTagsOf(ignoredRecords)
	wholeRejection := status == transport.ConfirmRejected.String() || (status == transport.ConfirmFailed.String() && len(rejectedItems) > 0)
	// a success covers every key of the distribution: the peer lists in
	// done what it changed, and a key it did not list was already there
	// (a distribution that carries the zone's whole served set, as the
	// first one after the agent's local set was reset does, gets a done
	// list of the new keys only; lab run 2026-09-16, finding 5)
	success := status == transport.ConfirmSuccess.String()
	// "ignored" is a final answer too: a provider that does not sign the
	// zone applies no DNSKEY of ours (its combiner serves the zone as it
	// gets it from the signer), and says so. From such a provider it is
	// no obstacle to the key: neither applied nor rejected, the peer has
	// answered. From a signing provider it rejects the key once every
	// agent has answered (outcome): the key is not where it must be.
	ignored := status == transport.ConfirmIgnored.String() && len(rejectedItems) == 0
	reason := "rejected by " + source
	if len(rejectedItems) > 0 {
		reason = rejectedItems[0].Reason
	}
	for _, kt := range prop.KeyTags {
		if results[kt] != "" {
			continue // a key's first final answer from an agent stands
		}
		switch {
		case notYet && !doneTags[kt]:
			// no decision yet: sent again when the two are in step
		case late && (rejectedTags[kt] || (wholeRejection && !doneTags[kt])):
			// a late rejection: the resend's answer decides
		case rejectedTags[kt] || (wholeRejection && !doneTags[kt]):
			results[kt] = "rejected"
			prop.noteRejectionLocked(agentID, kt, reason)
			lgTransport.Warn("DNSKEY confirmation rejected a key", "zone", prop.Zone, "distributionID", distID, "agent", source, "keytag", kt, "status", status, "reason", reason)
		case doneTags[kt] || success:
			results[kt] = "applied"
			lgTransport.Info("DNSKEY confirmation applied a key", "zone", prop.Zone, "distributionID", distID, "agent", source, "keytag", kt, "status", status, "listed", doneTags[kt])
		case ignored || ignoredTags[kt]:
			results[kt] = "ignored"
			if prop.Signing[agentID] {
				lgTransport.Warn("DNSKEY confirmation: a signing provider ignored our key; its combiner does not take it for a signer of the zone", "zone", prop.Zone, "distributionID", distID, "agent", source, "keytag", kt)
			} else {
				lgTransport.Info("DNSKEY confirmation: the peer does not apply our keys (not a signer); answered", "zone", prop.Zone, "distributionID", distID, "agent", source, "keytag", kt)
			}
		}
		if results[kt] != "" {
			prop.stampResultLocked(agentID, kt, ms)
		}
	}
	if len(results) == len(prop.KeyTags) && len(prop.KeyTags) > 0 {
		prop.ExpectedAgents[agentID] = true
	} else {
		lgTransport.Info("DNSKEY confirmation not final for every key; still waiting", "zone", prop.Zone, "distributionID", distID, "agent", source, "status", status, "answered", len(results), "keys", len(prop.KeyTags))
	}
	tm.finishDnskeyPropagationLocked(distID, prop)
	return true
}

// finishDnskeyPropagationLocked sends each key's result to the signer once
// every expected agent has answered, and ends the tracking. Under
// dnskeyPropMu.
func (tm *MPTransportBridge) finishDnskeyPropagationLocked(distID string, prop *PendingDnskeyPropagation) {
	// Check if all agents have answered
	for _, confirmed := range prop.ExpectedAgents {
		if !confirmed {
			return // Still waiting for more confirmations
		}
	}

	// All agents answered — each key's result to the signer
	lgTransport.Info("all agents answered the DNSKEY propagation", "zone", prop.Zone, "distributionID", distID, "agents", len(prop.ExpectedAgents), "rejected", prop.Rejected)
	zone := prop.Zone
	sentAt := prop.CreatedAt
	propagated, removed, rejected, rejectionMsg := prop.outcome()
	delete(tm.pendingDnskeyPropagations, distID)
	for old, s := range tm.supersededBy {
		if s.to == distID {
			delete(tm.supersededBy, old)
		}
	}

	// Send KEYSTATE asynchronously (don't hold the mutex); the kind of
	// distribution each key's answer is about travels as the signal:
	// "propagated" for a key sent, "removed" for a key removed
	go func() {
		if len(rejected) > 0 {
			tm.sendKeystateToSigner(zone, rejected, "rejected", rejectionMsg, sentAt)
		}
		if len(propagated) > 0 {
			tm.sendKeystateToSigner(zone, propagated, "propagated", "all remote agents confirmed", sentAt)
		}
		if len(removed) > 0 {
			tm.sendKeystateToSigner(zone, removed, "removed", "all remote agents confirmed the removal", sentAt)
		}
	}()
}

// sentAnswer is an answer to a request for a zone's state that this agent
// sent: the zone, the asker, when, and the keys of its DNSKEY operation,
// which is this agent's whole DNSKEY set as its signer's inventory had it.
type sentAnswer struct {
	zone  ZoneName
	asker AgentId
	at    time.Time
	keys  map[uint16]bool
}

// noteCatchUpAnswer remembers an answer with a DNSKEY operation, so that the
// asker's final confirmation of it counts for the DNSKEY propagations it
// overtook (creditFromAnswerLocked). One answer per zone and asker is
// remembered, the latest: a newer one takes the older one's place, as it
// takes its place in the queue (catchUpAnswer). What is kept is then
// bounded by the zones and the peers, however often a peer asks. An older
// answer that was delivered before it was replaced, and is confirmed,
// credits nothing; the newer answer's confirmation does, and a key left
// waiting is sent again by the signer's resend.
func (tm *MPTransportBridge) noteCatchUpAnswer(distID string, zone ZoneName, asker AgentId, keys map[uint16]bool) {
	tm.dnskeyPropMu.Lock()
	defer tm.dnskeyPropMu.Unlock()
	if tm.answersSent == nil {
		tm.answersSent = map[string]*sentAnswer{}
	}
	if tm.answerTo == nil {
		tm.answerTo = map[ZoneName]map[AgentId]string{}
	}
	if tm.answerTo[zone] == nil {
		tm.answerTo[zone] = map[AgentId]string{}
	}
	if older := tm.answerTo[zone][asker]; older != "" {
		delete(tm.answersSent, older)
	}
	tm.answerTo[zone][asker] = distID
	tm.answersSent[distID] = &sentAnswer{zone: zone, asker: asker, at: time.Now(), keys: keys}
}

// creditFromAnswerLocked takes the asker's final confirmation of an answer
// as its word on the keys of every DNSKEY propagation of the zone, made
// before the answer, that still waits for that agent. An answer can reach
// the asker before a distribution of the same keys; that distribution is
// then stale there, and the asker leaves out of its confirmation the keys
// that only the answer's forward, not yet confirmed by its combiner, has
// brought (dnskeyAwaitingAnswer). The answer's final confirmation follows
// that combiner's. A success says the asker's combiner holds the answer's
// set: a key added that is in it is applied, and a key removed that is not
// in it is removed. A rejection names its keys; an "ignored" covers the
// answer's keys as a direct answer does, and so does a key named as
// ignored (#288). Each result keeps ms, the confirmation's stamp, as a
// direct answer's does (S5b). Under dnskeyPropMu.
func (tm *MPTransportBridge) creditFromAnswerLocked(ans *sentAnswer, agent AgentId, status string, ignoredRecords []string, rejectedItems []RejectedItemInfo, ms *MsgStamp) {
	var rejectedRecords []string
	for _, ri := range rejectedItems {
		rejectedRecords = append(rejectedRecords, ri.Record)
	}
	rejectedTags := dnskeyKeyTagsOf(rejectedRecords)
	success := status == transport.ConfirmSuccess.String()
	ignored := status == transport.ConfirmIgnored.String() && len(rejectedItems) == 0
	ignoredTags := dnskeyKeyTagsOf(ignoredRecords)
	for distID, prop := range tm.pendingDnskeyPropagations {
		if prop.Zone != ans.zone || prop.CreatedAt.After(ans.at) {
			continue
		}
		if answered, expected := prop.ExpectedAgents[agent]; !expected || answered {
			continue
		}
		if prop.Results == nil {
			prop.Results = map[AgentId]map[uint16]string{}
		}
		results := prop.Results[agent]
		if results == nil {
			results = map[uint16]string{}
			prop.Results[agent] = results
		}
		for _, kt := range prop.KeyTags {
			if results[kt] != "" {
				continue
			}
			covered := ans.keys[kt] != prop.Removed[kt] // an add in the set, a removal not in it
			switch {
			case rejectedTags[kt]:
				results[kt] = "rejected"
				prop.noteRejectionLocked(agent, kt, rejectedItems[0].Reason) // the key is named among them
			case success && covered:
				results[kt] = "applied"
			case (ignored || ignoredTags[kt]) && covered:
				results[kt] = "ignored"
			}
			if results[kt] != "" {
				prop.stampResultLocked(agent, kt, ms)
			}
		}
		lgTransport.Info("DNSKEY propagation answered by the asker's confirmation of an answer it overtook", "zone", prop.Zone, "distributionID", distID, "agent", agent, "status", status, "answered", len(results), "keys", len(prop.KeyTags))
		if len(results) == len(prop.KeyTags) && len(prop.KeyTags) > 0 {
			prop.ExpectedAgents[agent] = true
		}
		tm.finishDnskeyPropagationLocked(distID, prop)
	}
}

// NoteForeignKeyStates records what a provider says about its keys in a
// DNSKEY operation it sent (tdns-mp #58) and hands the zone's complete
// latest set on to our signer. An operation without key states (an older
// release) says nothing: what that provider said before, if anything,
// stands, and a provider that never said leaves its keys undecided at
// the signer (Q9). One exception: a replace of the whole DNSKEY set by no
// record at all, from a provider whose key states this agent already
// holds, is that provider's word that it has no key now. A sender that
// says what it holds its keys as says it with every record it sends, and
// the wire between providers carries no empty list, so this is the only
// shape its empty word can take; a provider that never said gets no entry
// from it. The entry stays, with no key in it: the provider has spoken,
// and the signer is told so by name (S7, the empty-share clause of A2.2).
func (tm *MPTransportBridge) NoteForeignKeyStates(zone ZoneName, from AgentId, ops []core.RROperation) {
	tm.noteForeignKeyStates(zone, from, ops, false)
}

// noteForeignKeyStates is NoteForeignKeyStates for an update that may be a
// complete answer to a request for the zone's state. A complete answer
// whose DNSKEY operation lists no key state says that its provider has
// spoken and holds no key, also when it has not been heard from before:
// that is what makes the providers speak after the leader's restart. A
// complete answer with no DNSKEY operation says nothing about keys: its
// sender's copy of the zone does not list it in signers=. Where the
// asker's copy does, the provider stays silent and the zone's DS set
// unknown, which holds the leader's sync, and never removes the
// provider's DS at the parent.
func (tm *MPTransportBridge) noteForeignKeyStates(zone ZoneName, from AgentId, ops []core.RROperation, complete bool) {
	var states []core.KeyState
	// endsEmpty: the last DNSKEY operation replaces the whole set by no
	// record. That is what the operations leave, whatever came before it
	// in the same update: a record an earlier operation carried is gone.
	found, records, endsEmpty := false, false, false
	for _, op := range ops {
		if op.RRtype != "DNSKEY" {
			continue
		}
		if op.KeyStates != nil {
			states = append(states, op.KeyStates...)
			found = true
		}
		endsEmpty = op.Operation == "replace" && len(op.Records) == 0
		if len(op.Records) > 0 || op.Operation == "replace" {
			records = true
		}
	}
	if !found && !records {
		return
	}
	tm.foreignKeyStatesMu.Lock()
	if records {
		// the records follow the operations whether or not the sender
		// says anything about its keys: an older release's word is its
		// records alone
		if tm.foreignDnskeys == nil {
			tm.foreignDnskeys = map[ZoneName]map[AgentId][]*dns.DNSKEY{}
		}
		if tm.foreignDnskeys[zone] == nil {
			tm.foreignDnskeys[zone] = map[AgentId][]*dns.DNSKEY{}
		}
		for _, op := range ops {
			if op.RRtype == "DNSKEY" {
				tm.foreignDnskeys[zone][from] = applyDnskeyRecords(tm.foreignDnskeys[zone][from], op)
			}
		}
	}
	emptied := false
	if !found && endsEmpty {
		if _, spoke := tm.foreignKeyStates[zone][from]; spoke {
			found, emptied = true, true
		}
	}
	if !found && complete && records {
		found = true
	}
	if !found {
		tm.foreignKeyStatesMu.Unlock()
		return
	}
	if states == nil {
		// spoken, and no key: an entry with nothing in it is the record
		states = []core.KeyState{}
	}
	if tm.foreignKeyStates == nil {
		tm.foreignKeyStates = map[ZoneName]map[AgentId][]core.KeyState{}
	}
	if tm.foreignKeyStates[zone] == nil {
		tm.foreignKeyStates[zone] = map[AgentId][]core.KeyState{}
	}
	tm.foreignKeyStates[zone][from] = states
	tm.foreignKeyStatesMu.Unlock()
	if emptied {
		lgTransport.Info("a provider that had said what it holds its keys as replaced its whole DNSKEY set by none: it has no key now", "zone", zone, "agent", from)
	} else {
		lgTransport.Info("key states received from another provider", "zone", zone, "agent", from, "keys", len(states))
	}
	go tm.sendForeignKeysToSigner(zone)
}

// foreignWordFor is the zone's complete latest set of the other providers'
// key states, each with its provider's label (the agent's HSYNC3 label in
// the zone), and the labels of every provider whose word this agent holds,
// one whose latest word listed no keys included: the spoken list is how
// the signer tells such a provider's empty word from silence (S7). An
// agent with no label in the zone is left out of both, with a warning.
func (tm *MPTransportBridge) foreignWordFor(zone ZoneName) (keys []core.ForeignKeyState, spoken []string) {
	tm.foreignKeyStatesMu.Lock()
	byAgent := map[AgentId][]core.KeyState{}
	for a, st := range tm.foreignKeyStates[zone] {
		byAgent[a] = st
	}
	tm.foreignKeyStatesMu.Unlock()
	if len(byAgent) == 0 {
		return nil, nil
	}
	mpzd, ok := Zones.Get(dns.Fqdn(string(zone)))
	if !ok || mpzd == nil {
		return nil, nil
	}
	agents := make([]string, 0, len(byAgent))
	for a := range byAgent {
		agents = append(agents, string(a))
	}
	sort.Strings(agents)
	for _, a := range agents {
		matched, label, err := mpzd.matchHsyncIdentity([]string{dns.Fqdn(a)})
		if err != nil || !matched {
			lgTransport.Warn("key states from an agent with no HSYNC3 label in the zone; not handed to the signer", "zone", zone, "agent", a)
			continue
		}
		spoken = append(spoken, label)
		for _, st := range byAgent[AgentId(a)] {
			keys = append(keys, core.ForeignKeyState{Provider: label, KeyState: st})
		}
	}
	sort.Strings(spoken)
	return keys, spoken
}

// logSilentAgents says which of the zone's signing providers have not said
// anything about their keys (an older release, or not heard from since we
// started): while one of them signs the zone its KSK stays undecided at
// our signer and the zone's DS set unknown (design R9). Only the providers
// in signers= other than this agent are named: an auditor or a server that
// does not sign holds no key. Logged when the set changes, not with every
// hand-over.
func (tm *MPTransportBridge) logSilentAgents(zone ZoneName) {
	// With no transport there is no identity of this agent's to leave
	// out, and it would be named as a provider that has not spoken.
	if tm.TransportManager == nil {
		return
	}
	all := signingPeers(zone, AgentId(tm.LocalID))
	tm.foreignKeyStatesMu.Lock()
	defer tm.foreignKeyStatesMu.Unlock()
	var silent []string
	for _, a := range all {
		if _, said := tm.foreignKeyStates[zone][a]; !said {
			silent = append(silent, string(a))
		}
	}
	sort.Strings(silent)
	now := strings.Join(silent, " ")
	if tm.foreignSilentSaid == nil {
		tm.foreignSilentSaid = map[ZoneName]string{}
	}
	if tm.foreignSilentSaid[zone] == now {
		return
	}
	tm.foreignSilentSaid[zone] = now
	if len(silent) == 0 {
		lgTransport.Info("every agent of the zone has said what it holds its keys as", "zone", zone)
		return
	}
	lgTransport.Warn("agents that have not said what they hold their keys as; a signing provider among them keeps the zone's DS set unknown", "zone", zone, "agents", silent)
}

// sendForeignKeysToSigner hands our signer what the other providers said
// about their keys in the zone (KEYSTATE "foreign"): the keys, and the
// providers whose word we hold. A provider whose latest word lists no
// keys is among the spoken, so the signer learns that its keys are gone
// and gives their rows ds=0 until they go with its DNSKEYs, instead of
// keeping what it had (transition table section 3; S7).
func (tm *MPTransportBridge) sendForeignKeysToSigner(zone ZoneName) {
	keys, spoken := tm.foreignWordFor(zone)
	tm.logSilentAgents(zone)
	// nothing to hand over while nobody has spoken
	if len(keys) == 0 && len(spoken) == 0 {
		return
	}
	if tm.signerID == "" || tm.signerAddress == "" || tm.DNSTransport == nil {
		lgTransport.Debug("no signer to hand the other providers' key states to", "zone", zone)
		return
	}
	peer := tm.PeerRegistry.GetOrCreate(tm.signerID)
	host, port := parseHostPort(tm.signerAddress, 53)
	if err := peer.SetDNSCarrierAddress(&transport.Address{Host: host, Port: port, Transport: "udp"}); err != nil {
		lgTransport.Warn("signer address refused", "zone", zone, "err", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := tm.sendKeystate(ctx, peer, &PeerKeystateRequest{
		SenderID:      tm.LocalID,
		Zone:          string(zone),
		Signal:        "foreign",
		ForeignKeys:   keys,
		ForeignSpoken: spoken,
		Timestamp:     time.Now(),
	})
	if err != nil {
		lgTransport.Error("KEYSTATE foreign send to signer failed", "zone", zone, "err", err)
		return
	}
	lgTransport.Info("KEYSTATE foreign sent to signer", "zone", zone, "keys", len(keys), "spoken", spoken, "accepted", resp.Accepted, "msg", resp.Message)
}

// sendActingToSigner hands the local signer the hand-over the update
// carries, as a KEYSTATE signal "acting" (plan S11): the signer tracker's
// send. The signer's answer says only that it arrived; what it then holds
// comes in its inventory.
func (tm *MPTransportBridge) sendActingToSigner(zone ZoneName, update *ZoneUpdate, distID string) (string, error) {
	if tm.signerID == "" || tm.signerAddress == "" || tm.DNSTransport == nil {
		return "", fmt.Errorf("no signer to hand the zone over to")
	}
	peer := tm.PeerRegistry.GetOrCreate(tm.signerID)
	host, port := parseHostPort(tm.signerAddress, 53)
	if err := peer.SetDNSCarrierAddress(&transport.Address{Host: host, Port: port, Transport: "udp"}); err != nil {
		return "", fmt.Errorf("signer address refused: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := tm.sendKeystate(ctx, peer, &PeerKeystateRequest{
		SenderID:  tm.LocalID,
		Zone:      string(zone),
		Signal:    "acting",
		Acting:    update.Acting,
		Timestamp: time.Now(),
	})
	if err != nil {
		return "", err
	}
	if !resp.Accepted {
		return "", fmt.Errorf("the signer did not take it: %s", resp.Message)
	}
	return distID, nil
}

// sendKeystateToSigner sends a KEYSTATE message to the local signer.
// signal is "propagated", "rejected", or "removed".
func (tm *MPTransportBridge) sendKeystateToSigner(zone ZoneName, keyTags []uint16, signal string, message string, at time.Time) {
	if tm.signerID == "" || tm.signerAddress == "" {
		lgTransport.Warn("no signer configured, cannot send KEYSTATE", "zone", zone, "signerID", tm.signerID, "signerAddress", tm.signerAddress, "signal", signal)
		return
	}

	if tm.DNSTransport == nil {
		lgTransport.Warn("no DNS transport available, cannot send KEYSTATE", "zone", zone, "signal", signal)
		return
	}

	// Get or create signer peer
	peer := tm.PeerRegistry.GetOrCreate(tm.signerID)
	// Parse address into host:port
	host, port := parseHostPort(tm.signerAddress, 53)
	if err := peer.SetDNSCarrierAddress(&transport.Address{
		Host:      host,
		Port:      port,
		Transport: "udp",
	}); err != nil {
		lgTransport.Warn("signer address refused, cannot send KEYSTATE", "zone", zone, "err", err, "signal", signal)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Send one KEYSTATE per key tag
	for _, keyTag := range keyTags {
		req := &PeerKeystateRequest{
			SenderID:  tm.LocalID,
			Zone:      string(zone),
			KeyTag:    keyTag,
			Signal:    signal,
			Message:   message,
			Timestamp: at, // the distribution's send time, for the signer to tell a stale answer
		}

		resp, err := tm.sendKeystate(ctx, peer, req)
		if err != nil {
			lgTransport.Error("KEYSTATE send to signer failed", "zone", zone, "keyTag", keyTag, "signal", signal, "err", err)
			continue
		}

		lgTransport.Info("KEYSTATE sent to signer", "zone", zone, "keyTag", keyTag, "signal", signal, "signer", tm.signerID, "accepted", resp.Accepted, "msg", resp.Message)
	}
}

// parseHostPort splits an address into host and port, defaulting to
// defaultPort. Uses net.SplitHostPort so bracketed IPv6 literals
// ("[::1]:53") parse correctly; bare IPv6 literals without a port
// ("::1") fall back to defaultPort.
func parseHostPort(addr string, defaultPort uint16) (string, uint16) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		// No port supplied (or bare IPv6): treat the whole string
		// as a host and apply the default port.
		return addr, defaultPort
	}
	if port, convErr := strconv.ParseUint(portStr, 10, 16); convErr == nil {
		return host, uint16(port)
	}
	return host, defaultPort
}

// dnsEndpointURI is the dns:// URI of a peer's DNS endpoint. An IPv6
// host is bracketed ("dns://[::1]:8055/").
func dnsEndpointURI(host string, port int) string {
	return "dns://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/"
}

// peerAddressLookup is the GetPeerAddress callback: the host:port a
// query-mode receiver dials to fetch a sender's CHUNK records, from the
// address the DNS carrier dials for the sender in reg.
func peerAddressLookup(reg *transport.PeerRegistry) func(senderID string) (string, bool) {
	return func(senderID string) (string, bool) {
		peer, ok := reg.Get(senderID)
		if !ok {
			return "", false
		}
		addr := peer.DNSCarrierAddress()
		if addr == nil {
			return "", false
		}
		return net.JoinHostPort(addr.Host, strconv.Itoa(int(addr.Port))), true
	}
}

// sendRfiToSigner sends an RFI message to the signer (e.g. RFI KEYSTATE to request inventory).
// Returns the ACK from the signer. The actual data comes back as a separate KEYSTATE message.
// The send is bounded at 10 s under ctx, whose end stops it.
func (tm *MPTransportBridge) sendRfiToSigner(ctx context.Context, zone string, rfiType string) error {
	if tm.signerID == "" || tm.signerAddress == "" {
		return fmt.Errorf("no signer configured (signerID=%q, signerAddress=%q)", tm.signerID, tm.signerAddress)
	}

	// Get or create signer peer with address
	peer := tm.PeerRegistry.GetOrCreate(tm.signerID)
	host, port := parseHostPort(tm.signerAddress, 53)
	if err := peer.SetDNSCarrierAddress(&transport.Address{
		Host:      host,
		Port:      port,
		Transport: "udp",
	}); err != nil {
		return err
	}

	syncReq := &PeerSyncRequest{
		SenderID:    tm.LocalID,
		Zone:        zone,
		Timestamp:   time.Now(),
		MessageType: "rfi",
		RfiType:     rfiType,
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	resp, err := tm.SendSyncWithFallback(ctx, peer, syncReq)
	if err != nil {
		return fmt.Errorf("RFI %s to signer %s failed: %w", rfiType, tm.signerID, err)
	}

	lgTransport.Info("RFI sent to signer", "rfiType", rfiType, "zone", zone, "signer", tm.signerID, "status", resp.Status)
	return nil
}

// sendRfiToCombiner sends an RFI message to the combiner (e.g. RFI EDITS to request contributions).
// Modeled on sendRfiToSigner. Uses agentRegistry for peer lookup (same as deliverToCombiner).
// The send is bounded at 10 s under ctx, whose end stops it.
func (tm *MPTransportBridge) sendRfiToCombiner(ctx context.Context, zone string, rfiType string, nonce string) error {
	if tm.agentRegistry == nil {
		return fmt.Errorf("no agent registry")
	}

	combinerID, err := tm.getCombinerID()
	if err != nil {
		return fmt.Errorf("RFI %s: %w", rfiType, err)
	}

	combiner, exists := tm.agentRegistry.S.Get(combinerID)
	if !exists {
		return fmt.Errorf("combiner %q not found in AgentRegistry", combinerID)
	}

	peer := tm.GetOrCreatePeer(combiner)

	syncReq := rfiSyncRequest(tm.LocalID, &AgentMsgPost{
		MessageType: AgentMsgRfi,
		Zone:        ZoneName(zone),
		RfiType:     rfiType,
		Nonce:       nonce,
	})

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	resp, err := tm.SendSyncWithFallback(ctx, peer, syncReq)
	if err != nil {
		return fmt.Errorf("RFI %s to combiner %s failed: %w", rfiType, combinerID, err)
	}

	lgTransport.Info("RFI sent to combiner", "rfiType", rfiType, "zone", zone, "combiner", combinerID, "status", resp.Status)
	return nil
}

// beatZones is the zone list a beat to the given peer carries: the zones in
// which both we and the peer are participants (C7: derived here, no longer
// stored on transport.Peer). The receiver uses the first one as the
// authorization scope.
func (tm *MPTransportBridge) beatZones(id AgentId) []string {
	if tm.agentRegistry == nil {
		return nil
	}
	shared := tm.agentRegistry.sharedParticipantZones(id)
	if len(shared) == 0 {
		return nil
	}
	// Order is deliberately unspecified (map iteration), exactly as the
	// pre-C7 transport.Peer.GetSharedZones was: the receiver authorizes
	// the beat on Zones[0], and a fixed order would turn one zone the
	// receiver does not list us for into a permanent refusal instead of
	// an intermittent one.
	set := make(map[string]struct{}, len(shared))
	for _, z := range shared {
		set[string(z)] = struct{}{}
	}
	zones := make([]string, 0, len(set))
	for z := range set {
		zones = append(zones, z)
	}
	return zones
}

// Start wires this role's receive path at daemon start (D3): the CHUNK
// NOTIFY handler for the roles whose handler the bridge owns (agent,
// auditor — the signer and combiner register theirs at init), then the
// RouteToCallback dispatch. It replaces the per-role snippets that lived
// in start_*.go and must run before tdns's NotifyHandler starts. The
// reliable queue is started separately (StartReliableQueue) because the
// agent needs its infra peers initialised first.
func (tm *MPTransportBridge) Start(ctx context.Context) error {
	if tm == nil || tm.TransportManager == nil {
		return nil
	}
	switch tm.role {
	case roleSigner, roleCombiner:
		// Chunk handler and router were built and registered at init.
	default:
		// The CHUNK NOTIFY handler is the DNS transport's receive path and
		// nothing else: without a DNS transport it is not registered, so no
		// NOTIFY(CHUNK) is answered (the handler object still serves the
		// HTTPS entry). An agent without the DNS mechanism has the transport
		// for its own signer and combiner, and its handler hears only them
		// (chunkNotify). DNS enabled but not configured fails startup
		// (StartMPAgent, StartMPAuditor).
		switch {
		case tm.DNSTransport != nil:
			if err := tm.RegisterChunkNotifyHandler(); err != nil {
				return fmt.Errorf("CHUNK NOTIFY handler (%s): %w", tm.role, err)
			}
		case tm.isTransportSupported("dns"):
			return fmt.Errorf("CHUNK NOTIFY handler (%s): the DNS mechanism is enabled but not configured (no control zone)", tm.role)
		default:
			lgTransport.Info("DNS mechanism not enabled: no CHUNK NOTIFY handler", "role", tm.role)
		}
	}
	tm.StartIncomingMessageRouter(ctx)
	return nil
}

// flushDiscoveryCache flushes the IMR cache at and below the peer identity
// AND its parent zone, returning the number of entries removed. A lookup
// that fails while the peer restarts (its identity zone is republished at
// startup) leaves an unusable cached entry one label up — the delegation
// the URI/SVCB/JWK names live under — which a flush of the identity alone
// never reaches, so every later discovery attempt failed with "no
// auth-server attempts made" until the entry expired (2026-09-09 fleet
// observation; `imr flush <parent>` + `peer reset` recovered it at once).
func flushDiscoveryCache(imr *Imr, peerID string) int {
	if imr == nil || imr.Imr == nil || imr.Cache == nil {
		return 0
	}
	total := 0
	if n, err := imr.Cache.FlushDomain(peerID, false); err == nil {
		total += n
	} else {
		lgTransport.Warn("discovery cache flush failed; a negative entry may persist until its TTL", "domain", peerID, "err", err)
	}
	if parent := parentDomain(peerID); parent != "" {
		if n, err := imr.Cache.FlushDomain(parent, false); err == nil {
			total += n
		} else {
			lgTransport.Warn("discovery cache flush failed; a negative entry may persist until its TTL", "domain", parent, "err", err)
		}
	}
	return total
}

// parentDomain returns the name one label up ("agent.x.example." ->
// "x.example."), or "" at the top.
func parentDomain(name string) string {
	labels := dns.SplitDomainName(dns.Fqdn(name))
	if len(labels) < 2 {
		return ""
	}
	return dns.Fqdn(strings.Join(labels[1:], "."))
}

// eligibleMechanisms lists the mechanisms a hello/beat fan-out tries, in
// the order the pre-D1 senders used (API, then DNS).
func eligibleMechanisms(api, dns bool) []string {
	var out []string
	if api {
		out = append(out, "API")
	}
	if dns {
		out = append(out, "DNS")
	}
	return out
}

func helloResult(r transport.MechanismResult) (*transport.HelloResponse, error) {
	if r.Err != nil {
		return nil, r.Err
	}
	resp, _ := r.Response.(*transport.HelloResponse)
	return resp, nil
}

// beatSucceeded: a beat's round trip succeeded, as SendBeatWithFallback
// takes it: no error, and no answer that withholds its acknowledgement.
func beatSucceeded(resp *transport.BeatResponse, err error) bool {
	return err == nil && (resp == nil || resp.Ack)
}

func beatResult(r transport.MechanismResult) (*transport.BeatResponse, error) {
	if r.Err != nil {
		return nil, r.Err
	}
	resp, _ := r.Response.(*transport.BeatResponse)
	return resp, nil
}
