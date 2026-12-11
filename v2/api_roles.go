/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Which role each tdns-mp management API command needs over TCP. tdns
 * keeps the table for its own routes (tdns api_roles.go); this is the
 * table for the routes tdns-mp mounts (SetupMP*Routes).
 */
package tdnsmp

import (
	"strings"
	"sync"

	tdns "github.com/johanix/tdns/v2"
)

// mpRouteRoles maps each management route tdns-mp mounts (its mux path
// template) to the role each command on it needs. The command is the request
// body's Command field, lower-cased; "" is a request without one, and "*"
// stands for every command of a route whose handler has none.
//
// DEFAULT DENY, as in tdns: a route or a command that is not here needs
// admin, which only the local socket has. A forgotten entry makes something
// too strict, never too open. TestMPRouteRolesMatchTheHandlers parses the
// route builders and their handlers, and fails when a mounted route or a
// command a handler knows is not here, or when a command listed here is
// gone, so a new route or command is a decision rather than an accident.
//
// The rule, tdns's applied to tdns-mp:
//   - read-only: reports. Lists, status, shows, dumps, and probes that change
//     nothing (a ping to a peer, a KeyState inquiry to the parent), as tdns's
//     own probes are. A report carries no key material: config and
//     dump-agentregistry give the agent's config without the API
//     certificate and its key (mpConfWithoutKeys).
//   - read-write: whatever changes state or makes the daemon act. Zone data
//     and edits, the key lifecycle as tdns-mp runs it, peers (discovery,
//     reset, hello), elections, resyncs, messages to peers, caches, queues
//     and counters.
//   - admin: test levers that send what no honest daemon sends, schema work
//     on the database, erasing the auditor's record, and key material: the
//     zone's SIG(0) key, which send-rfi CONFIG sig0key hands over (refused
//     in the handlers, sig0KeyRfiRefusal), as tdns's keystore is admin.
//
// Every command of a route is decided by its Command alone: tdns lets a
// route outside it declare roles per command, not per subcommand or per
// other field. /agent/distrib's "op" is therefore read-write for every
// operation (ping is its only one today, and it may discover the peer).
//
// The routes of tdns that tdns-mp mounts too (/imr, /keystore, /truststore,
// /zone/parentsync, /zone/childsync, /delegation) are not here: they keep
// tdns's roles, as tdns does not let them be declared again.
var mpRouteRoles = map[string]map[string]tdns.ApiRole{
	// The agent's management route.
	"/api/v1/agent": {
		"config":                tdns.RoleReadOnly, // without the API certificate and its key
		"hsync-agentstatus":     tdns.RoleReadOnly,
		"parentsync-status":     tdns.RoleReadOnly,
		"parentsync-inquire":    tdns.RoleReadOnly, // asks the parent, as tdns's inquire
		"imr-query":             tdns.RoleReadOnly, // the /imr roles, as tdns gives them
		"imr-show":              tdns.RoleReadOnly,
		"imr-flush":             tdns.RoleReadWrite,
		"imr-reset":             tdns.RoleReadWrite,
		"update-local-zonedata": tdns.RoleReadWrite,
		"add-rr":                tdns.RoleReadWrite,
		"del-rr":                tdns.RoleReadWrite,
		"discover":              tdns.RoleReadWrite,
		"hsync-locate":          tdns.RoleReadWrite, // discovers an agent it does not know
		"hsync-send-hello":      tdns.RoleReadWrite,
		"refresh-keys":          tdns.RoleReadWrite,
		"resync":                tdns.RoleReadWrite,
		"send-rfi":              tdns.RoleReadWrite, // but CONFIG sig0key needs admin (sig0KeyRfiRefusal)
		"instructions-forget":   tdns.RoleReadWrite, // refused unless the zone is steady
		"parentsync-election":   tdns.RoleReadWrite,
		"parentsync-bootstrap":  tdns.RoleReadWrite,
		"parentsync-go-on":      tdns.RoleReadWrite, // the leader's operator's word past a parent that does not move
	},
	"/api/v1/agent/debug": {
		"dump-agentregistry": tdns.RoleReadOnly, // without the API certificate and its key, as config
		"dump-zonedatarepo":  tdns.RoleReadOnly,
		"show-key-inventory": tdns.RoleReadOnly,
		"show-combiner-data": tdns.RoleReadOnly,
		"queue-status":       tdns.RoleReadOnly, // agent edits shows it too
		"hsync-sync-state":   tdns.RoleReadOnly,
		"hsync-chunk-recv":   tdns.RoleReadOnly,  // not implemented: says so
		"resync":             tdns.RoleReadWrite, // as /agent resync
		"send-rfi":           tdns.RoleReadWrite, // as /agent send-rfi, CONFIG sig0key too
		"withdraw":           tdns.RoleReadWrite, // the leader's, refused unless it holds
		// Test levers: messages no honest daemon sends, or records sent to
		// peers past this agent's own store.
		"send-notify":            tdns.RoleAdmin, // a SYNC of any records to every agent of the zone
		"send-sync-to":           tdns.RoleAdmin, // a SYNC of any records to one agent
		"inject-named-sender":    tdns.RoleAdmin,
		"inject-combiner-origin": tdns.RoleAdmin,
		"inject-peer-keystate":   tdns.RoleAdmin,
		"inject-hello":           tdns.RoleAdmin,
		"inject-replace":         tdns.RoleAdmin,
		"hsync-chunk-send":       tdns.RoleAdmin, // not implemented; a raw CHUNK once it is
		"hsync-init-db":          tdns.RoleAdmin, // creates and migrates the database tables
	},
	"/api/v1/agent/hsync": {
		"hsync-zonestatus":       tdns.RoleReadOnly,
		"hsync-sync-ops":         tdns.RoleReadOnly,
		"hsync-confirmations":    tdns.RoleReadOnly,
		"hsync-transport-events": tdns.RoleReadOnly,
		"hsync-metrics":          tdns.RoleReadOnly,
	},
	"/api/v1/agent/distrib": {
		"peer-list":   tdns.RoleReadOnly,
		"peer-zones":  tdns.RoleReadOnly,
		"zone-agents": tdns.RoleReadOnly,
		"stamps":      tdns.RoleReadOnly,
		"list":        tdns.RoleReadOnly,
		"purge":       tdns.RoleReadWrite,
		"op":          tdns.RoleReadWrite, // any operation; ping may discover the peer
		"discover":    tdns.RoleReadWrite,
	},
	"/api/v1/agent/transaction": {
		"open-outgoing": tdns.RoleReadOnly,
		"open-incoming": tdns.RoleReadOnly,
		"errors":        tdns.RoleReadOnly,
		"error-details": tdns.RoleReadOnly,
	},

	// The routes every tdns-mp daemon mounts.
	"/api/v1/zone/mplist": {"*": tdns.RoleReadOnly, "": tdns.RoleReadOnly}, // reads no body
	"/api/v1/gossip":      {"gossip-zone-state": tdns.RoleReadOnly},
	"/api/v1/router": {
		"router-list":     tdns.RoleReadOnly,
		"router-describe": tdns.RoleReadOnly,
		"router-metrics":  tdns.RoleReadOnly,
		"router-walk":     tdns.RoleReadOnly,
		"router-reset":    tdns.RoleReadWrite, // clears the metrics
	},
	"/api/v1/peer": {
		"peer-ping":    tdns.RoleReadOnly, // a probe: no discovery, nothing changed
		"peer-apiping": tdns.RoleReadOnly,
		"peer-reset":   tdns.RoleReadWrite,
	},

	// The signer's.
	"/api/v1/signer":         {"*": tdns.RoleReadOnly, "": tdns.RoleReadOnly}, // has no command yet
	"/api/v1/signer/distrib": {"peer-list": tdns.RoleReadOnly},
	"/api/v1/signer/key": {
		"zones":            tdns.RoleReadOnly,
		"status":           tdns.RoleReadOnly,
		"policy":           tdns.RoleReadOnly,
		"rollover":         tdns.RoleReadWrite, // the key lifecycle is an operation, as in tdns
		"rollover-cancel":  tdns.RoleReadWrite,
		"retry":            tdns.RoleReadWrite,
		"withdraw":         tdns.RoleReadWrite,
		"policy-set":       tdns.RoleReadWrite,
		"policy-algorithm": tdns.RoleReadWrite,
	},

	// The combiner's.
	"/api/v1/combiner": {
		"list":   tdns.RoleReadOnly,
		"add":    tdns.RoleReadWrite,
		"remove": tdns.RoleReadWrite,
	},
	"/api/v1/combiner/config": {"status": tdns.RoleReadOnly},
	"/api/v1/combiner/distrib": {
		"list":      tdns.RoleReadOnly,
		"peer-list": tdns.RoleReadOnly,
		"purge":     tdns.RoleReadWrite,
	},
	"/api/v1/combiner/transaction": {
		"errors":        tdns.RoleReadOnly,
		"error-details": tdns.RoleReadOnly,
	},
	"/api/v1/combiner/debug": {
		"show-combiner-data": tdns.RoleReadOnly,
		"agent-resync":       tdns.RoleReadWrite, // asks the agents to send their data again
	},
	"/api/v1/combiner/edits": {
		"list":          tdns.RoleReadOnly,
		"list-approved": tdns.RoleReadOnly,
		"list-rejected": tdns.RoleReadOnly,
		"list-current":  tdns.RoleReadOnly,
		"approve":       tdns.RoleReadWrite,
		"reject":        tdns.RoleReadWrite,
		"reapply":       tdns.RoleReadWrite,
		"clear":         tdns.RoleReadWrite,
		"purge":         tdns.RoleReadWrite,
	},
	"/api/v1/combiner/mp": {"*": tdns.RoleReadOnly, "": tdns.RoleReadOnly}, // has no command yet

	// The auditor's.
	"/api/v1/auditor": {
		"zones":         tdns.RoleReadOnly,
		"zone":          tdns.RoleReadOnly,
		"observations":  tdns.RoleReadOnly,
		"providers":     tdns.RoleReadOnly,
		"auditors":      tdns.RoleReadOnly,
		"gossip":        tdns.RoleReadOnly,
		"confirmations": tdns.RoleReadOnly, // a snapshot of the distributions the auditor saw (#169)
		"eventlog-list": tdns.RoleReadOnly,
		"eventlog-show": tdns.RoleReadOnly,
		"userdb-path":   tdns.RoleReadOnly, // the path, not the file
		"userdb-reload": tdns.RoleReadWrite,
		// Erases what the auditor saw, which cannot be undone, and the
		// record is the point of an auditor.
		"eventlog-clear": tdns.RoleAdmin,
	},
	"/api/v1/auditor/distrib": {
		"peer-list":   tdns.RoleReadOnly,
		"peer-zones":  tdns.RoleReadOnly,
		"zone-agents": tdns.RoleReadOnly,
		"list":        tdns.RoleReadOnly,
		"purge":       tdns.RoleReadWrite,
	},
}

var registerMPRouteRolesOnce sync.Once

// registerMPRouteRoles declares mpRouteRoles in tdns's role registry. Every
// SetupMP*Routes calls it before it mounts a route, so before the API serves.
// Without it each of these routes needs admin, and answers 403 over TCP.
func registerMPRouteRoles() {
	registerMPRouteRolesOnce.Do(func() {
		for route, roles := range mpRouteRoles {
			tdns.RegisterApiRouteRoles(route, roles)
		}
	})
}

// sig0KeyRfiRefusal says why a send-rfi request is refused to the caller id
// (known: the auth middleware named one), or "" when it is not. A CONFIG
// sig0key RFI asks the zone's other voting members for the zone's SIG(0)
// key, and their answers, private key included, are the management
// response. Key material needs admin, as tdns's keystore does, and admin is
// the local socket only. tdns declares a role per command, so send-rfi stays
// read-write for the RFIs that hand over no key (agent resync --pull is a
// SYNC RFI), and the handlers refuse this one, as tdns refuses keystore
// tsig-mgmt add --force. No identity is not admin either. The type and the
// subtype are matched in any case, so a spelling the engine does not take
// today is refused too.
func sig0KeyRfiRefusal(id tdns.ApiIdentity, known bool, amp *AgentMgmtPost) string {
	if !strings.EqualFold(strings.TrimSpace(amp.RfiType), "CONFIG") || // not-a-name: an RFI type
		!strings.EqualFold(strings.TrimSpace(amp.RfiSubtype), "sig0key") { // not-a-name: an RFI subtype
		return ""
	}
	if known && id.Role >= tdns.RoleAdmin {
		return ""
	}
	return "send-rfi CONFIG sig0key returns the zone's SIG(0) private key,\n" +
		"so it needs admin, which only the daemon's local admin socket has"
}
