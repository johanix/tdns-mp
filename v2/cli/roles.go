/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Role → clientKey registrations for tdns-mp daemons. Registered in
 * init() so any binary that imports this package (mpcli, in practice)
 * picks up the mp-specific daemon mappings — and the "agent" override
 * so mpcli talks to tdns-mpagent, not tdns-agent.
 */
package cli

import (
	"github.com/spf13/cobra"

	tdnscli "github.com/johanix/tdns/v2/cli"
)

// oldEntryNames are the apiservers entry names of the past, each with the
// name the entry has now. An entry's name is its command word (signer,
// combiner, agent, auditor), as in tdns; until the re-pin to a tdns without
// API keys it was the daemon's program name. There is no compatibility: an
// entry with an old name is not used, and tdns-mpcli says to rename it.
var oldEntryNames = map[string]string{
	"tdns-mpsigner":   "signer",
	"tdns-mpcombiner": "combiner",
	"tdns-mpagent":    "agent",
	"tdns-mpauditor":  "auditor",
}

// mpDaemonConfigs are the daemon configs the four roles' entries name by
// default (config-file:), for the advice that adds a missing entry.
var mpDaemonConfigs = map[string]string{
	"signer":   "/etc/tdns/tdns-mpsigner.yaml",
	"combiner": "/etc/tdns/tdns-mpcombiner.yaml",
	"agent":    "/etc/tdns/tdns-mpagent.yaml",
	"auditor":  "/etc/tdns/tdns-mpauditor.yaml",
}

// instanceRoles are the roles an apiservers entry may name to be an instance
// of its own (`tdns-mpcli p2-agent ...`), each with the factory that builds
// its tree. tdns's WireInstanceTrees wires them (RegisterInstanceRole), and
// WireInstances passes it only entries of these roles: tdns's own auth and
// imr trees are not tdns-mpcli's.
var instanceRoles = map[string]func(use, role string) *cobra.Command{
	"signer":   NewSignerTree,
	"combiner": NewCombinerTree,
	"agent":    NewAgentTree,
	"auditor":  NewAuditorTree,
}

func init() {
	// Each role's entry is named after the role: `tdns-mpcli signer ...`
	// uses the entry named signer.
	tdnscli.RegisterRole("signer", "signer")
	tdnscli.RegisterRole("combiner", "combiner")
	tdnscli.RegisterRole("agent", "agent") // tdns registers the same; kept to say whose it is
	tdnscli.RegisterRole("auditor", "auditor")
	for old, now := range oldEntryNames {
		tdnscli.RegisterOldEntryName(old, now)
	}

	// agent replaces tdns's own agent tree, which drives a tdns-agent.
	for role, newTree := range instanceRoles {
		tdnscli.RegisterInstanceRole(role, newTree)
	}
}
