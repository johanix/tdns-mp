/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * tdns-mpcli's roles, registered with tdns's CLI package in init(), before
 * package main builds any command: the name the CLI goes by, its CLI config,
 * the four daemons it drives with the daemon behind each (its default
 * config), their entries' old names, and the tree factory of each role's
 * instances. No role names a binary: an entry's command: is its daemon
 * config's service.binary, or config add's --command.
 */
package cli

import (
	"strings"

	"github.com/spf13/cobra"

	tdnscli "github.com/johanix/tdns/v2/cli"
)

// ToolName is the name tdns-mpcli goes by in every command line it prints.
const ToolName = "tdns-mpcli"

// mpDaemons are the daemons tdns-mpcli drives, by role, in the order its
// advice and help name them: a missing CLI config's advice names the
// first. Each daemon reads /etc/tdns/<program>.yaml unless told otherwise
// (tdns.GetDefaultConfigFile), and its service.name is the program's name
// in capitals (TDNS-MPSIGNER).
var mpDaemons = []struct{ role, program string }{
	{"signer", "tdns-mpsigner"},
	{"combiner", "tdns-mpcombiner"},
	{"agent", "tdns-mpagent"},
	{"auditor", "tdns-mpauditor"},
}

// mpDaemonRecord is the daemon record of program: its default config, and
// its name less "tdns-" as the word that identifies it in a service.name
// (TDNS-MPSIGNER) or a file name (tdns-mpsigner2.yaml).
func mpDaemonRecord(program string) tdnscli.RoleDaemon {
	return tdnscli.RoleDaemon{
		DefaultConfig: "/etc/tdns/" + program + ".yaml",
		Words:         []string{strings.TrimPrefix(program, "tdns-")},
	}
}

// instanceRoles are the roles an apiservers entry may name to be an instance
// of its own (`tdns-mpcli p2-agent ...`), each with the factory that builds
// its tree. agent's replaces tdns's own agent tree, which drives a
// tdns-agent.
var instanceRoles = map[string]func(use, role string) *cobra.Command{
	"signer":   NewSignerTree,
	"combiner": NewCombinerTree,
	"agent":    NewAgentTree,
	"auditor":  NewAuditorTree,
}

func init() {
	tdnscli.ToolName = ToolName
	// $TDNS_MPCLI_CONFIG, else /etc/tdns/tdns-mpcli.yaml: the file every
	// tdns CLI command reads and writes when not given --config.
	tdnscli.DefaultCliConfigFile = DefaultConfigPath()

	tdnscli.ToolRoles = nil
	for _, d := range mpDaemons {
		tdnscli.ToolRoles = append(tdnscli.ToolRoles, d.role)
		// Each role's entry is named after the role: `tdns-mpcli signer
		// ...` uses the entry named signer.
		tdnscli.RegisterRole(d.role, d.role)
		// agent's record replaces tdns's, a tdns-agent's: config add then
		// refuses a tdns-agent config by name, and daemon start runs
		// tdns-mpagent, never tdns-agent.
		tdnscli.RegisterRoleDaemon(d.role, mpDaemonRecord(d.program))
		// The entry's name until the re-pin to a tdns without API keys
		// was the daemon's program name. An entry with an old name is not
		// used, and tdns says how to rename it.
		tdnscli.RegisterOldEntryName(d.program, d.role)
	}
	// tdns's own old name for its agent's entry. Here agent is
	// tdns-mpagent: an entry named tdns-agent is a tdns-agent's, not an old
	// name of this agent's.
	tdnscli.RegisterOldEntryName("tdns-agent", "")
	// And it is refused: it is the entry of a role tdns-mpcli does not
	// drive (not in ToolRoles), as tdns's auth's is. With no role: it is
	// ignored as not this tool's; with a role: (agent, say) it is an
	// instance whose name is that entry's, refused, and no tree is wired
	// for it. Wired, its commands would read the daemon config with the
	// role as given, which skips detection, and reach the tdns-agent that
	// config names.
	tdnscli.RegisterRole("tdns-agent", "tdns-agent")

	for role, newTree := range instanceRoles {
		tdnscli.RegisterInstanceRole(role, newTree)
	}
}
