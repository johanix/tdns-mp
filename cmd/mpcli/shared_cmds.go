/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Command registration for tdns-mpcli.
 * All role-specific commands are behind a prefix:
 *   signer   → tdns-mpsigner API
 *   combiner → tdns-mpcombiner API
 *   agent    → tdns-mpagent API
 *   auditor  → tdns-mpauditor API
 *
 * Each prefix is one tree built by a factory in tdns-mp/v2/cli/trees.go,
 * and reaches the apiservers entry named after it (signer, combiner,
 * agent, auditor). The same factories build the per-instance trees that
 * wireInstances() (root.go) adds, through tdns's instance wiring, for
 * apiservers entries carrying a role:, so `tdns-mpcli agent ...` and
 * `tdns-mpcli p2-agent ...` offer the same commands by construction.
 */
package main

import (
	mpcli "github.com/johanix/tdns-mp/v2/cli"
	mpconfigure "github.com/johanix/tdns-mp/v2/cli/configure"
	cli "github.com/johanix/tdns/v2/cli"
)

func init() {
	// Global commands (not role-specific)
	rootCmd.AddCommand(cli.VersionCmd)

	// "config add|update|list|check|remote": maintain the CLI config's
	// apiservers: list. "client init": the operator's own certificate.
	// Both are tdns's, for the roles mpcli's package registered. Attached
	// here, before wireInstances runs, so an instance named "config" or
	// "client" is refused as the collision it is.
	// "config mwe" is tdns-mp's own: a whole provider on this host.
	config := cli.NewCliConfigCmd()
	config.AddCommand(mpconfigure.NewMweCmd())
	rootCmd.AddCommand(config)
	rootCmd.AddCommand(cli.NewClientTopCmd())

	// Signer. The canonical tree also carries three package-level commands
	// that an instance tree cannot (a *cobra.Command has one parent): tdns's
	// ReportCmd, and this package's RootKeysCmd and JwtCmd. tdns's AuthCmd
	// hung here too and is gone: it aimed at a tdns-auth, and what the mp
	// signer serves of it is signer ping, daemon and zone.
	signer := mpcli.NewSignerTree("signer", "signer")
	signer.AddCommand(cli.ReportCmd, mpcli.RootKeysCmd, mpcli.JwtCmd)
	rootCmd.AddCommand(signer)

	rootCmd.AddCommand(mpcli.NewCombinerTree("combiner", "combiner"))
	rootCmd.AddCommand(mpcli.NewAgentTree("agent", "agent"))
	rootCmd.AddCommand(mpcli.NewAuditorTree("auditor", "auditor"))
}
