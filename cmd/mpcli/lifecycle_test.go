/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package main

import (
	"slices"
	"testing"

	"github.com/spf13/cobra"

	mpcli "github.com/johanix/tdns-mp/v2/cli"
)

// Every daemon start, stop and restart tdns-mpcli offers is guarded
// (mpcli.GuardDaemonLifecycle): the four trees, an instance tree, and tdns's
// auth tree under signer, which no factory builds. Unguarded, one with no
// entry in the CLI config falls back to a tdns daemon's compiled-in config,
// /etc/tdns/tdns-auth.yaml, and as root would stop that daemon. The guard's
// behaviour is tested in v2/cli; this checks that it is on every one.
func TestEveryDaemonLifecycleCommandIsGuarded(t *testing.T) {
	var lifecycle, unguarded []string
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if p := c.Parent(); p != nil && p.Name() == "daemon" {
			switch c.Name() {
			case "start", "stop", "restart":
				lifecycle = append(lifecycle, c.CommandPath())
				if c.Annotations["tdns-mp.lifecycle-guard"] == "" {
					unguarded = append(unguarded, c.CommandPath())
				}
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(rootCmd)
	// An instance tree, as the wiring adds one, under a root of its own.
	inst := &cobra.Command{Use: "tdns-mpcli"}
	inst.AddCommand(mpcli.NewAgentTree("p2-agent", "p2-agent"))
	walk(inst)
	if len(unguarded) != 0 {
		t.Errorf("unguarded: %v", unguarded)
	}
	for _, want := range []string{
		"tdns-mpcli signer daemon stop",
		"tdns-mpcli signer auth daemon stop",
		"tdns-mpcli p2-agent daemon restart",
	} {
		if !slices.Contains(lifecycle, want) {
			t.Errorf("no %q in the tree (have %v)", want, lifecycle)
		}
	}
}
