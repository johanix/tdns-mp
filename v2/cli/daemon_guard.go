/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * daemon start, stop and restart act only on the daemon an entry names.
 */
package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	tdnscli "github.com/johanix/tdns/v2/cli"
)

// lifecycleGuardAnnotation marks a leaf GuardDaemonLifecycle has wrapped, so
// that a second call does not wrap it twice.
const lifecycleGuardAnnotation = "tdns-mp.lifecycle-guard"

// GuardDaemonLifecycle makes `daemon start`, `daemon stop` and `daemon
// restart` anywhere below c refuse to run unless the CLI config has the entry
// of the tree's role and that entry names its daemon's config (config-file:).
//
// tdns's lifecycle commands do not need the entry's client: when it cannot be
// built, they use the local admin socket of the entry's daemon config, and
// for an entry that is not there they work that config out themselves. That
// is the compiled-in default of a tdns daemon: /etc/tdns/tdns-auth.yaml for
// signer, combiner and auditor, /etc/tdns/tdns-agent.yaml for agent. Run as
// root, `tdns-mpcli signer daemon stop` with no signer entry (or one under
// its old name, tdns-mpsigner) would stop the host's tdns-auth. An entry with
// config-file: leaves them that daemon's own socket, and every request on it
// names that config, which any other daemon refuses.
func GuardDaemonLifecycle(c *cobra.Command) {
	if c.Name() == "daemon" {
		for _, leaf := range c.Commands() {
			switch leaf.Name() {
			case "start", "stop", "restart":
				guardLifecycleLeaf(leaf)
			}
		}
	}
	for _, sub := range c.Commands() {
		GuardDaemonLifecycle(sub)
	}
}

func guardLifecycleLeaf(leaf *cobra.Command) {
	if leaf.Annotations[lifecycleGuardAnnotation] != "" || leaf.Run == nil {
		return
	}
	if leaf.Annotations == nil {
		leaf.Annotations = map[string]string{}
	}
	leaf.Annotations[lifecycleGuardAnnotation] = "yes"
	run := leaf.Run
	leaf.Run = func(cmd *cobra.Command, args []string) {
		if err := lifecycleRefusal(cmd.Name(), RoleForCmd(cmd)); err != nil {
			refuseLifecycle(err)
			return
		}
		run(cmd, args)
	}
}

// refuseLifecycle ends a refused daemon start, stop or restart. A variable,
// so that a test sees the refusal instead of the process ending.
var refuseLifecycle = func(err error) {
	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	os.Exit(1)
}

// lifecycleRefusal says why `daemon verb` may not run for role, or nil when
// role's entry is in the CLI config and names its daemon config.
func lifecycleRefusal(verb, role string) error {
	cfg := tdnscli.ConfigPathFromArgs(os.Args[1:])
	key := tdnscli.GetClientKeyFromParent(role)
	if key == "" {
		return fmt.Errorf("not running daemon %s: %q is no role this\nCLI knows (this is a wiring bug)", verb, role)
	}
	lead := fmt.Sprintf("not running daemon %s for %s:", verb, key)
	ad := tdnscli.GetApiDetailsByClientKey(key)
	switch {
	case ad == nil:
		if old := oldNameIn(cfg, key); old != "" {
			return fmt.Errorf("%s its entry in the CLI\nconfig has the old name %q; an entry's name is\n"+
				"now its command word. Fix: rename it (name: %s) in\n   %s",
				lead, old, key, cfg)
		}
		daemonCfg := mpDaemonConfigs[key]
		if daemonCfg == "" {
			daemonCfg = "<the daemon's config file>"
		}
		return fmt.Errorf("%s the CLI config has no\nentry named %q. daemon start, stop and restart act\n"+
			"only on the daemon whose config an entry names.\n"+
			"Fix: add to the apiservers: of\n   %s\nthe entry\n"+
			"   - name:         %s\n     config-file:  %s",
			lead, key, cfg, key, daemonCfg)
	case ad.ConfigFile == "":
		return fmt.Errorf("%s its entry has no\nconfig-file:, so nothing says which daemon it is.\n"+
			"Fix: add config-file: <the daemon's config file> to\nthe entry %q in\n   %s",
			lead, key, cfg)
	}
	return nil
}

// oldNameIn is the old name an entry in the CLI config cfg has for the entry
// that is now called key, or "".
func oldNameIn(cfg, key string) string {
	entries, _ := tdnscli.ReadApiServers(cfg)
	for _, e := range entries {
		if oldEntryNames[e.Name] == key {
			return e.Name
		}
	}
	return ""
}
