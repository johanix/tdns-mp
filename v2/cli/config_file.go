/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * tdns-mpcli's CLI config file, and its instance trees.
 *
 * The instance wiring is tdns's (tdns v2/cli/instances.go): this package
 * registers its four roles and their tree factories with
 * RegisterInstanceRole (roles.go), and WireInstances hands tdns the
 * apiservers entries. tdns then builds a client for each instance it wired,
 * which it does for no other instance.
 *
 * The config shape, identical to tdns-ncli's:
 *
 *   apiservers:
 *      - name:         agent          # the role's entry: name = command word
 *        config-file:  /etc/tdns/tdns-mpagent.yaml
 *      - name:         p2-agent       # an instance: name = command word
 *        role:         agent          # which tree to build for it
 *        config-file:  /etc/tdns/p2/tdns-mpagent.yaml
 *
 *   tdns-mpcli agent    zone mplist   # the daemon of the entry named agent
 *   tdns-mpcli p2-agent zone mplist   # the instance
 */
package cli

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	tdnscli "github.com/johanix/tdns/v2/cli"
)

// DefaultConfigFile is where tdns-mpcli looks for its config when neither
// --config nor TDNS_MPCLI_CONFIG says otherwise.
const DefaultConfigFile = "/etc/tdns/tdns-mpcli.yaml"

// ConfigEnvVar names the environment variable that overrides the default
// config path. --config still wins over it. It exists so that a session
// working against a non-default config (a test rig, a second fleet) sets it
// once instead of repeating --config on every command.
const ConfigEnvVar = "TDNS_MPCLI_CONFIG"

// DefaultConfigPath is the config tdns-mpcli reads without --config:
// $TDNS_MPCLI_CONFIG when set, else DefaultConfigFile.
func DefaultConfigPath() string {
	if p := os.Getenv(ConfigEnvVar); p != "" {
		return p
	}
	return DefaultConfigFile
}

// ConfigPathFromArgs finds the config file the user asked for, without
// cobra's flag parsing (instance names are command words, so the config is
// read before cobra routes): --config, then $TDNS_MPCLI_CONFIG, then the
// default.
//
// It is tdns's ConfigPathFromArgs, with tdns-mpcli's default put in
// tdnscli.DefaultCliConfigFile first. tdns reads that variable wherever it
// names the CLI config without being told (its instance wiring, the file a
// refusal names), so it must be tdns-mpcli's file, not tdns-cli's.
func ConfigPathFromArgs(args []string) string {
	tdnscli.DefaultCliConfigFile = DefaultConfigPath()
	return tdnscli.ConfigPathFromArgs(args)
}

// WireInstances adds one command tree per instance entry in the CLI config
// cfgFile, with tdns's WireInstanceTrees, and returns the warnings about the
// entries it did not use, for the caller to print.
//
// Two kinds of entry are held back from tdns, with a warning of this
// package's: one with an old name (oldEntryNames), whose fix is an edit of
// the CLI config (tdns's advice runs tdns-ncli, which does not edit
// tdns-mpcli's entries), and an instance of a role tdns-mpcli has no tree for
// (tdns knows auth and imr too, which are not tdns-mpcli's).
//
// It must run before Execute: cobra resolves the command path before
// PersistentPreRun, where the config is loaded. The read is best-effort, as
// tdns's EarlyApiServers is: commands that need no config (configure,
// show-cmds) work with none.
func WireInstances(root *cobra.Command, cfgFile string) []string {
	// cobra adds "help" and "completion" during Execute, after this runs.
	// Forced in first, so that an instance named after one of them is
	// refused rather than fighting cobra's own command. Both are idempotent.
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()

	var warnings []string
	var entries []tdnscli.ApiDetails
	for _, e := range tdnscli.EarlyApiServers(cfgFile) {
		switch {
		case oldEntryNames[e.Name] != "":
			warnings = append(warnings, oldNameWarning(e.Name, cfgFile))
		case e.Role != "" && instanceRoles[e.Role] == nil && tdnscli.GetClientKeyFromParent(e.Role) != e.Name:
			warnings = append(warnings, fmt.Sprintf(
				"apiservers entry %q: role %q has no command tree (known: %s) -- entry ignored",
				e.Name, e.Role, strings.Join(instanceRoleList(), ", ")))
		default:
			entries = append(entries, e)
		}
	}
	return append(warnings, tdnscli.WireInstanceTrees(root, entries)...)
}

// oldNameWarning says that the entry called old in cfgFile has an old name,
// and how to rename it.
func oldNameWarning(old, cfgFile string) string {
	return fmt.Sprintf("apiservers entry %q is the old name of the\n"+
		"%s entry, and is ignored: an entry's name is now its\n"+
		"command word. Fix: rename it (name: %s) in\n   %s",
		old, oldEntryNames[old], oldEntryNames[old], cfgFile)
}

func instanceRoleList() []string {
	out := make([]string, 0, len(instanceRoles))
	for r := range instanceRoles {
		out = append(out, r)
	}
	slices.Sort(out)
	return out
}
