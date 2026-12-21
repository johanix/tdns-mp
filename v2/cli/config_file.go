/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * tdns-mpcli's CLI config file, and its instance trees.
 *
 * The CLI config is tdns's, and so are the commands that maintain it
 * (config add|list|check|update) and the instance wiring (tdns
 * v2/cli/instances.go): this package registers its four roles, the daemon
 * behind each and their tree factories (roles.go), and WireInstances hands
 * tdns the apiservers entries. tdns then builds a client for each instance
 * it wired, which it does for no other instance.
 *
 * The config shape, the same as tdns-cli's:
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
	"os"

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
// tdnscli.DefaultCliConfigFile first, as init() does. tdns reads that
// variable wherever it names the CLI config without being told (config
// add, its advice, the file a refusal names), so it must be tdns-mpcli's
// file, not tdns-cli's.
func ConfigPathFromArgs(args []string) string {
	tdnscli.DefaultCliConfigFile = DefaultConfigPath()
	return tdnscli.ConfigPathFromArgs(args)
}

// WireInstances adds one command tree per instance entry in the CLI config
// cfgFile, with tdns's WireInstanceTrees, and returns the warnings about the
// entries it did not use, for the caller to print. tdns decides: an entry
// with an old name gets the config update --rename that fixes it, and an
// instance of tdns's auth or imr, which tdns-mpcli does not drive, is
// passed over (config list shows it as ignored).
//
// It must run before Execute: cobra resolves the command path before
// PersistentPreRun, where the config is loaded. The read is best-effort, as
// tdns's EarlyApiServers is: commands that need no config (config mwe,
// show-cmds, config add) work with none.
func WireInstances(root *cobra.Command, cfgFile string) []string {
	// cobra adds "help" and "completion" during Execute, after this runs.
	// Forced in first, so that an instance named after one of them is
	// refused rather than fighting cobra's own command. Both are idempotent.
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	return tdnscli.WireInstanceTrees(root, tdnscli.EarlyApiServers(cfgFile))
}
