/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	mpcli "github.com/johanix/tdns-mp/v2/cli"
	tdns "github.com/johanix/tdns/v2"
	cli "github.com/johanix/tdns/v2/cli"
	_ "github.com/johanix/tdns/v2/core"
)

var cfgFile, cfgFileUsed string
var LocalConfig string

var rootCmd = &cobra.Command{
	Use:   "tdns-mpcli",
	Short: "tdns-mpcli is the CLI tool for tdns multi-provider applications",
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		tdns.SetupCliLogging()
		if !needsCliConfig(cmd) {
			return
		}
		initConfig(cmd)
		initApi()
	},
}

// needsCliConfig says whether cmd loads the CLI config and builds the API
// clients before it runs, and stops when the file is not there.
func needsCliConfig(cmd *cobra.Command) bool {
	// keys generate, configure and show-cmds (pure introspection of the
	// in-memory command tree) need no config or API. Neither do "config
	// add|update|list|check" and "client init": they read and edit the
	// CLI config themselves, and "config add" is how it gets created.
	if isRootKeysCommand(cmd) || isConfigureCommand(cmd) ||
		cmd.Name() == cli.ShowCmdsName || cli.IsCliConfigCmd(cmd) {
		return false
	}
	// --daemon-config names the daemon (the client commands, config
	// reload): on a host where root has no CLI config yet, they run
	// without one.
	return !cli.NoCliConfigNeeded(cmd, cliConfigPath())
}

// wireInstances adds one command tree per extra daemon instance named in the
// CLI config, and reports any entry it declined to wire.
//
// This runs from Execute rather than from an init() because it needs the
// config, and it runs BEFORE rootCmd.Execute because an instance name is a
// command WORD: cobra resolves the command path in Find(), which happens
// before PersistentPreRun, where the config is normally loaded. A tree that
// does not exist by then cannot be routed to.
//
// The wiring is tdns's (mpcli.WireInstances hands it the entries), and the
// read is best-effort: commands that need no config at all (configure,
// show-cmds, config add) must keep working with no config file present, and
// at this point we do not yet know which command was typed. The
// authoritative config load, with real error reporting, still happens in
// PersistentPreRun.
func wireInstances(args []string) {
	for _, w := range wireInstanceTrees(args) {
		fmt.Fprintf(os.Stderr, "%s: %s\n", cli.ToolName, w)
	}
}

// wireInstanceTrees wires the instance trees of the CLI config that args
// name, and returns the warnings to print for a run with args.
func wireInstanceTrees(args []string) []string {
	warnings := mpcli.WireInstances(rootCmd, mpcli.ConfigPathFromArgs(args))
	// The CLI config commands (config add|update|list|check) report on the
	// entries themselves, each problem once: the wiring's warnings would say
	// it twice.
	if c, _, err := rootCmd.Find(args); err == nil && cli.IsCliConfigCmd(c) {
		return nil
	}
	return warnings
}

func Execute() {
	prepareTree(os.Args[1:])
	cobra.CheckErr(rootCmd.Execute())
}

func ExecuteContext(ctx context.Context) {
	prepareTree(os.Args[1:])
	cobra.CheckErr(rootCmd.ExecuteContext(ctx))
}

// prepareTree completes the command tree before it runs, for the
// command-line arguments args (without the program name), as tdns-cli's
// does. Execute and ExecuteContext call it, and so do the tests that run
// the tree as the binary does.
func prepareTree(args []string) {
	// Instance trees first, so show-cmds (attached below) sees them: it
	// introspects the in-memory command tree, and a tree wired afterwards
	// would be missing from its output.
	wireInstances(args)
	// Attached here rather than from an init(): the command tree is wired up
	// by init()s spread over several files in two packages, and show-cmds
	// must not be attached until all of them have run.
	cli.AttachShowCmds(rootCmd)
	// Last, on the whole tree, instance trees included: an unknown
	// subcommand is an error (exit 1), not the parent's help with exit 0.
	cli.RejectUnknownSubcommands(rootCmd)
}

// isRootKeysCommand and isConfigureCommand say whether cmd is in the
// root-level "keys" or "configure" subtree. They find the root as the
// command with no parent, not by its name.
func isRootKeysCommand(cmd *cobra.Command) bool {
	return inRootSubtree(cmd, "keys")
}

func isConfigureCommand(cmd *cobra.Command) bool {
	return inRootSubtree(cmd, "configure")
}

func inRootSubtree(cmd *cobra.Command, name string) bool {
	for c := cmd; c != nil; c = c.Parent() {
		if c.Name() == name {
			return c.HasParent() && !c.Parent().HasParent()
		}
	}
	return false
}

func init() {
	// One "Error:" per error: cobra would print a command's error itself,
	// and cobra.CheckErr in Execute prints it again.
	rootCmd.SilenceErrors = true

	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "",
		fmt.Sprintf("config file (default is $%s, then %s)", mpcli.ConfigEnvVar, mpcli.DefaultConfigFile))
	rootCmd.PersistentFlags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "zone name")
	rootCmd.PersistentFlags().StringVarP(&tdns.Globals.ParentZone, "pzone", "Z", "", "parent zone name")
	rootCmd.PersistentFlags().BoolVarP(&tdns.Globals.Debug, "debug", "d", false, "debug output")
	rootCmd.PersistentFlags().BoolVarP(&tdns.Globals.Verbose, "verbose", "v", false, "verbose output")
	rootCmd.PersistentFlags().BoolVarP(&tdns.Globals.ShowHeaders, "headers", "H", false, "show headers")
	rootCmd.PersistentFlags().BoolVar(&cli.ForceTCP, "tcp", false,
		"reach daemons over TCP even where their local admin socket can be used")
}

// cliConfigPath is the CLI config this run reads: --config, else
// $TDNS_MPCLI_CONFIG, else the default.
func cliConfigPath() string {
	if cfgFile != "" {
		return cfgFile
	}
	return mpcli.ConfigPathFromArgs(nil)
}

func initConfig(cmd *cobra.Command) {
	// The file the pre-run check looked at, so the two cannot differ.
	viper.SetConfigFile(cliConfigPath())

	viper.AutomaticEnv()

	if err := viper.ReadInConfig(); err == nil {
		if tdns.Globals.Verbose {
			fmt.Fprintln(os.Stderr, "Using config file:", viper.ConfigFileUsed())
		}
		cfgFileUsed = viper.ConfigFileUsed()
	} else {
		if os.IsNotExist(err) {
			// On a host where nobody has run config add yet the file does
			// not exist. Say how to make it, for the daemon the command is
			// for, and with --config if one was given: the advice has to
			// create the file that is missing.
			fmt.Fprintf(os.Stderr, "Error: %s\n", cli.MissingCliConfig(cmd, cliConfigPath()))
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "Error: cannot load the CLI config %s: %v\n", viper.ConfigFileUsed(), err)
		os.Exit(1)
	}

	// Expand any top-level "include:" directives (single-level), as tdns's
	// early apiservers read does, so that an instance entry living in an
	// include: file becomes a command word.
	if err := tdns.MergeViperIncludes(viper.GetViper(), cfgFileUsed); err != nil {
		log.Fatalf("Error in config %s: %v", cfgFileUsed, err)
	}

	LocalConfig = viper.GetString("cli.localconfig")
	if LocalConfig != "" {
		_, err := os.Stat(LocalConfig)
		if err != nil {
			if !os.IsNotExist(err) {
				log.Fatalf("Error stat(%s): %v", LocalConfig, err)
			}
		} else {
			viper.SetConfigFile(LocalConfig)
			if err := viper.MergeInConfig(); err != nil {
				log.Fatalf("Error merging in local config from '%s'", LocalConfig)
			} else {
				if tdns.Globals.Verbose {
					fmt.Printf("Merging in local config from '%s'\n", LocalConfig)
				}
			}
		}
	}

	cli.ValidateConfig(nil, cfgFileUsed)
	if err := viper.Unmarshal(&cconf); err != nil {
		log.Fatalf("FATAL: viper.Unmarshal failed: %v", err)
	}
	// The file a refusal names. Never from the config itself
	// (mapstructure:"-"): it is the file this run read.
	cconf.File = cfgFileUsed
}

var cconf cli.CliConf

func initApi() {
	if err := cli.InitApiClients(&cconf); err != nil {
		log.Fatalf("FATAL: %v", err)
	}
}
