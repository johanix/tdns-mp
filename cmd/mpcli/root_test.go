/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * The root's behaviour, as tdns-cli's: which commands run without a CLI
 * config, one "Error:" per error, --tcp, and no wiring warnings for the
 * commands that report on the CLI config themselves.
 */
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	tdns "github.com/johanix/tdns/v2"
	cli "github.com/johanix/tdns/v2/cli"
)

// findCmd is the command args name on rootCmd, its flags parsed. Its
// --daemon-config, the one flag these tests give, is unset again when the
// test ends.
func findCmd(t *testing.T, args ...string) *cobra.Command {
	t.Helper()
	c, rest, err := rootCmd.Find(args)
	if err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	if err := c.ParseFlags(rest); err != nil {
		t.Fatalf("%v: %v", args, err)
	}
	t.Cleanup(func() {
		if f := c.Flags().Lookup("daemon-config"); f != nil {
			f.Value.Set(f.DefValue)
			f.Changed = false
		}
	})
	return c
}

// The CLI config commands and client init run with no CLI config: config
// add and config mwe are how it is made, client init may be the first
// thing run. So does a client command given --daemon-config while there is no
// CLI config. A daemon command needs it.
func TestCommandsThatNeedNoCliConfig(t *testing.T) {
	saved := cfgFile
	t.Cleanup(func() { cfgFile = saved })
	cfgFile = filepath.Join(t.TempDir(), "absent.yaml")
	for _, tc := range []struct {
		args []string
		need bool
	}{
		{[]string{"config", "add"}, false},
		{[]string{"config", "list"}, false},
		{[]string{"config", "check"}, false},
		{[]string{"config", "update"}, false},
		{[]string{"client", "init"}, false},
		{[]string{"config", "mwe"}, false},
		{[]string{"signer", "client", "list", "--daemon-config", "/etc/tdns/tdns-mpsigner.yaml"}, false},
		{[]string{"agent", "client", "list"}, true},
		{[]string{"signer", "ping"}, true},
		{[]string{"combiner", "zone", "list"}, true},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			if got := needsCliConfig(findCmd(t, tc.args...)); got != tc.need {
				t.Errorf("needs the CLI config %v, want %v", got, tc.need)
			}
		})
	}
	// --daemon-config with the CLI config there: it is loaded as always.
	cfgFile = filepath.Join(t.TempDir(), "tdns-mpcli.yaml")
	if err := os.WriteFile(cfgFile, []byte("apiservers: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !needsCliConfig(findCmd(t, "signer", "client", "list", "--daemon-config", "/x.yaml")) {
		t.Errorf("--daemon-config with a CLI config: not loaded")
	}
}

// One "Error:" per error, --tcp for TCP where the socket would do, and the
// binary known to tdns as a CLI.
func TestRootIsTdnsCliShaped(t *testing.T) {
	if !rootCmd.SilenceErrors {
		t.Error("cobra prints a command's error, and Execute prints it again")
	}
	f := rootCmd.PersistentFlags().Lookup("tcp")
	if f == nil {
		t.Fatal("no --tcp")
	}
	saved := cli.ForceTCP
	t.Cleanup(func() { cli.ForceTCP = saved; f.Value.Set("false") })
	if err := f.Value.Set("true"); err != nil || !cli.ForceTCP {
		t.Errorf("--tcp does not set tdns's ForceTCP (%v)", err)
	}
	savedType := tdns.Globals.App.Type
	t.Cleanup(func() { tdns.Globals.App.Type = savedType })
	initGlobals()
	if tdns.Globals.App.Type != tdns.AppTypeCli {
		t.Errorf("App.Type = %v, want AppTypeCli", tdns.Globals.App.Type)
	}
}

// The wiring's warnings are printed for a daemon command, and not for the
// CLI config commands, which report each problem themselves (config list
// would print it twice).
func TestNoWiringWarningsForConfigCommands(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "tdns-mpcli.yaml")
	body := "apiservers:\n   - name: tdns-mpagent\n     config-file: /etc/tdns/tdns-mpagent.yaml\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"config", "list"}, {"config", "check"}, {"client", "init"}} {
		if w := wireInstanceTrees(append([]string{"--config", cfg}, args...)); len(w) != 0 {
			t.Errorf("%v: warnings %q, want none", args, w)
		}
	}
	w := wireInstanceTrees([]string{"--config", cfg, "agent", "ping"})
	if len(w) != 1 || !strings.Contains(w[0], `"tdns-mpagent" is the old name of the agent`) {
		t.Errorf("agent ping: warnings %q, want the old name's", w)
	}
}

// config mwe is tdns-mp's own, under tdns's config command; configure,
// which it replaces, is gone.
func TestConfigMweReplacesConfigure(t *testing.T) {
	if c, _, err := rootCmd.Find([]string{"config", "mwe"}); err != nil || c.Name() != "mwe" || c.Parent().Name() != "config" {
		t.Errorf("config mwe: %v, %v", c, err)
	}
	for _, c := range rootCmd.Commands() {
		if c.Name() == "configure" {
			t.Errorf("tdns-mpcli still has configure")
		}
	}
}
