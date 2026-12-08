/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * Instance trees: the same commands as the canonical tree, wired from the
 * config, refused when the name would collide.
 */
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	mpcli "github.com/johanix/tdns-mp/v2/cli"
	cli "github.com/johanix/tdns/v2/cli"
)

// deliberatelyAbsent are the canonical-tree subtrees an instance does not
// get. All three are package-level command vars, which can hang off one
// tree only; and none of them is an API client of a daemon: report is a
// tdns tool that sends a DNS report, keys and jwt are offline.
var deliberatelyAbsent = map[string]string{
	"signer report": "tdns report tool; static var; not an API client",
	"signer keys":   "offline JOSE keypair generation; static var",
	"signer jwt":    "offline JWT inspection; static var",
}

// paths returns every command path below root, with the root's own name
// stripped, so two trees rooted at different words compare directly.
func paths(root *cobra.Command) map[string]bool {
	out := map[string]bool{}
	var walk func(c *cobra.Command, prefix string)
	walk = func(c *cobra.Command, prefix string) {
		for _, sub := range c.Commands() {
			p := strings.TrimSpace(prefix + " " + sub.Name())
			out[p] = true
			walk(sub, p)
		}
	}
	walk(root, "")
	return out
}

func findRootChild(name string) *cobra.Command {
	for _, c := range rootCmd.Commands() {
		if c.Name() == name {
			return c
		}
	}
	return nil
}

// TestInstanceTreeMatchesCanonicalTree: for each daemon kind, an instance
// tree must offer exactly the canonical tree minus the deliberately-absent
// subtrees. The canonical trees are only FULLY wired once this binary's
// init()s have run, which is why the test lives here and not in v2/cli.
func TestInstanceTreeMatchesCanonicalTree(t *testing.T) {
	factories := map[string]func(use, role string) *cobra.Command{
		"agent":    mpcli.NewAgentTree,
		"combiner": mpcli.NewCombinerTree,
		"signer":   mpcli.NewSignerTree,
		"auditor":  mpcli.NewAuditorTree,
	}
	for kind, newTree := range factories {
		canonical := findRootChild(kind)
		if canonical == nil {
			t.Fatalf("no canonical %q tree on the root", kind)
		}
		cp := paths(canonical)
		ip := paths(newTree("x-"+kind, "x-"+kind))
		if len(cp) == 0 || len(ip) == 0 {
			t.Fatalf("%s: empty tree: canonical=%d instance=%d", kind, len(cp), len(ip))
		}
		for p := range cp {
			if ip[p] {
				continue
			}
			absent := false
			for a := range deliberatelyAbsent {
				if kind+" "+p == a || strings.HasPrefix(kind+" "+p, a+" ") {
					absent = true
				}
			}
			if !absent {
				t.Errorf("%s: %q is on the canonical tree but not on an instance tree", kind, p)
			}
		}
		for p := range ip {
			if !cp[p] {
				t.Errorf("%s: %q is on an instance tree but not on the canonical tree", kind, p)
			}
		}
	}
	// Every deliberately-absent entry must still exist on the canonical
	// tree, or the list is stale.
	for a := range deliberatelyAbsent {
		kind, rest, _ := strings.Cut(a, " ")
		if !paths(findRootChild(kind))[rest] {
			t.Errorf("deliberatelyAbsent lists %q, which the canonical tree no longer has", a)
		}
	}
}

// TestInstanceWiringFromConfig: a config with one role: entry per kind
// yields one instance word per kind, through tdns's instance wiring; a name
// that collides with a built-in role, with an existing command, or with an
// earlier entry is refused with a message that says which; the name
// show-cmds, which is attached only after wiring, is refused as reserved; an
// entry without a name is skipped. An instance of a tdns role tdns-mpcli
// does not drive (imr, auth) is passed over without a warning (config list
// shows it as ignored), and an entry with an old name is refused with the
// tdns-mpcli config update that renames it.
func TestInstanceWiringFromConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "tdns-mpcli.yaml")
	body := `apiservers:
   - name: agent
     config-file: /etc/tdns/tdns-mpagent.yaml
   - name: tdns-mpsigner
     config-file: /etc/tdns/tdns-mpsigner.yaml
   - name: p2-agent
     role: agent
     config-file: /etc/tdns/p2/tdns-mpagent.yaml
   - name: p2-combiner
     role: combiner
     config-file: /etc/tdns/p2/tdns-mpcombiner.yaml
   - name: p2-signer
     role: signer
     config-file: /etc/tdns/p2/tdns-mpsigner.yaml
   - name: aud
     role: auditor
     config-file: /etc/tdns/p2/tdns-mpauditor.yaml
   - name: agent
     role: combiner
     config-file: /etc/tdns/x.yaml
   - name: version
     role: agent
     config-file: /etc/tdns/x.yaml
   - name: p2-agent
     role: agent
     config-file: /etc/tdns/x.yaml
   - name: nobody
     role: imr
     config-file: /etc/tdns/x.yaml
   - name: auth2
     role: auth
     config-file: /etc/tdns/tdns-auth2.yaml
   - name: show-cmds
     role: agent
     config-file: /etc/tdns/x.yaml
   - role: agent
     config-file: /etc/tdns/x.yaml
`
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	root := &cobra.Command{Use: "tdns-mpcli"}
	root.AddCommand(&cobra.Command{Use: "agent"}, &cobra.Command{Use: "version"})

	if entries := cli.EarlyApiServers(cfg); len(entries) != 13 {
		t.Fatalf("EarlyApiServers: got %d entries, want 13", len(entries))
	}
	warnings := mpcli.WireInstances(root, cfg)

	for _, want := range []string{"p2-agent", "p2-combiner", "p2-signer", "aud"} {
		c := findChild(root, want)
		if c == nil {
			t.Errorf("instance %q not wired", want)
			continue
		}
		if got := mpcli.RoleForCmd(c); got != want {
			t.Errorf("instance %q targets %q", want, got)
		}
		if got := cli.GetClientKeyFromParent(want); got != want {
			t.Errorf("instance %q: client key %q", want, got)
		}
	}
	if c := findChild(root, "p2-signer"); c != nil {
		if _, _, err := c.Find([]string{"zone", "mplist"}); err != nil {
			t.Errorf("p2-signer is not tdns-mp's signer tree: %v", err)
		}
	}
	for _, notDriven := range []string{"nobody", "auth2"} {
		if findChild(root, notDriven) != nil {
			t.Errorf("%q, an instance of a role tdns-mpcli does not drive, is wired", notDriven)
		}
	}
	wantWarnings := []string{
		// Wrapped by tdns in lines of at most 72, the first after "tdns-mpcli: ".
		"apiservers entry \"tdns-mpsigner\" is the old name of the\nsigner entry, and is ignored",
		`apiservers entry "agent": name collides with a built-in role`,
		`apiservers entry "version": name collides with the existing "version" command`,
		`apiservers entry "p2-agent": name collides with an earlier apiservers entry with the same name`,
		`apiservers entry "show-cmds": name is reserved`,
		`apiservers entry with role but no name`,
	}
	for _, w := range wantWarnings {
		found := false
		for _, got := range warnings {
			if strings.Contains(got, w) {
				found = true
			}
		}
		if !found {
			t.Errorf("missing warning %q\n got: %s", w, strings.Join(warnings, "\n      "))
		}
	}
	if len(warnings) != len(wantWarnings) {
		t.Errorf("got %d warnings, want %d:\n  %s", len(warnings), len(wantWarnings), strings.Join(warnings, "\n  "))
	}
	// The old name's fix is this tool's own config update. It names the CLI
	// config this run reads: no --config was given, so the default.
	fix := cli.ToolName + " config update tdns-mpsigner --rename signer"
	for _, got := range warnings {
		if strings.Contains(got, "tdns-mpsigner") && !strings.Contains(got, fix) {
			t.Errorf("old-name warning does not say %q:\n%s", fix, got)
		}
		if strings.Contains(got, "nobody") || strings.Contains(got, "auth2") {
			t.Errorf("a warning about an instance of a role tdns-mpcli does not drive:\n%s", got)
		}
	}
}

// An entry under its old name is not used: the command that needs it is
// refused with the reason, whatever else the config has.
//
// It builds tdns's CLI client table, so it runs in a child process.
func TestOldEntryNameIsRefused(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "tdns-mpcli.yaml")
	entries := []cli.ApiDetails{
		{Name: "tdns-mpcombiner", ConfigFile: "/etc/tdns/tdns-mpcombiner.yaml"},
		{Name: "auditor", ConfigFile: "/etc/tdns/tdns-mpauditor.yaml"},
	}
	if err := cli.InitApiClients(&cli.CliConf{ApiServers: entries, File: cfg}); err != nil {
		t.Fatal(err)
	}
	_, err := cli.GetApiClient("combiner", false)
	if err == nil || !strings.Contains(err.Error(), `names it "tdns-mpcombiner", the old`) || !strings.Contains(err.Error(), cfg) {
		t.Errorf("combiner under its old name: err = %v, want a refusal naming it and %s", err, cfg)
	}
	if got := cli.GetApiDetailsByClientKey("auditor"); got == nil {
		t.Error("the auditor entry, under its new name, is not used")
	}
}

// childTestEnv names, in a child process inChildProcess starts, the test it
// is to run.
const childTestEnv = "TDNSMP_CHILD_TEST"

// inChildProcess runs the calling test again, alone, in a child process, and
// fails it when the child fails. It returns true in the child, where the
// caller runs the test's body, and false in the parent, which returns. For a
// test that builds tdns's CLI client table (InitApiClients): tdns keeps it in
// package variables with no way to reset them, so what one test leaves there
// is used by the later tests of the package. As in v2/cli.
func inChildProcess(t *testing.T) bool {
	t.Helper()
	if os.Getenv(childTestEnv) == t.Name() {
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), childTestEnv+"="+t.Name())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("in a child process: %v\n%s", err, out)
	}
	// A pattern that matched nothing would pass too.
	if !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("the child process did not run %s:\n%s", t.Name(), out)
	}
	return false
}

func findChild(root *cobra.Command, name string) *cobra.Command {
	for _, c := range root.Commands() {
		if c.Name() == name {
			return c
		}
	}
	return nil
}

// TestConfigPathPrecedence: --config beats $TDNS_MPCLI_CONFIG beats the
// default, and tdns's library is told the default, so the file it names in
// a refusal is tdns-mpcli's.
func TestConfigPathPrecedence(t *testing.T) {
	saved := cli.DefaultCliConfigFile
	t.Cleanup(func() { cli.DefaultCliConfigFile = saved })
	t.Setenv(mpcli.ConfigEnvVar, "/from/env.yaml")
	if got := mpcli.ConfigPathFromArgs([]string{"agent", "ping"}); got != "/from/env.yaml" {
		t.Errorf("env: got %q", got)
	}
	if got := mpcli.ConfigPathFromArgs([]string{"--config", "/from/flag.yaml", "agent"}); got != "/from/flag.yaml" {
		t.Errorf("flag: got %q", got)
	}
	if got := mpcli.ConfigPathFromArgs([]string{"--config=/from/flag2.yaml"}); got != "/from/flag2.yaml" {
		t.Errorf("flag=: got %q", got)
	}
	t.Setenv(mpcli.ConfigEnvVar, "")
	if got := mpcli.ConfigPathFromArgs(nil); got != mpcli.DefaultConfigFile {
		t.Errorf("default: got %q", got)
	}
	if cli.DefaultCliConfigFile != mpcli.DefaultConfigFile {
		t.Errorf("tdns's default CLI config is %q, want %s", cli.DefaultCliConfigFile, mpcli.DefaultConfigFile)
	}
}
