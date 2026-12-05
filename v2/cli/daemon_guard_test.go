/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	tdnscli "github.com/johanix/tdns/v2/cli"
)

// lifecycleTree is a tree for role with tdns's daemon subtree only, its
// start, stop and restart replaced by stand-ins that record that they ran
// (the real ones act on a daemon), then guarded as newDaemonCmd guards the
// factories' subtrees.
func lifecycleTree(role string, ran *[]string) *cobra.Command {
	tree := TagRole(&cobra.Command{Use: role}, role)
	d := tdnscli.NewDaemonCmd(role)
	for _, leaf := range d.Commands() {
		switch name := leaf.Name(); name {
		case "start", "stop", "restart":
			leaf.Run = func(*cobra.Command, []string) { *ran = append(*ran, role+" "+name) }
		}
	}
	GuardDaemonLifecycle(d)
	tree.AddCommand(d)
	return tree
}

// daemon start, stop and restart run only for an entry the CLI config has,
// with config-file:. Without that, tdns's fallback would take the socket of
// a tdns daemon's compiled-in config: as root, `tdns-mpcli signer daemon
// stop` with the signer entry under its old name would have stopped the
// host's tdns-auth (/etc/tdns/tdns-auth.yaml), and an instance with no
// config-file: has no daemon of its own to fall back to.
func TestDaemonLifecycleActsOnlyOnANamedDaemon(t *testing.T) {
	var refused []string
	savedRefuse, savedCfg := refuseLifecycle, tdnscli.DefaultCliConfigFile
	refuseLifecycle = func(err error) { refused = append(refused, err.Error()) }
	t.Cleanup(func() { refuseLifecycle, tdnscli.DefaultCliConfigFile = savedRefuse, savedCfg })

	dir := t.TempDir()
	cfg := filepath.Join(dir, "tdns-mpcli.yaml")
	body := `apiservers:
   - name:         tdns-mpsigner
     config-file:  /etc/tdns/tdns-mpsigner.yaml
   - name:         agent
     config-file:  ` + filepath.Join(dir, "tdns-mpagent.yaml") + `
   - name:         p2-agent
     role:         agent
     config-file:  ` + filepath.Join(dir, "p2-mpagent.yaml") + `
   - name:         p2-signer
     role:         signer
     baseurl:      https://127.0.0.1:7253/api/v1
`
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	// The file the refusals name: tdns-mpcli's root sets this default, and
	// no --config was given.
	tdnscli.DefaultCliConfigFile = cfg

	// The instances wired as tdns-mpcli wires them, and the clients built
	// as its root builds them: the entry with the old name gets none.
	if w := WireInstances(&cobra.Command{Use: "tdns-mpcli"}, cfg); len(w) != 1 || !strings.Contains(w[0], "\"tdns-mpsigner\" is the old name of the\nsigner entry") {
		t.Fatalf("wiring warnings %q, want one, about the old name", w)
	}
	entries, err := tdnscli.ReadApiServers(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := tdnscli.InitApiClients(&tdnscli.CliConf{ApiServers: entries, File: cfg}); err != nil {
		t.Fatal(err)
	}

	var ran []string
	root := &cobra.Command{Use: "tdns-mpcli"}
	for _, role := range []string{"signer", "combiner", "agent", "p2-agent", "p2-signer"} {
		root.AddCommand(lifecycleTree(role, &ran))
	}
	run := func(args ...string) {
		t.Helper()
		root.SetArgs(args)
		if err := root.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}

	for _, tc := range []struct {
		args []string
		want []string // in the refusal
	}{
		{[]string{"signer", "daemon", "stop"}, []string{`the old name "tdns-mpsigner"`, "name: signer", cfg}},
		{[]string{"signer", "daemon", "restart"}, []string{"the old name"}},
		{[]string{"combiner", "daemon", "start"}, []string{"has no\nentry named \"combiner\"", "/etc/tdns/tdns-mpcombiner.yaml", cfg}},
		{[]string{"p2-signer", "daemon", "stop"}, []string{`the entry "p2-signer"`, "has no\nconfig-file:"}},
	} {
		refused = nil
		run(tc.args...)
		if len(refused) != 1 {
			t.Errorf("%v: refusals %q, want one", tc.args, refused)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(refused[0], w) {
				t.Errorf("%v: refusal lacks %q:\n%s", tc.args, w, refused[0])
			}
		}
	}
	if len(ran) != 0 {
		t.Errorf("refused commands ran: %v", ran)
	}

	// An entry with config-file: is let through: tdns's lifecycle commands
	// then use that daemon's own socket, if they need one.
	refused = nil
	run("agent", "daemon", "stop")
	run("p2-agent", "daemon", "restart")
	if len(refused) != 0 || !slices.Equal(ran, []string{"agent stop", "p2-agent restart"}) {
		t.Errorf("named daemons: ran %v, refused %q; want both run", ran, refused)
	}
	if ad := tdnscli.GetApiDetailsByClientKey("p2-agent"); ad == nil || ad.ConfigFile != filepath.Join(dir, "p2-mpagent.yaml") {
		t.Errorf("p2-agent's entry %+v, want its own config-file", ad)
	}
}

// Every tree's daemon start, stop and restart are guarded, canonical and
// instance alike: the factories build them with newDaemonCmd.
func TestEveryTreeGuardsItsLifecycle(t *testing.T) {
	for kind, newTree := range instanceRoles {
		for _, use := range []string{kind, "x-" + kind} {
			tree := newTree(use, use)
			var guarded []string
			var walk func(c *cobra.Command)
			walk = func(c *cobra.Command) {
				if c.Annotations[lifecycleGuardAnnotation] != "" {
					guarded = append(guarded, c.Parent().Name()+" "+c.Name())
				}
				for _, sub := range c.Commands() {
					walk(sub)
				}
			}
			walk(tree)
			slices.Sort(guarded)
			if want := []string{"daemon restart", "daemon start", "daemon stop"}; !slices.Equal(guarded, want) {
				t.Errorf("%s tree %q: guarded %v, want %v", kind, use, guarded, want)
			}
		}
	}
}
