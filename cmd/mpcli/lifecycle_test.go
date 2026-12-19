/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * daemon start, stop and restart with no entry: refused, as every other
 * command for the daemon is, before any daemon is asked anything.
 */
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	mpcli "github.com/johanix/tdns-mp/v2/cli"
	cli "github.com/johanix/tdns/v2/cli"
)

// daemon start, stop and restart act on the role's entry and nothing else
// (tdns's lifecycleEntry). With no entry, or one under its old name, they
// refuse as every other command of the role does, with the config add (or
// the rename) that fixes it, before anything is stopped or started: no
// entry, no communication (Johan, 2026-12-07). No daemon config stands in
// for the entry, the record's included, so tdns-mpcli needs no guard of its
// own (GuardDaemonLifecycle is gone).
//
// The commands exit, so each runs in a child process (TestLifecycleChild).
// The child points every daemon record into a temporary directory, and the
// daemons there are fakes on unix sockets: no daemon of this host can be
// reached.

const (
	lifecycleChildEnv = "TDNSMP_LIFECYCLE_CHILD" // the command line the child runs
	lifecycleDirEnv   = "TDNSMP_LIFECYCLE_DIR"   // the temporary directory
	lifecycleWireEnv  = "TDNSMP_LIFECYCLE_WIRE"  // a CLI config to wire from instead
)

// lifecycleRun is what one command printed, and its exit status.
type lifecycleRun struct {
	stdout, stderr string
	code           int
}

// runLifecycle runs tdns-mpcli args in a child process. Its CLI config is
// dir/tdns-mpcli.yaml, given as $TDNS_MPCLI_CONFIG, so the advice reads as
// it does for the default file; the daemon records are in dir. wire, when
// not "", is the CLI config the instance trees are wired from instead.
func runLifecycle(t *testing.T, dir, wire string, args ...string) lifecycleRun {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestLifecycleChild$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		lifecycleChildEnv+"="+strings.Join(args, " "),
		lifecycleDirEnv+"="+dir,
		lifecycleWireEnv+"="+wire,
		mpcli.ConfigEnvVar+"="+filepath.Join(dir, "tdns-mpcli.yaml"))
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	r := lifecycleRun{}
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("%s: %v", strings.Join(args, " "), err)
		}
		r.code = ee.ExitCode()
	}
	r.stdout, r.stderr = out.String(), errOut.String()
	return r
}

// TestLifecycleChild is the child process of the lifecycle tests, and of
// TestClientWithNoEntryRefuses. Without lifecycleChildEnv it does nothing.
// With it, it points the daemon record of every role into the directory
// lifecycleDirEnv names, wires the instance trees and runs the command as
// tdns-mpcli does, and exits.
func TestLifecycleChild(t *testing.T) {
	line := os.Getenv(lifecycleChildEnv)
	if line == "" {
		return
	}
	dir := os.Getenv(lifecycleDirEnv)
	cfg := mpcli.ConfigPathFromArgs(nil) // $TDNS_MPCLI_CONFIG
	if dir == "" || filepath.Dir(cfg) != dir || cli.DefaultCliConfigFile != cfg {
		t.Fatalf("CLI config %s (default %s) is not in %q", cfg, cli.DefaultCliConfigFile, dir)
	}
	for _, r := range []string{"signer", "combiner", "agent", "auditor"} {
		cli.RegisterRoleDaemon(r, cli.RoleDaemon{DefaultConfig: filepath.Join(dir, "tdns-mp"+r+".yaml"), Words: []string{"mp" + r}})
	}
	for _, r := range []string{"auth", "imr"} {
		cli.RegisterRoleDaemon(r, cli.RoleDaemon{DefaultConfig: filepath.Join(dir, "tdns-"+r+".yaml")})
	}
	wire := os.Getenv(lifecycleWireEnv)
	if wire == "" {
		wire = cfg
	}
	for _, w := range mpcli.WireInstances(rootCmd, wire) {
		fmt.Fprintf(os.Stderr, "%s: %s\n", cli.ToolName, w)
	}
	rootCmd.SetArgs(strings.Fields(line))
	cobra.CheckErr(rootCmd.Execute())
	os.Exit(0)
}

// refused checks that r is a refusal: exit 1, nothing on stdout, and
// stderr holding each of want. The text is tdns's, and tdns's tests check
// its layout.
func refused(t *testing.T, what string, r lifecycleRun, want ...string) {
	t.Helper()
	if r.code != 1 || r.stdout != "" {
		t.Errorf("%s: exit %d, stdout %q, stderr %q; want exit 1 and nothing on stdout", what, r.code, r.stdout, r.stderr)
	}
	for _, w := range want {
		if !strings.Contains(r.stderr, w) {
			t.Errorf("%s: stderr does not say %q:\n%s", what, w, r.stderr)
		}
	}
}

// With no entry for the tree's daemon, start, stop and restart print the
// refusal ping prints for it (GetApiClient's: the missing entry and the
// config add that makes it, or the rename), and exit 1. No daemon gets a
// request: not the one on the socket of the role's default config (the
// record's), not another entry's. Without tdns's refusal, the record's
// daemon would get the stop.
func TestLifecycleWithNoEntryRefuses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entries string // tdns-mpcli.yaml's apiservers:, @signer@ and @p2@ the fakes' configs
		wire    string // the entries of another CLI config the trees are wired from
		tree    string
		want    []string // with @signer@
	}{
		{
			name: "no entries", entries: " []\n", tree: "signer",
			want: []string{"has no entry", `named "signer"`, "Fix:\n   " + mpcli.ToolName + " config add <daemon-config.yaml>\n"},
		},
		{
			name:    "old name",
			entries: "\n   - name: tdns-mpsigner\n     config-file: @signer@\n",
			tree:    "signer",
			want:    []string{`names it "tdns-mpsigner"`, "Fix:\n   " + mpcli.ToolName + " config update tdns-mpsigner --rename signer\n"},
		},
		{
			// A host with only an instance entry: the instance's daemon is
			// not the canonical tree's either.
			name:    "an instance only",
			entries: "\n   - name: p2-signer\n     role: signer\n     config-file: @p2@\n",
			tree:    "signer",
			want:    []string{"has no entry", `named "signer"`, "Fix:\n   " + mpcli.ToolName + " config add <daemon-config.yaml>\n"},
		},
		{
			// The instance's tree is wired, but the CLI config the clients
			// are built from has no entry for it. Refused before too: no
			// record names a daemon for p2-signer.
			name: "instance with no entry", entries: " []\n",
			wire: "\n   - name: p2-signer\n     role: signer\n     config-file: @p2@\n",
			tree: "p2-signer",
			want: []string{"has no entry", `named "p2-signer"`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "mpcli") // short: a socket path has a limit
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(dir) })
			// The signer record's daemon (after TestLifecycleChild), and an
			// instance's.
			signer := newFakeDaemon(t, dir, "tdns-mpsigner.yaml", "TDNS-MPSIGNER")
			p2 := newFakeDaemon(t, dir, "p2-mpsigner.yaml", "TDNS-MPSIGNER")
			fill := strings.NewReplacer("@signer@", signer.cfg, "@p2@", p2.cfg).Replace
			write := func(file, entries string) string {
				path := filepath.Join(dir, file)
				if err := os.WriteFile(path, []byte("apiservers:"+fill(entries)), 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			write("tdns-mpcli.yaml", tc.entries)
			wire := ""
			if tc.wire != "" {
				wire = write("wired.yaml", tc.wire)
			}
			asked := func(what string) {
				t.Helper()
				if seen := append(signer.take(), p2.take()...); len(seen) > 0 {
					t.Errorf("%s asked a daemon: %q", what, seen)
				}
			}
			var want []string
			for _, w := range tc.want {
				want = append(want, fill(w))
			}

			// The refusal every other command for the daemon gives.
			ping := runLifecycle(t, dir, wire, tc.tree, "ping")
			refused(t, tc.tree+" ping", ping, want...)
			asked(tc.tree + " ping")
			for _, sub := range []string{"start", "stop", "restart"} {
				what := tc.tree + " daemon " + sub
				r := runLifecycle(t, dir, wire, tc.tree, "daemon", sub)
				refused(t, what, r, want...)
				if r.stderr != ping.stderr {
					t.Errorf("%s:\n%s\nwant ping's refusal:\n%s", what, r.stderr, ping.stderr)
				}
				asked(what)
				t.Logf("%s, %s (exit %d):\n%s", what, tc.name, r.code, r.stderr)
			}
		})
	}
}
