/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * tdns-mpcli run as the binary runs it: the tree prepareTree completes,
 * with the daemon records as tdns-mp's roles register them.
 */
package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	mpcli "github.com/johanix/tdns-mp/v2/cli"
)

const executeChildEnv = "TDNSMP_EXECUTE_CHILD" // the command line the child runs

// runExecute runs tdns-mpcli args in a child process (TestExecuteChild),
// with dir/tdns-mpcli.yaml as its CLI config ($TDNS_MPCLI_CONFIG), and
// returns what it printed and its exit status. Unlike runLifecycle, the
// daemon records are left as the roles register them.
func runExecute(t *testing.T, dir string, args ...string) lifecycleRun {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecuteChild$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		executeChildEnv+"="+strings.Join(args, " "),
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

// TestExecuteChild is the child process of runExecute. Without
// executeChildEnv it does nothing. With it, it completes the tree as
// Execute does (prepareTree), runs the command and exits.
func TestExecuteChild(t *testing.T) {
	line := os.Getenv(executeChildEnv)
	if line == "" {
		return
	}
	args := strings.Fields(line)
	prepareTree(args)
	rootCmd.SetArgs(args)
	cobra.CheckErr(rootCmd.Execute())
	os.Exit(0)
}

// executeDir is a new directory for one test's CLI config and daemon
// configs, short enough for a socket path.
func executeDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "mpcli")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// An unknown subcommand exits 1 with the error, as in tdns-cli, under
// every parent: a daemon tree, a subtree, an instance's tree, tdns's
// config commands, and the root (cobra's own). A parent alone still
// prints its help and exits 0. No CLI config is needed for either.
func TestUnknownSubcommandExits1(t *testing.T) {
	dir := executeDir(t)
	// An instance, so that its tree is wired before the check is set.
	p2 := filepath.Join(dir, "p2-mpsigner.yaml")
	cli := "apiservers:\n   - name: p2-signer\n     role: signer\n     config-file: " + p2 + "\n"
	if err := os.WriteFile(filepath.Join(dir, "tdns-mpcli.yaml"), []byte(cli), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"signer", "nosuch"},
		{"signer", "daemon", "nosuch"},
		{"combiner", "zone", "nosuch"},
		{"agent", "nosuch"},
		{"auditor", "nosuch"},
		{"p2-signer", "nosuch"},
		{"config", "nosuch"},
		{"nosuch"},
	} {
		line := strings.Join(args, " ")
		r := runExecute(t, dir, args...)
		parent := commandPath(args[:len(args)-1])
		want := `unknown command "nosuch" for "` + parent + `"`
		if r.code != 1 || !strings.Contains(r.stderr, want) {
			t.Errorf("%s: exit %d, stderr %q; want exit 1 and %q", line, r.code, r.stderr, want)
		}
		if strings.Contains(r.stdout, "Available Commands") {
			t.Errorf("%s: the parent's help on stdout:\n%s", line, r.stdout)
		}
	}
	for _, args := range [][]string{{"signer"}, {"signer", "daemon"}, {"p2-signer"}} {
		line := strings.Join(args, " ")
		r := runExecute(t, dir, args...)
		if r.code != 0 || !strings.Contains(r.stdout, "Available Commands") {
			t.Errorf("%s: exit %d, stdout %q; want its help and exit 0", line, r.code, r.stdout)
		}
	}
}

// commandPath is the command path of words under tdns-mpcli.
func commandPath(words []string) string {
	return strings.Join(append([]string{mpcli.ToolName}, words...), " ")
}

// config add writes each mp daemon's config as its role's entry, with the
// config's service.binary as the entry's command:, the program daemon
// start runs: no role has a binary of its own. A config with no
// service.binary is refused unless --command names the program. config
// check passes the entries, and warns about no binary. Nothing is started
// or asked: config check asks no daemon.
func TestConfigAddTakesTheCommandFromServiceBinary(t *testing.T) {
	dir := executeDir(t)
	roles := []string{"signer", "combiner", "agent", "auditor"}
	daemonConfig := func(role string, binary bool) (file, bin string) {
		file = filepath.Join(dir, "tdns-mp"+role+".yaml")
		bin = filepath.Join(dir, "tdns-mp"+role)
		if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		body := "service:\n   name: TDNS-MP" + strings.ToUpper(role) + "\n"
		if binary {
			body += "   binary: " + bin + "\n"
		}
		body += "apiserver:\n   socket: " + file + ".sock\n" +
			"log:\n   file: " + filepath.Join(dir, "tdns-mp"+role+".log") + "\n"
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return file, bin
	}
	for _, role := range roles[:3] {
		file, _ := daemonConfig(role, true)
		if r := runExecute(t, dir, "config", "add", "--name", role, file); r.code != 0 {
			t.Fatalf("config add %s: exit %d\n%s%s", file, r.code, r.stdout, r.stderr)
		}
	}
	// The auditor's config has no service.binary: refused, nothing
	// written, then added with --command.
	file, bin := daemonConfig("auditor", false)
	before, err := os.ReadFile(filepath.Join(dir, "tdns-mpcli.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if r := runExecute(t, dir, "config", "add", "--name", "auditor", file); r.code == 0 || !strings.Contains(r.stderr, "--command") {
		t.Errorf("config add with no service.binary: exit %d, want a refusal naming --command\n%s%s", r.code, r.stdout, r.stderr)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "tdns-mpcli.yaml")); string(after) != string(before) {
		t.Errorf("a refused config add changed the CLI config:\n%s", after)
	}
	if r := runExecute(t, dir, "config", "add", "--name", "auditor", "--command", bin, file); r.code != 0 {
		t.Fatalf("config add --command %s: exit %d\n%s%s", bin, r.code, r.stdout, r.stderr)
	}

	written, err := os.ReadFile(filepath.Join(dir, "tdns-mpcli.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range roles {
		if want := "command: " + filepath.Join(dir, "tdns-mp"+role) + "\n"; !strings.Contains(strings.Join(strings.Fields(string(written)), " ")+"\n", strings.TrimSpace(want)) {
			t.Errorf("%s: no %q in the CLI config:\n%s", role, strings.TrimSpace(want), written)
		}
	}

	r := runExecute(t, dir, "config", "check")
	if r.code != 0 {
		t.Fatalf("config check: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if strings.Contains(r.stdout, "Warning") || strings.Contains(r.stdout, "libexec") {
		t.Errorf("config check warns:\n%s", r.stdout)
	}
	// The auditor's config is noted, with the line that completes it; the
	// others are complete.
	if out := strings.Join(strings.Fields(r.stdout), " "); strings.Count(out, "has no service.binary") != 1 ||
		!strings.Contains(out, "tdns-mpauditor.yaml (entry auditor) has no service.binary; add binary: "+bin) {
		t.Errorf("config check, want a note on the auditor's config only:\n%s", r.stdout)
	}
}
