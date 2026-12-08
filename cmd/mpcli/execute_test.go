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

// config add writes each mp daemon's config as its role's entry, with no
// command:, and daemon start runs the role's default binary for it,
// /usr/local/libexec/tdns-mp<role>: config check, which judges what start
// would run, names that binary when it is missing or cannot be run, and no
// other. Where it is installed and executable there is no warning; where
// it is not, the warning names it. Nothing is started or asked: config
// check asks no daemon.
func TestConfigAddEntryStartsTheRoleBinary(t *testing.T) {
	dir := executeDir(t)
	roles := []string{"signer", "combiner", "agent", "auditor"}
	for _, role := range roles {
		file := filepath.Join(dir, "tdns-mp"+role+".yaml")
		body := "service:\n   name: TDNS-MP" + strings.ToUpper(role) +
			"\napiserver:\n   socket: " + file + ".sock\n"
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if r := runExecute(t, dir, "config", "add", file); r.code != 0 {
			t.Fatalf("config add %s: exit %d\n%s%s", file, r.code, r.stdout, r.stderr)
		}
	}
	written, err := os.ReadFile(filepath.Join(dir, "tdns-mpcli.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(written), "command:") {
		t.Fatalf("config add wrote a command:\n%s", written)
	}

	r := runExecute(t, dir, "config", "check")
	if r.code != 0 {
		t.Fatalf("config check: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if strings.Contains(r.stdout, "names a\nbinary") {
		t.Errorf("an entry with no binary to start:\n%s", r.stdout)
	}
	for _, role := range roles {
		bin := "/usr/local/libexec/tdns-mp" + role
		named := "\n   " + bin + "\n(from the " + role + " role's default) "
		warned := strings.Contains(r.stdout, `entry "`+role+`" cannot start its daemon`)
		_, statErr := os.Stat(bin)
		switch {
		case errors.Is(statErr, os.ErrNotExist) && !strings.Contains(r.stdout, named+"does not exist."):
			t.Errorf("%s: no warning that %s does not exist:\n%s", role, bin, r.stdout)
		case warned && !strings.Contains(r.stdout, named):
			t.Errorf("%s: a warning that does not name %s:\n%s", role, bin, r.stdout)
		}
	}
}
