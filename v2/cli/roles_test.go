/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * tdns-mpcli's registrations with tdns's CLI package, and what tdns's CLI
 * config commands make of them: the daemon behind each role, detection,
 * the role's own entry, and the hard error for a role with no record.
 */
package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	tdnscli "github.com/johanix/tdns/v2/cli"
)

// childTestEnv names, in a child process inChildProcess starts, the test it
// is to run.
const childTestEnv = "TDNSMP_CHILD_TEST"

// inChildProcess runs the calling test again, alone, in a child process, and
// fails it when the child fails. It returns true in the child, where the
// caller runs the test's body, and false in the parent, which returns. For a
// test that changes tdns's role registry, which has no way to undo a
// registration.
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

// mpRoleFiles are the four roles with their daemons' default configs.
var mpRoleFiles = map[string]string{
	"signer":   "/etc/tdns/tdns-mpsigner.yaml",
	"combiner": "/etc/tdns/tdns-mpcombiner.yaml",
	"agent":    "/etc/tdns/tdns-mpagent.yaml",
	"auditor":  "/etc/tdns/tdns-mpauditor.yaml",
}

// leafUnder is a command "<top> ping" under a root of its own, as the advice
// for a missing CLI config sees a command of that top-level word.
func leafUnder(top string) *cobra.Command {
	root := &cobra.Command{Use: ToolName}
	t := &cobra.Command{Use: top}
	leaf := &cobra.Command{Use: "ping", Run: func(*cobra.Command, []string) {}}
	t.AddCommand(leaf)
	root.AddCommand(t)
	return leaf
}

// tdns's CLI package knows tdns-mpcli by the time any command is built:
// its name, its CLI config, its four roles in the order its advice names
// them, each role's entry named after the role.
func TestToolRegistration(t *testing.T) {
	if tdnscli.ToolName != "tdns-mpcli" || ToolName != "tdns-mpcli" {
		t.Errorf("ToolName = %q (tdns), %q (here); want tdns-mpcli", tdnscli.ToolName, ToolName)
	}
	if got := tdnscli.DefaultCliConfigFile; got != DefaultConfigPath() {
		t.Errorf("DefaultCliConfigFile = %q, want %q", got, DefaultConfigPath())
	}
	if want := []string{"signer", "combiner", "agent", "auditor"}; !slices.Equal(tdnscli.ToolRoles, want) {
		t.Errorf("ToolRoles = %v, want %v", tdnscli.ToolRoles, want)
	}
	for role := range mpRoleFiles {
		if got := tdnscli.GetClientKeyFromParent(role); got != role {
			t.Errorf("%s's entry is named %q, want %q", role, got, role)
		}
	}
}

// The daemons' program names are the old names of the roles' entries, and
// config list says to rename such an entry. tdns-agent is not: tdns's old
// name for its agent's entry is cancelled, as tdns-mpcli's agent is
// tdns-mpagent; an entry named tdns-agent is no entry of tdns-mpcli's.
func TestOldEntryNames(t *testing.T) {
	root := &cobra.Command{Use: ToolName}
	for name, want := range map[string]string{
		"tdns-mpsigner":   "ignored: rename it to signer",
		"tdns-mpcombiner": "ignored: rename it to combiner",
		"tdns-mpagent":    "ignored: rename it to agent",
		"tdns-mpauditor":  "ignored: rename it to auditor",
		"tdns-auth":       "ignored: tdns-mpcli does not drive auth",
	} {
		rows := tdnscli.BuildListRows(root, []tdnscli.ApiDetails{{Name: name, ConfigFile: "/etc/tdns/" + name + ".yaml"}})
		if len(rows) != 1 || rows[0].Status != want {
			t.Errorf("%s: config list %+v, want %q", name, rows, want)
		}
	}
	rows := tdnscli.BuildListRows(root, []tdnscli.ApiDetails{{Name: "tdns-agent", ConfigFile: "/etc/tdns/tdns-agent.yaml"}})
	if len(rows) != 1 || strings.Contains(rows[0].Status, "rename") || rows[0].Kind == "old name" {
		t.Errorf("tdns-agent: config list %+v, want no old name", rows)
	}
}

// An entry named tdns-agent is refused, whatever its role: with role:
// agent it would be wired as an instance of tdns-mpcli's agent, whose
// commands skip detection with the role given and so would reach the
// tdns-agent its config names. config list and config check say it is
// ignored, and the wiring builds no tree for it. An instance of the agent
// with a name of its own is still wired.
func TestTdnsAgentEntryIsRefused(t *testing.T) {
	const agentCfg = "/etc/tdns/tdns-agent.yaml"
	good := tdnscli.ApiDetails{Name: "p2-agent", Role: "agent", ConfigFile: "/etc/tdns/p2/tdns-mpagent.yaml"}
	root := &cobra.Command{Use: ToolName}
	for _, role := range []string{"agent", "signer"} {
		e := tdnscli.ApiDetails{Name: "tdns-agent", Role: role, ConfigFile: agentCfg}
		rows := tdnscli.BuildListRows(root, []tdnscli.ApiDetails{e})
		if len(rows) != 1 || rows[0].Command != "-" || !strings.HasPrefix(rows[0].Status, "ignored") {
			t.Errorf("role %s: config list %+v, want it ignored", role, rows)
		}
		var out strings.Builder
		if n := tdnscli.CheckCliConfig(&out, root, DefaultConfigFile, []tdnscli.ApiDetails{e}, nil); n == 0 {
			t.Errorf("role %s: config check finds no problem:\n%s", role, out.String())
		}
	}
	rows := tdnscli.BuildListRows(root, []tdnscli.ApiDetails{{Name: "tdns-agent", ConfigFile: agentCfg}})
	if len(rows) != 1 || rows[0].Status != "ignored: tdns-mpcli does not drive tdns-agent" {
		t.Errorf("no role: config list %+v, want it ignored as not driven", rows)
	}
	rows = tdnscli.BuildListRows(root, []tdnscli.ApiDetails{good})
	if len(rows) != 1 || rows[0].Command != good.Name || rows[0].Status != "ok" {
		t.Errorf("p2-agent: config list %+v, want an instance", rows)
	}

	// The wiring registers what it wires, which cannot be undone.
	if !inChildProcess(t) {
		return
	}
	warnings := tdnscli.WireInstanceTrees(root, []tdnscli.ApiDetails{
		{Name: "tdns-agent", Role: "agent", ConfigFile: agentCfg}, good,
	})
	var wired []string
	for _, c := range root.Commands() {
		wired = append(wired, c.Name())
	}
	if !slices.Equal(wired, []string{good.Name}) {
		t.Errorf("wired %v, want only %s", wired, good.Name)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], `"tdns-agent"`) {
		t.Errorf("warnings %q, want one about tdns-agent", warnings)
	}
}

// Each role's daemon record names the daemon's default config: the advice
// for a missing CLI config adds that daemon, agent's is tdns-mpagent's (the
// record replaces tdns's), and no role falls back to a tdns daemon. A
// command of no role, or of tdns's auth (not driven), gets the first
// role's.
func TestEachRoleHasItsDaemonRecord(t *testing.T) {
	cfg := DefaultConfigFile
	for role, file := range mpRoleFiles {
		msg := tdnscli.MissingCliConfig(leafUnder(role), cfg)
		if !strings.Contains(msg, ToolName+" config add "+file) {
			t.Errorf("%s: advice %q, want config add %s", role, msg, file)
		}
		for _, bad := range []string{"no daemon record", "tdns-auth", "tdns-agent.yaml"} {
			if strings.Contains(msg, bad) {
				t.Errorf("%s: advice names %q:\n%s", role, bad, msg)
			}
		}
	}
	for _, top := range []string{"version", "auth"} {
		if msg := tdnscli.MissingCliConfig(leafUnder(top), cfg); !strings.Contains(msg, "config add "+mpRoleFiles["signer"]) {
			t.Errorf("%s: advice %q, want the signer's config", top, msg)
		}
	}
}

// Each role's daemon record names its daemon's binary where make install
// and the package put it (cmd/mp<role>/Makefile, utils/Makefile.common):
// daemon start and restart run it for an entry with no command:. No other
// program runs an mp daemon. config add's entries, with no command:, and
// their start are tested through the binary (cmd/mpcli,
// TestConfigAddEntryStartsTheRoleBinary).
func TestEachRoleHasItsDefaultBinary(t *testing.T) {
	want := map[string]string{
		"signer":   "/usr/local/libexec/tdns-mpsigner",
		"combiner": "/usr/local/libexec/tdns-mpcombiner",
		"agent":    "/usr/local/libexec/tdns-mpagent",
		"auditor":  "/usr/local/libexec/tdns-mpauditor",
	}
	if len(mpDaemons) != len(want) {
		t.Fatalf("%d daemons, want %d", len(mpDaemons), len(want))
	}
	for _, d := range mpDaemons {
		rec := mpDaemonRecord(d.program)
		if rec.Binary != want[d.role] {
			t.Errorf("%s: binary %q, want %q", d.role, rec.Binary, want[d.role])
		}
		if len(rec.AltBinaries) != 0 {
			t.Errorf("%s: other binaries %v, want none", d.role, rec.AltBinaries)
		}
		if rec.DefaultConfig != mpRoleFiles[d.role] {
			t.Errorf("%s: default config %q, want %q", d.role, rec.DefaultConfig, mpRoleFiles[d.role])
		}
	}
}

// daemonConfigs writes a daemon config per name into a new directory: the
// value is its service.name ("" for none, "imr" for a tdns-imr config, with
// an imrengine: block and no service: block). The socket is one nothing
// listens on, so config add takes every daemon as stopped.
func daemonConfigs(t *testing.T, files map[string]string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "mpcli") // short: a socket path has a limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	for name, service := range files {
		var body string
		switch service {
		case "imr":
			body = "imrengine:\n   active: true\n"
		case "":
		default:
			body = "service:\n   name: " + service + "\n"
		}
		body += "apiserver:\n   socket: " + filepath.Join(dir, name+".sock") + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Detection knows each mp daemon by its service.name, or failing that by
// its file name, and refuses the tdns daemons tdns-mpcli does not drive by
// name: tdns-auth, tdns-agent (not tdns-mpcli's agent) and tdns-imr.
func TestDetectionKnowsTheMpDaemons(t *testing.T) {
	dir := daemonConfigs(t, map[string]string{
		"tdns-mpsigner.yaml": "TDNS-MPSIGNER", "a.yaml": "TDNS-MPCOMBINER",
		"b.yaml": "TDNS-MPAGENT", "c.yaml": "TDNS-MPAUDITOR",
		"tdns-mpcombiner2.yaml": "", "tdns-mpauditor-west.yaml": "",
		"tdns-auth.yaml": "TDNS-AUTH", "d.yaml": "TDNS-AGENT", "tdns-agent.yaml": "",
		"e.yaml": "imr",
	})
	for file, want := range map[string]string{
		"tdns-mpsigner.yaml": "signer", "a.yaml": "combiner", "b.yaml": "agent", "c.yaml": "auditor",
		"tdns-mpcombiner2.yaml": "combiner", "tdns-mpauditor-west.yaml": "auditor",
	} {
		info, err := tdnscli.ReadDaemonApi(filepath.Join(dir, file), "")
		if err != nil || info.Role != want {
			t.Errorf("%s: role %v, err %v; want %s", file, info, err, want)
		}
	}
	for file, want := range map[string]string{
		"tdns-auth.yaml":  "names the auth daemon, which tdns-mpcli does not drive",
		"d.yaml":          "names tdns-agent, which tdns-mpcli does not drive\n(its agent is tdns-mpagent)",
		"tdns-agent.yaml": "names tdns-agent, which tdns-mpcli does not drive",
		"e.yaml":          "tdns-imr config",
	} {
		_, err := tdnscli.ReadDaemonApi(filepath.Join(dir, file), "")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err %v, want one with %q", file, err, want)
		}
	}
}

// config add makes each mp daemon's config the entry of its role (signer,
// not mpsigner), and a second daemon of a role an instance named after its
// file. A tdns daemon's config, or --role of a role tdns-mpcli does not
// drive, is refused and the CLI config is left as it is.
func TestConfigAddNamesTheRolesEntry(t *testing.T) {
	dir := daemonConfigs(t, map[string]string{
		"tdns-mpsigner.yaml": "TDNS-MPSIGNER", "tdns-mpcombiner.yaml": "TDNS-MPCOMBINER",
		"tdns-mpagent.yaml": "TDNS-MPAGENT", "tdns-mpauditor.yaml": "TDNS-MPAUDITOR",
		"tdns-mpsigner2.yaml": "TDNS-MPSIGNER",
		"tdns-auth.yaml":      "TDNS-AUTH", "tdns-agent.yaml": "TDNS-AGENT",
	})
	cli := filepath.Join(dir, "tdns-mpcli.yaml")
	add := func(file, role string) (*tdnscli.AddResult, error) {
		return tdnscli.AddDaemonConfig(tdnscli.AddOptions{
			CliConfig: cli, DaemonConfig: filepath.Join(dir, file), Role: role,
		})
	}
	for _, role := range []string{"signer", "combiner", "agent", "auditor"} {
		res, err := add("tdns-mp"+role+".yaml", "")
		if err != nil {
			t.Fatalf("config add tdns-mp%s.yaml: %v", role, err)
		}
		if res.Entry.Name != role || !res.Canonical || res.Running {
			t.Errorf("tdns-mp%s.yaml: entry %q (canonical %v, running %v), want %s's own", role, res.Entry.Name, res.Canonical, res.Running, role)
		}
	}
	res, err := add("tdns-mpsigner2.yaml", "")
	if err != nil || res.Entry.Name != "mpsigner2" || res.Entry.Role != "signer" || res.Canonical {
		t.Errorf("tdns-mpsigner2.yaml: %+v, %v; want the instance mpsigner2 of signer", res, err)
	}
	before, err := os.ReadFile(cli)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ file, role, want string }{
		{"tdns-auth.yaml", "", "names the auth daemon, which tdns-mpcli does not drive"},
		{"tdns-agent.yaml", "", "names tdns-agent"},
		{"tdns-auth.yaml", "auth", "--role must be one of signer, combiner, agent, auditor"},
	} {
		if _, err := add(tc.file, tc.role); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("config add %s (--role %q): err %v, want one with %q", tc.file, tc.role, err, tc.want)
		}
	}
	after, err := os.ReadFile(cli)
	if err != nil || string(after) != string(before) {
		t.Errorf("a refused config add changed the CLI config (%v)", err)
	}

	entries, err := tdnscli.ReadApiServers(cli)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name+"="+filepath.Base(e.ConfigFile))
	}
	want := []string{"signer=tdns-mpsigner.yaml", "combiner=tdns-mpcombiner.yaml", "agent=tdns-mpagent.yaml",
		"auditor=tdns-mpauditor.yaml", "mpsigner2=tdns-mpsigner2.yaml"}
	if !slices.Equal(got, want) {
		t.Errorf("entries %v, want %v", got, want)
	}
}

// A role tdns-mpcli drives with no daemon record is a hard error, naming
// the role and the tool, wherever the daemon is needed: no fallback to
// another daemon's config, and no advice with a guessed file. (tdns-mpcli
// registers a record for each of its roles; watcher stands for a role a
// later change might add without one. It is not scanner: tdns registers
// a record for that.)
//
// It registers a role, which cannot be undone, so it runs in a child
// process.
func TestRoleWithoutRecordIsAHardError(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	tdnscli.RegisterRole("watcher", "watcher")
	tdnscli.ToolRoles = append(tdnscli.ToolRoles, "watcher")
	isRecordError := func(what, msg string) {
		t.Helper()
		if !strings.Contains(msg, `tdns-mpcli has no daemon record for role "watcher"`) {
			t.Errorf("%s: %q, want the record error", what, msg)
		}
		if strings.Contains(msg, "tdns-auth") || strings.Contains(msg, "config add /") {
			t.Errorf("%s falls back to a daemon config: %q", what, msg)
		}
	}
	isRecordError("advice", tdnscli.MissingCliConfig(leafUnder("watcher"), DefaultConfigFile))

	dir := daemonConfigs(t, map[string]string{"tdns-watcher.yaml": "TDNS-WATCHER", "tdns-mpsigner.yaml": "TDNS-MPSIGNER"})
	cli := filepath.Join(dir, "tdns-mpcli.yaml")
	_, err := tdnscli.AddDaemonConfig(tdnscli.AddOptions{CliConfig: cli, DaemonConfig: filepath.Join(dir, "tdns-watcher.yaml"), Role: "watcher"})
	isRecordError("config add --role watcher", errText(err))
	// Detection needs every driven role's record, the signer's own
	// config included.
	_, err = tdnscli.ReadDaemonApi(filepath.Join(dir, "tdns-mpsigner.yaml"), "")
	isRecordError("detection", errText(err))
	if _, err := os.Stat(cli); err == nil {
		t.Errorf("a refused config add wrote %s", cli)
	}

	rows := tdnscli.BuildListRows(&cobra.Command{Use: ToolName}, []tdnscli.ApiDetails{{Name: "watcher"}})
	if len(rows) != 1 {
		t.Fatalf("config list: %d rows", len(rows))
	}
	isRecordError("config list", rows[0].Status)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
