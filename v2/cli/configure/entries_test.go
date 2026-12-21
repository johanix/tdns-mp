/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package configure

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	tdns "github.com/johanix/tdns/v2"
	tdnscli "github.com/johanix/tdns/v2/cli"

	// tdns-mpcli's roles, as the binary that runs configure has them.
	_ "github.com/johanix/tdns-mp/v2/cli"
)

// entriesSetup renders the configs of cv under root, with each daemon's
// binary as an executable stub, and returns the CLI config's path.
func entriesSetup(t *testing.T, root string, withAuditor bool) (CoordinatedValues, fsLayout, string) {
	t.Helper()
	// The daemons' local admin sockets: where no daemon listens, and
	// where the test may look (not /var/run/tdns).
	saved := tdns.DefaultApiSocketDir
	t.Cleanup(func() { tdns.DefaultApiSocketDir = saved })
	// Short: a unix socket path may be at most about 100 bytes.
	sockDir, err := os.MkdirTemp("/tmp", "mps")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	tdns.DefaultApiSocketDir = sockDir
	l := testLayout(root)
	cv := testValues(root, "127.0.0.1", "203.0.113.5", withAuditor)
	renderToDisk(t, cv, l)
	if err := os.MkdirAll(cv.Global.BinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"tdns-mpsigner", "tdns-mpcombiner", "tdns-mpagent", "tdns-mpauditor"} {
		if err := os.WriteFile(filepath.Join(cv.Global.BinDir, p), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return cv, l, filepath.Join(root, "cli", "tdns-mpcli.yaml")
}

// configure leaves a complete entry per daemon, named after its role,
// with its command: from service.binary, and an access file for each
// daemon that had none. A second run adds nothing and rewrites nothing.
func TestConfigureAddsCompleteEntries(t *testing.T) {
	root := t.TempDir()
	cv, l, cliCfg := entriesSetup(t, root, true)

	var out bytes.Buffer
	if err := addEntries(&out, cv, l, entryOptions{Ctx: context.Background(), CliConfig: cliCfg}); err != nil {
		t.Fatalf("addEntries: %v\n%s", err, out.String())
	}
	said := out.String()
	t.Logf("first run:\n%s", said)

	configs := map[string]string{"signer": l.mpsigner(), "combiner": l.mpcombiner(), "agent": l.mpagent(), "auditor": l.mpauditor()}
	for role, cfg := range configs {
		if !strings.Contains(said, "  "+role+": ok, entry added\n") {
			t.Errorf("no %q verdict:\n%s", role, said)
		}
		access := tdns.ApiAccessFilePath("", cfg)
		if !strings.Contains(said, "wrote its access file "+access) {
			t.Errorf("%s: the access file %s is not reported", role, access)
		}
		if _, err := tdns.LoadAccessFile(access); err != nil {
			t.Errorf("%s: the access file does not load: %v", role, err)
		}
	}
	if !strings.Contains(said, "Start the daemons:\n") {
		t.Errorf("no start advice:\n%s", said)
	}
	for _, line := range strings.Split(said, "\n") {
		if len(line) > 72 && !strings.Contains(line, root) {
			t.Errorf("a line over 72 columns: %q", line)
		}
	}

	body, err := os.ReadFile(cliCfg)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Apiservers []tdnscli.ApiDetails `yaml:"apiservers"`
	}
	if err := yaml.Unmarshal(body, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Apiservers) != len(configs) {
		t.Errorf("%d entries, want %d:\n%s", len(f.Apiservers), len(configs), body)
	}
	for _, e := range f.Apiservers {
		cfg, ok := configs[e.Name]
		if !ok {
			t.Errorf("an entry named %q, not after a role", e.Name)
			continue
		}
		if e.ConfigFile != cfg || e.Command != filepath.Join(cv.Global.BinDir, "tdns-mp"+e.Name) || e.Role == "" {
			t.Errorf("entry %s: config-file %q, command %q, role %q", e.Name, e.ConfigFile, e.Command, e.Role)
		}
	}

	// Again: the entries are there, and the access files stay.
	access := tdns.ApiAccessFilePath("", l.mpsigner())
	if err := os.WriteFile(access, []byte("clients: []\n# mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := addEntries(&out, cv, l, entryOptions{Ctx: context.Background(), CliConfig: cliCfg}); err != nil {
		t.Fatalf("second addEntries: %v\n%s", err, out.String())
	}
	said = out.String()
	if strings.Contains(said, "entry added") || strings.Contains(said, "wrote its access file") || strings.Contains(said, "to change it") ||
		!strings.Contains(said, "  signer: ok, its entry is there already (signer)\n") {
		t.Errorf("second run:\n%s", said)
	}
	// No client is enrolled yet, so the enrolment is still to do.
	if !strings.Contains(said, " config update signer --cert\n") {
		t.Errorf("second run: no enrolment for the signer, which has no client:\n%s", said)
	}
	if b, _ := os.ReadFile(access); string(b) != "clients: []\n# mine\n" {
		t.Errorf("an existing access file was rewritten: %q", b)
	}
	if again, _ := os.ReadFile(cliCfg); !bytes.Equal(again, body) {
		t.Errorf("the CLI config changed on the second run")
	}
}

// One daemon's failure leaves the others' entries, and the run fails
// saying how many have none.
func TestConfigureReportsAFailedEntry(t *testing.T) {
	root := t.TempDir()
	cv, l, cliCfg := entriesSetup(t, root, false)
	if err := os.Remove(filepath.Join(cv.Global.BinDir, "tdns-mpcombiner")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := addEntries(&out, cv, l, entryOptions{Ctx: context.Background(), CliConfig: cliCfg})
	said := out.String()
	if err == nil || !strings.Contains(err.Error(), "1 of 3 daemons have no complete entry") {
		t.Errorf("error %v, want 1 of 3:\n%s", err, said)
	}
	if !strings.Contains(said, "  combiner: FAILURE: no entry added:\n") || !strings.Contains(said, "  signer: ok, entry added\n") || !strings.Contains(said, "  agent: ok, entry added\n") {
		t.Errorf("report:\n%s", said)
	}
	if strings.Contains(said, "combiner daemon start") {
		t.Errorf("start advice for the combiner, which has no entry:\n%s", said)
	}
}

// An entry an earlier configure wrote, with no command:, is left as it is
// (config add knows the daemon by it), and configure says what config
// check finds, with its fix.
func TestConfigureChecksAnOldEntry(t *testing.T) {
	root := t.TempDir()
	cv, l, cliCfg := entriesSetup(t, root, false)
	if err := os.MkdirAll(filepath.Dir(cliCfg), 0o755); err != nil {
		t.Fatal(err)
	}
	old := "apiservers:\n   - name: signer\n     config-file: " + l.mpsigner() + "\n"
	if err := os.WriteFile(cliCfg, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := addEntries(&out, cv, l, entryOptions{Ctx: context.Background(), CliConfig: cliCfg})
	said := out.String()
	t.Logf("%s", said)
	if err == nil || !strings.Contains(err.Error(), "1 of 3 daemons have no complete entry") {
		t.Errorf("error %v", err)
	}
	if !strings.Contains(said, "  signer: FAILURE: its entry signer is there already, and\n    left as it is, but config check finds:\n") ||
		!strings.Contains(said, "command:") {
		t.Errorf("report:\n%s", said)
	}
	if strings.Contains(said, "signer daemon start") || strings.Contains(said, "to change it") {
		t.Errorf("start advice for the signer's incomplete entry:\n%s", said)
	}
	if b, _ := os.ReadFile(cliCfg); !strings.HasPrefix(string(b), old) {
		t.Errorf("the old entry was changed:\n%s", b)
	}
}

// Each JOSE keypair gets a KeyID of its own: one that names the key, not
// its serialization's opening, which every key shares.
func TestJoseKeyIDsDiffer(t *testing.T) {
	dir := t.TempDir()
	seen := map[string]string{}
	for _, role := range []string{"agent", "signer", "combiner"} {
		priv := filepath.Join(dir, role+".jose.priv.json")
		_, id, gen, err := EnsureJoseKeypair(priv)
		if err != nil || !gen {
			t.Fatalf("%s: generated %v, %v", role, gen, err)
		}
		if other, dup := seen[id]; dup {
			t.Errorf("%s and %s have the same KeyID %s", other, role, id)
		}
		seen[id] = role
	}
}

// The --config of a printed command is one shell word, also for a path
// with a space (CodeRabbit on #445).
func TestCliForQuotesTheConfigPath(t *testing.T) {
	if got, want := cliFor("/tmp/my configs/cli.yaml"), tdnscli.ToolName+" --config '/tmp/my configs/cli.yaml'"; got != want {
		t.Errorf("cliFor = %q, want %q", got, want)
	}
	if got, want := cliFor("/etc/tdns/other.yaml"), tdnscli.ToolName+" --config /etc/tdns/other.yaml"; got != want {
		t.Errorf("cliFor = %q, want %q", got, want)
	}
}

// accessWith writes an access file with the given clients and returns its
// path.
func accessWith(t *testing.T, clients string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access.yaml")
	if err := os.WriteFile(path, []byte(clients), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tdns.LoadAccessFile(path); err != nil {
		t.Fatalf("the test's access file does not load: %v", err)
	}
	return path
}

// An entry config add kept, by another name than the role's, is started
// and enrolled by its own name; a kept entry whose daemon lists no client
// still gets the enrolment step, which an earlier run left to do
// (CodeRabbit on #445).
func TestReportNamesTheKeptEntryAndItsEnrolment(t *testing.T) {
	cli := "/etc/tdns/tdns-mpcli.yaml"
	sum := sha256.Sum256([]byte("operator"))
	pin := base64.StdEncoding.EncodeToString(sum[:])
	none := accessWith(t, "clients: []\n")
	one := accessWith(t, "clients:\n   - {name: operator, pin: "+pin+", role: read-write}\n")
	tool := tdnscli.ToolName
	for _, c := range []struct {
		name   string
		out    entryOutcome
		want   []string
		unwant []string
	}{
		{"kept, another name, not enrolled",
			entryOutcome{Target: entryTarget{Role: "signer"}, Access: none, Res: &tdnscli.AddResult{AlreadyKnown: "local-signer", Update: tool + " config update local-signer --repin"}},
			[]string{tool + " local-signer daemon start", tool + " config update local-signer --cert"},
			[]string{tool + " signer daemon start", "--repin"}},
		{"kept, enrolled",
			entryOutcome{Target: entryTarget{Role: "signer"}, Access: one, Res: &tdnscli.AddResult{AlreadyKnown: "signer", Update: tool + " config update signer --repin"}},
			[]string{tool + " signer daemon start"},
			[]string{"enrol", "--repin"}},
		{"kept, no pins",
			entryOutcome{Target: entryTarget{Role: "signer"}, Access: one, Res: &tdnscli.AddResult{AlreadyKnown: "signer", Update: tool + " config update signer --cert --daemon-config /etc/tdns/tdns-mpsigner.yaml"}},
			[]string{tool + " config update signer --cert --daemon-config /etc/tdns/tdns-mpsigner.yaml"},
			nil},
		{"new",
			entryOutcome{Target: entryTarget{Role: "signer"}, Access: none, Res: &tdnscli.AddResult{Entry: tdnscli.ApiDetails{Name: "signer"}, Update: tool + " config update signer --cert"}},
			[]string{tool + " signer daemon start", tool + " config update signer --cert"},
			nil},
	} {
		var buf bytes.Buffer
		if err := reportEntries(&buf, cli, []entryOutcome{c.out}); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		said := buf.String()
		for _, w := range c.want {
			if !strings.Contains(said, "   "+w+"\n") {
				t.Errorf("%s: no %q in:\n%s", c.name, w, said)
			}
		}
		for _, u := range c.unwant {
			if strings.Contains(said, u) {
				t.Errorf("%s: %q in:\n%s", c.name, u, said)
			}
		}
	}
}

// The access file configure writes before config add runs names the
// role's entry; when config add keeps one by another name, the file names
// that one, unless the daemon has written the file since (CodeRabbit on
// #445).
func TestAccessFileNamesTheKeptEntry(t *testing.T) {
	cli := "/etc/tdns/tdns-mpcli.yaml"
	tgt := entryTarget{Role: "signer", Config: "/etc/tdns/tdns-mpsigner.yaml"}
	path := filepath.Join(t.TempDir(), "access.yaml")
	if err := os.WriteFile(path, []byte(accessFileText(tgt, "signer", cli)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := nameInAccessFile(path, tgt, "local-signer", cli); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), " config update local-signer --cert\n") {
		t.Errorf("the access file does not name local-signer:\n%s", b)
	}
	daemons := "clients: []\n# the daemon's\n"
	if err := os.WriteFile(path, []byte(daemons), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := nameInAccessFile(path, tgt, "local-signer", cli); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != daemons {
		t.Errorf("a file the daemon wrote was changed: %q", b)
	}
}
