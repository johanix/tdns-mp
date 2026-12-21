/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * Which daemon the client subtree reaches: the tree's own, never a tdns
 * daemon's. With no entry it reaches none, unless --daemon-config names
 * one.
 */
package main

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"

	mpcli "github.com/johanix/tdns-mp/v2/cli"
	tdns "github.com/johanix/tdns/v2"
	cli "github.com/johanix/tdns/v2/cli"
)

// Every daemon tree, canonical and instance alike, has the client subtree
// that client init's advice names (<tool> <daemon> client add ...).
func TestEveryDaemonTreeHasAClientSubtree(t *testing.T) {
	trees := map[string]*cobra.Command{}
	for _, role := range []string{"signer", "combiner", "agent", "auditor"} {
		trees[role] = findRootChild(role)
	}
	trees["p2-signer"] = mpcli.NewSignerTree("p2-signer", "p2-signer")
	trees["p2-agent"] = mpcli.NewAgentTree("p2-agent", "p2-agent")
	for name, tree := range trees {
		if tree == nil {
			t.Fatalf("no %s tree", name)
		}
		c, _, err := tree.Find([]string{"client"})
		if err != nil || c == tree {
			t.Errorf("%s: no client subtree", name)
			continue
		}
		var leaves []string
		for _, sub := range c.Commands() {
			leaves = append(leaves, sub.Name())
		}
		slices.Sort(leaves)
		if want := []string{"add", "disable", "enable", "list", "set-role"}; !slices.Equal(leaves, want) {
			t.Errorf("%s client: %v, want %v", name, leaves, want)
		}
	}
}

// signer report, which reaches no daemon's API, is tdns's, on the
// canonical signer. No signer tree has an auth subtree, and tdns's AuthCmd,
// aimed at a tdns-auth, is mounted nowhere: signer auth is dropped, as it
// only repeated signer ping, daemon and zone.
func TestSignerHasReportAndNoAuth(t *testing.T) {
	for _, tree := range []*cobra.Command{findRootChild("signer"), mpcli.NewSignerTree("p2-signer", "p2-signer")} {
		if findChild(tree, "auth") != nil {
			t.Errorf("%s has an auth subtree", tree.Name())
		}
	}
	report, _, err := findRootChild("signer").Find([]string{"report"})
	if err != nil || report != cli.ReportCmd {
		t.Errorf("signer report is not tdns's report (%v)", err)
	}
	if cli.AuthCmd.HasParent() {
		t.Errorf("tdns's AuthCmd is mounted at %s", cli.AuthCmd.Parent().CommandPath())
	}
}

// fakeDaemon is an mp daemon's local admin socket: it answers the identity
// probe, ping, /access, and the status and stop commands (running, and
// winding down), and records each request with the config file it named
// (tdns.ExpectConfigFileHeader).
type fakeDaemon struct {
	cfg  string
	mu   sync.Mutex
	seen []string // "path config"
}

func newFakeDaemon(t *testing.T, dir, file, service string) *fakeDaemon {
	t.Helper()
	d := &fakeDaemon{cfg: filepath.Join(dir, file)}
	sock := d.cfg + ".sock"
	body := "service:\n   name: " + service + "\napiserver:\n   socket: " + sock + "\n"
	if err := os.WriteFile(d.cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(d.serve)}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return d
}

func (d *fakeDaemon) serve(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	d.seen = append(d.seen, r.URL.Path+" "+r.Header.Get(tdns.ExpectConfigFileHeader))
	d.mu.Unlock()
	var resp any
	switch r.URL.Path {
	case "/api/v1/config":
		resp = tdns.ConfigResponse{ConfigFile: d.cfg}
	case "/api/v1/ping":
		resp = tdns.PingResponse{Time: time.Now(), BootTime: time.Now(), Msg: "pong"}
	case "/api/v1/access":
		resp = tdns.AccessResponse{File: d.cfg + "-access.yaml", ConfigFile: d.cfg}
	case "/api/v1/command":
		var cp tdns.CommandPost
		json.NewDecoder(r.Body).Decode(&cp)
		status := "ok"
		if cp.Command == "stop" {
			status = "stopping"
		}
		resp = tdns.CommandResponse{Status: status}
	default:
		http.NotFound(w, r)
		return
	}
	json.NewEncoder(w).Encode(resp)
}

// got says whether the daemon answered a request for path that named its
// own config, and reset forgets what it saw.
func (d *fakeDaemon) got(path string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Contains(d.seen, path+" "+d.cfg)
}

func (d *fakeDaemon) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.seen = nil
}

// take returns the requests since the last take or reset, and forgets them.
func (d *fakeDaemon) take() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.seen
	d.seen = nil
	return s
}

// The client subtree of each tree reaches that tree's daemon: the one its
// entry's config-file: names, over that daemon's socket, every request
// naming that config. An instance's reaches its own, not the canonical
// daemon's.
//
// It wires instances and builds tdns's client table, so it runs in a child
// process.
func TestClientReachesItsTreesOwnDaemon(t *testing.T) {
	if !inChildProcess(t) {
		return
	}
	dir, err := os.MkdirTemp("/tmp", "mpcli") // short: a socket path has a limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	daemons := map[string]*fakeDaemon{
		"signer":    newFakeDaemon(t, dir, "tdns-mpsigner.yaml", "TDNS-MPSIGNER"),
		"p2-signer": newFakeDaemon(t, dir, "p2-mpsigner.yaml", "TDNS-MPSIGNER"),
		"agent":     newFakeDaemon(t, dir, "tdns-mpagent.yaml", "TDNS-MPAGENT"),
	}
	cfg := filepath.Join(dir, "tdns-mpcli.yaml")
	body := "apiservers:\n" +
		"   - name: signer\n     config-file: " + daemons["signer"].cfg + "\n" +
		"   - name: p2-signer\n     role: signer\n     config-file: " + daemons["p2-signer"].cfg + "\n" +
		"   - name: agent\n     config-file: " + daemons["agent"].cfg + "\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := mpcli.WireInstances(rootCmd, cfg); len(w) != 0 {
		t.Fatalf("wiring warnings: %q", w)
	}

	for _, tc := range []struct {
		daemon string
		args   []string
		path   string
	}{
		{"signer", []string{"signer", "client", "list"}, "/api/v1/access"},
		{"p2-signer", []string{"p2-signer", "client", "list"}, "/api/v1/access"},
		{"agent", []string{"agent", "client", "list"}, "/api/v1/access"},
	} {
		for _, d := range daemons {
			d.reset()
		}
		rootCmd.SetArgs(append([]string{"--config", cfg}, tc.args...))
		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		for name, d := range daemons {
			if got := d.got(tc.path); got != (name == tc.daemon) {
				t.Errorf("%v: %s answered %s: %v, want %v (saw %q)", tc.args, name, tc.path, got, name == tc.daemon, d.seen)
			}
		}
	}
}

// With no entry for its role, and no --daemon-config, every client command
// refuses as ping does: GetApiClient's refusal, the missing entry and the
// config add that makes it. It exits 1, and no daemon is asked, not even
// the one on the socket of the role's default config (the record's). No
// entry, no communication (Johan, 2026-12-07). Without tdns's refusal, the
// record's daemon would answer. --daemon-config names the daemon outright:
// given the record's config, client list reaches that daemon.
//
// The commands exit, so each runs in a child process (TestLifecycleChild in
// lifecycle_test.go), with every daemon record pointing into a temporary
// directory.
func TestClientWithNoEntryRefuses(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "mpcli") // short: a socket path has a limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	// The signer record's daemon, after TestLifecycleChild.
	signer := newFakeDaemon(t, dir, "tdns-mpsigner.yaml", "TDNS-MPSIGNER")
	if err := os.WriteFile(filepath.Join(dir, "tdns-mpcli.yaml"), []byte("apiservers: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := []string{"has no entry", `named "signer"`, "Fix:\n   " + mpcli.ToolName + " config add <daemon-config.yaml>\n"}
	asked := func(what string) {
		t.Helper()
		if seen := signer.take(); len(seen) > 0 {
			t.Errorf("%s asked the record's daemon: %q", what, seen)
		}
	}

	ping := runLifecycle(t, dir, "", "signer", "ping")
	refused(t, "signer ping", ping, want...)
	asked("signer ping")
	pin := "VVebVXiW0M4XZMR/7WRPmzX1i61iBnSvI/NW2A7QxQM="
	for _, args := range [][]string{
		{"list"},
		{"add", "anna", "--pin", pin, "--role", "read-write"},
		{"disable", "anna"},
		{"enable", "anna"},
		{"set-role", "anna", "read-only"},
	} {
		args = append([]string{"signer", "client"}, args...)
		what := strings.Join(args, " ")
		r := runLifecycle(t, dir, "", args...)
		refused(t, what, r, want...)
		if r.stderr != ping.stderr {
			t.Errorf("%s:\n%s\nwant ping's refusal:\n%s", what, r.stderr, ping.stderr)
		}
		asked(what)
		t.Logf("%s (exit %d):\n%s", what, r.code, r.stderr)
	}

	r := runLifecycle(t, dir, "", "signer", "client", "list", "--daemon-config", signer.cfg)
	if r.code != 0 || !strings.Contains(r.stdout, "Access file: "+signer.cfg+"-access.yaml") {
		t.Errorf("client list --daemon-config %s: exit %d, stdout %q, stderr %q", signer.cfg, r.code, r.stdout, r.stderr)
	}
	if !signer.got("/api/v1/access") {
		t.Errorf("--daemon-config: the record's daemon was not asked (saw %q)", signer.seen)
	}
}
