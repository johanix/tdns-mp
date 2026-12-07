package configure

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	tdns "github.com/johanix/tdns/v2"
)

// shortDir is a temporary directory with a short path: a socket path has a
// limit.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "mpcfg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func writeConfig(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The live-server gate asks each daemon over the local admin socket its
// config names, as tdns-mpcli reaches it: no key, no certificate, and the
// request names the config, so that a daemon running another refuses it.
// A daemon that serves no socket (a build from before it) is caught by its
// TCP address answering. Nothing there, or no config, is quiet.
func TestLiveProbeAsksOverTheSocket(t *testing.T) {
	dir := shortDir(t)
	saved := tdns.DefaultApiSocketDir
	t.Cleanup(func() { tdns.DefaultApiSocketDir = saved })
	tdns.DefaultApiSocketDir = dir

	cfg := filepath.Join(dir, "tdns-mpagent.yaml")
	target := LiveTarget{Role: "mpagent", Path: cfg}

	if live, why := target.probe(); live {
		t.Errorf("no config: live (%s), want quiet", why)
	}

	// The default socket, named after the config (no socket: line), and a
	// TCP address where nothing listens.
	writeConfig(t, cfg, "apiserver:\n   addresses: [ '127.0.0.1:1' ]\n")
	sock := tdns.ApiSocketPath("", cfg)
	if filepath.Dir(sock) != dir {
		t.Fatalf("default socket %s is not in %s", sock, dir)
	}
	if live, why := target.probe(); live {
		t.Errorf("nothing on the socket: live (%s), want quiet", why)
	}

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var named []string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/ping", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		named = append(named, r.Header.Get(tdns.ExpectConfigFileHeader))
		mu.Unlock()
		json.NewEncoder(w).Encode(tdns.PingResponse{Msg: "pong"})
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	if live, why := target.probe(); !live || !strings.Contains(why, "local admin socket") {
		t.Errorf("daemon on the socket: live=%v (%s), want live, by its socket", live, why)
	}
	mu.Lock()
	if len(named) != 1 || named[0] != cfg {
		t.Errorf("the ping named the config %q, want [%s]", named, cfg)
	}
	mu.Unlock()

	// No socket served (socket: none), but the TCP address answers.
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close() })
	writeConfig(t, cfg, "apiserver:\n   socket: none\n   addresses: [ '"+tcp.Addr().String()+"' ]\n")
	if live, why := target.probe(); !live || !strings.Contains(why, tcp.Addr().String()) {
		t.Errorf("TCP address answering: live=%v (%s), want live, by its address", live, why)
	}
}

// A socket this user may not open says nothing about the daemon, so the gate
// treats it as live and asks: the safe way to be wrong.
func TestLiveProbeCannotTellIsLive(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens any socket")
	}
	dir := shortDir(t)
	cfg := filepath.Join(dir, "tdns-mpsigner.yaml")
	sock := filepath.Join(dir, "s.sock")
	writeConfig(t, cfg, "apiserver:\n   socket: "+sock+"\n")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if err := os.Chmod(sock, 0); err != nil {
		t.Fatal(err)
	}
	live, why := LiveTarget{Role: "mpsigner", Path: cfg}.probe()
	if !live || !strings.Contains(why, "cannot tell") {
		t.Errorf("socket not ours to open: live=%v (%s), want live, cannot tell", live, why)
	}
}

// A live daemon whose config would change needs its typed confirmation; one
// whose config does not change is not asked about.
func TestGateAsksForEachLiveDaemon(t *testing.T) {
	dir := shortDir(t)
	cfg := filepath.Join(dir, "a.yaml")
	sock := filepath.Join(dir, "a.sock")
	writeConfig(t, cfg, "apiserver:\n   socket: "+sock+"\n")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(tdns.PingResponse{Msg: "pong"})
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	targets := []LiveTarget{{Role: "mpagent", Path: cfg}}
	changed := []FileChange{{Path: cfg, OldTxt: "a", NewTxt: "b"}}
	var out strings.Builder

	if err := gateLiveServers(&out, bufio.NewReader(strings.NewReader("yes, reconfigure mpagent\n")), targets, changed); err != nil {
		t.Errorf("confirmed: %v", err)
	}
	if err := gateLiveServers(&out, bufio.NewReader(strings.NewReader("yes\n")), targets, changed); err == nil {
		t.Error("wrong confirmation: the gate cleared")
	}
	unchanged := []FileChange{{Path: cfg, OldTxt: "a", NewTxt: "a"}}
	if err := gateLiveServers(&out, bufio.NewReader(strings.NewReader("")), targets, unchanged); err != nil {
		t.Errorf("unchanged config: %v", err)
	}
}
