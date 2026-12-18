/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Bootstrap-configure library: live-server gate.
 *
 * Before overwriting a running server's config, ask it whether it runs:
 * a ping on the local admin socket its *existing* config names, the way
 * tdns-mpcli reaches it. No key and no certificate: whoever may open the
 * socket is admin, and configure writes /etc/tdns, so it runs as root. A
 * responsive server requires a typed confirmation string per role, e.g.
 * `yes, reconfigure mpagent`.
 *
 * Refusing any gate aborts the entire write. This library does
 * not support partial apply of coordinated configs.
 */
package configure

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"syscall"
	"time"

	tdns "github.com/johanix/tdns/v2"
	tdnscli "github.com/johanix/tdns/v2/cli"
)

// LiveTarget is one daemon whose config the flow may replace.
type LiveTarget struct {
	Role string // short label for messages, e.g. "mpagent"
	Path string // the daemon's config file, as it is on disk now
}

// probeTimeout bounds each ask: a daemon that hangs is reported as live
// (something took the connection) rather than holding up configure.
const probeTimeout = 2 * time.Second

// probe asks the daemon running t.Path whether it is there, and says why it
// thinks so. live is true for a daemon that answers, and for one it cannot
// tell about (a socket this user may not open): the gate then asks, which is
// the safe way to be wrong.
//
// The ask is a ping on the local admin socket the config names, carrying the
// config's path, as tdns-mpcli's requests do. When no daemon is on the socket
// (or the config serves none), a TCP connect to its apiserver addresses
// catches one that serves no socket: a build from before the socket, still
// running while configure moves the configs on.
func (t LiveTarget) probe() (live bool, why string) {
	// The role is given, so tdns does not refuse an mp daemon's config.
	info, err := tdnscli.ReadDaemonApi(t.Path, t.Role)
	if err != nil {
		return false, "" // no config there, or none with an API: nothing runs from it
	}
	if info.Socket != "" {
		c := tdns.NewClientWithOptions(t.Role, "unix://"+info.Socket,
			tdns.ClientOptions{ExpectConfigFile: info.ConfigFile})
		c.Client.Timeout = probeTimeout
		body, _ := json.Marshal(tdns.PingPost{Msg: "tdns-mpcli config mwe", Pings: 1})
		_, _, err := c.Post("/ping", body)
		var errno syscall.Errno
		var uerr *url.Error
		switch {
		case err == nil:
			return true, "answers a ping on its local admin socket"
		case errors.As(err, &errno) && (errno == syscall.EACCES || errno == syscall.EPERM):
			return true, fmt.Sprintf("cannot tell: its local admin socket %s is not\n    yours to open; run configure as root", info.Socket)
		case errors.As(err, &errno) && (errno == syscall.ENOENT || errno == syscall.ECONNREFUSED || errno == syscall.ENOTSOCK):
			// No daemon on the socket; try its TCP addresses below.
		case errors.As(err, &uerr):
			return true, fmt.Sprintf("its local admin socket took the connection but\n    did not answer the ping (%v)", err)
		default:
			// A reply, if not to a ping: something is there.
			return true, fmt.Sprintf("answers on its local admin socket (%v)", err)
		}
	}
	for _, a := range info.Addresses {
		if addr := dialable(a); addr != "" {
			if conn, err := net.DialTimeout("tcp", addr, probeTimeout); err == nil {
				conn.Close()
				return true, fmt.Sprintf("its API address %s answers, though nothing\n    answers on a local admin socket (a build from before the socket?)", a)
			}
		}
	}
	return false, ""
}

// dialable is an apiserver address as a client on this host dials it: a
// wildcard listener by its loopback address. "" for one that is not
// host:port.
func dialable(a string) string {
	host, port, err := net.SplitHostPort(a)
	if err != nil {
		return ""
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return net.JoinHostPort(host, port)
}

// gateLiveServers probes each target whose config is about to
// change and, for every live one, requires a typed confirmation.
// Returns nil iff the gate clears. A non-nil error means the user
// refused or input was interrupted — abort the write.
func gateLiveServers(
	w io.Writer,
	in *bufio.Reader,
	targets []LiveTarget,
	changes []FileChange,
) error {
	changing := make(map[string]bool, len(changes))
	for _, c := range changes {
		if c.Changed() {
			changing[c.Path] = true
		}
	}

	fmt.Fprintln(w, "\nProbing live servers…")
	var live []LiveTarget
	for _, t := range targets {
		if !changing[t.Path] {
			continue
		}
		if ok, why := t.probe(); ok {
			fmt.Fprintf(w, "  %s: LIVE (%s)\n", t.Role, why)
			live = append(live, t)
		} else {
			fmt.Fprintf(w, "  %s: quiet\n", t.Role)
		}
	}
	if len(live) == 0 {
		return nil
	}

	fmt.Fprintln(w, "\nOne or more target servers are currently running.")
	fmt.Fprintln(w, "Rewriting their configs will not affect the running")
	fmt.Fprintln(w, "daemon until it is restarted, but a changed identity")
	fmt.Fprintln(w, "or address can surprise operators who restart later.")
	fmt.Fprintln(w, "Confirm each live server explicitly.")

	for _, t := range live {
		want := "yes, reconfigure " + t.Role
		fmt.Fprintf(w, "\n  type exactly '%s' to proceed: ", want)
		line, err := in.ReadString('\n')
		if err != nil && line == "" {
			return fmt.Errorf("aborted: input closed during live-server gate")
		}
		if strings.TrimRight(line, "\r\n") != want {
			return fmt.Errorf("aborted: confirmation string mismatch for %s", t.Role)
		}
	}
	return nil
}
