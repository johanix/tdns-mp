/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * mpcli configure subpackage: the report at the end of a run.
 *
 * configure never replaces tdns-mpcli.yaml once it is there. When the file
 * lacks what configure would have put in it for network access (an entry's
 * role:, baseurl: and pins:, the client: block), the report lists it, so the
 * operator can add it by hand. Likewise an access file that lacks the client
 * certificate's pin. Where network access is set up but off, the report
 * says how to switch it on.
 */
package configure

import (
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"

	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"

	tdns "github.com/johanix/tdns/v2"
	tdnscli "github.com/johanix/tdns/v2/cli"
)

// cliEntry is what configure puts in one apiservers entry for network
// access. Pin is "" when the daemon's certificate cannot be read (PinErr
// then says why).
type cliEntry struct {
	Name, BaseURL, Pin string
	PinErr             error
}

// cliEntries are the CLI config's entries for cv: each daemon's, the
// auditor's only with an auditor.
func cliEntries(cv CoordinatedValues, l fsLayout) []cliEntry {
	ctx := makeRenderCtx(cv, l)
	entries := []struct{ name, url, cert string }{
		{"signer", ctx.SignerBaseURL, ctx.Paths.SignerCert},
		{"combiner", ctx.CombinerBaseURL, ctx.Paths.CombinerCert},
		{"agent", ctx.AgentBaseURL, ctx.Paths.AgentCert},
	}
	if cv.Auditor.Identity != "" {
		entries = append(entries, struct{ name, url, cert string }{"auditor", ctx.AuditorBaseURL, ctx.Paths.AuditorCert})
	}
	var out []cliEntry
	for _, e := range entries {
		ce := cliEntry{Name: e.name, BaseURL: e.url}
		ce.Pin, ce.PinErr = certFilePin(e.cert)
		out = append(out, ce)
	}
	return out
}

// reportNetworkAccess is the report at the end of a run: what the CLI
// config lacks for network access, how each access file stands, and how
// to switch network access on.
func reportNetworkAccess(cv CoordinatedValues, l fsLayout, w io.Writer) error {
	reportCliConfig(cv, l, w)
	reportAccessFiles(cv, l, w)
	return nil
}

// reportAccessFiles says how each daemon's access file stands with the
// client certificate, and how to switch network access on where it is off:
// uncomment the client, reload, ping over TCP. An access file left as it is
// that lacks the client's pin gets what to add.
func reportAccessFiles(cv CoordinatedValues, l fsLayout, w io.Writer) {
	clientCert, _ := clientCertPaths(cv.Global.CertsDir)
	pin, err := certFilePin(clientCert)
	if err != nil {
		fmt.Fprintf(w, "\nNo client certificate (%v),\nso no network access to the management APIs.\n", err)
		return
	}
	daemons := []struct{ name, cfg string }{
		{"signer", l.mpsigner()}, {"combiner", l.mpcombiner()}, {"agent", l.mpagent()},
	}
	if cv.Auditor.Identity != "" {
		daemons = append(daemons, struct{ name, cfg string }{"auditor", l.mpauditor()})
	}
	var off, on []string
	for _, d := range daemons {
		path := l.accessFile(d.cfg)
		state, err := readAccessState(path, pin)
		if state != accessAbsent && state != accessUnreadable {
			// The daemon refuses a file others may write, whatever it holds.
			if merr := tdns.CheckAccessFileMode(path); merr != nil {
				fmt.Fprintf(w, "\n%s: %s refuses it:\n%v\n", path, d.name, merr)
				continue
			}
		}
		switch state {
		case accessOn:
			on = append(on, d.name)
		case accessCommented:
			off = append(off, fmt.Sprintf("     %-9s %s", d.name, path))
		case accessDisabled:
			fmt.Fprintf(w, "\n%s has the client with the pin of\n%s, disabled: to switch it on,\n   tdns-mpcli %s client enable <its name>\n",
				path, clientCert, d.name)
		case accessLacking:
			// A file without a clients: line (an empty one) gets the
			// block, one with a block list (or none yet) the entry to add
			// under it, and one with clients: ~ or [ ] what to write
			// instead: an entry added under that line does not load.
			var add string
			switch clientsKeyForm(path) {
			case clientsAbsent:
				add = "add the clients: block:\nclients:"
			case clientsBlock:
				add = "add under clients:, at the indentation of any\nentries there:"
			default:
				add = "write its clients: as a block list (keeping any\nentries it has), with:\nclients:"
			}
			fmt.Fprintf(w, "\n%s is left as it is, and has\nno client with the pin of %s.\nFor network access, %s\n   - name: %s\n     pin: %s\n     role: %s\nthen run tdns-mpcli %s config reload, and check with\n   tdns-mpcli --tcp %s ping\n",
				path, clientCert, add, accessClientName, pin, accessClientRole, d.name, d.name)
		case accessUnreadable:
			fmt.Fprintf(w, "\n%s does not load: %v\n", path, err)
		case accessAbsent:
			fmt.Fprintf(w, "\n%s is not there: %s takes no client over TCP.\n", path, d.name)
		}
	}
	if len(on) > 0 {
		fmt.Fprintf(w, "\nNetwork access is on for: %s.\n", strings.Join(on, ", "))
	}
	if len(off) > 0 {
		fmt.Fprintf(w, "\nNetwork access to the management APIs is set up, and switched\noff. To switch it on, for each daemon:\n"+
			"  1. uncomment the client in its access file\n"+
			"  2. tdns-mpcli <name> config reload   (or restart the daemon)\n"+
			"  3. tdns-mpcli --tcp <name> ping\n"+
			"     <name>    access file\n%s\n", strings.Join(off, "\n"))
	}
	if len(off) == 0 && len(on) == 0 {
		return
	}
	internal := canonicalIP(cv.Global.InternalIP)
	public := canonicalIP(cv.Global.PublicIP)
	if public == internal {
		return
	}
	// baseurl: names the API's listen address. The interview takes no
	// unspecified internal IP (internalIP).
	fmt.Fprintf(w, "\nThe management APIs listen on %s, which the CLI entries'\nbaseurl: names: as root on this host tdns-mpcli uses the local\nadmin socket, and --tcp reaches the APIs at %s.\n", internal, internal)
	switch ip := net.ParseIP(internal); {
	case ip != nil && ip.IsLoopback():
		fmt.Fprintf(w, "tdns-mpcli on another host cannot reach them at %s. For\nthat, re-run configure with an internal IP that %s\nreaches.\n", public, public)
	default:
		fmt.Fprintf(w, "tdns-mpcli on another host uses the public IP %s, on\nthe same ports, once it reaches %s: behind a NAT, forward\neach API port to it. On a host that has %s itself,\nre-run configure with it as the internal IP: configure renders\nthe daemons' configs anew on every run, so an address added to\napiserver.addresses by hand is gone after the next run.\n", public, internal, public)
	}
}

// clientsForm is the form of an access file's top-level clients: key.
type clientsForm int

const (
	clientsAbsent clientsForm = iota // no clients: key
	clientsBlock                     // a block list, or no value yet ("clients:")
	clientsOther                     // a flow list or an explicit null: [ ], ~, null
)

// clientsKeyForm is the form of the clients: key of the access file at
// path, which loads. Under "clients:" with a block list or with no value,
// an entry can be added; under "clients: [ ]" or "clients: ~" it cannot.
func clientsKeyForm(path string) clientsForm {
	data, err := os.ReadFile(path)
	if err != nil {
		return clientsAbsent
	}
	var doc yaml.Node
	if yaml.Unmarshal(data, &doc) != nil || len(doc.Content) == 0 {
		return clientsAbsent
	}
	m := doc.Content[0]
	if m.Kind != yaml.MappingNode {
		return clientsAbsent
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != "clients" {
			continue
		}
		v := m.Content[i+1]
		switch {
		case v.Kind == yaml.SequenceNode && v.Style&yaml.FlowStyle == 0:
			return clientsBlock
		case v.Kind == yaml.ScalarNode && v.Tag == "!!null" && v.Value == "":
			return clientsBlock
		}
		return clientsOther
	}
	return clientsAbsent
}

// readCliConf reads body, a tdns-mpcli.yaml, as tdns-mpcli reads it: with
// viper, whose keys are case-insensitive.
func readCliConf(body string) (tdnscli.CliConf, error) {
	var have tdnscli.CliConf
	v := viper.New()
	v.SetConfigType("yaml")
	err := v.ReadConfig(strings.NewReader(body))
	if err == nil {
		err = v.Unmarshal(&have)
	}
	return have, err
}

// cliHasEntry says whether the CLI config at path is there, reads, and
// has an entry named name.
func cliHasEntry(path, name string) bool {
	body, err := ReadFileIfExists(path)
	if err != nil || body == "" {
		return false
	}
	have, err := readCliConf(body)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(have.ApiServers, func(e tdnscli.ApiDetails) bool { return e.Name == name })
}

// reportCliConfig says what tdns-mpcli.yaml, which configure leaves as it
// is once it is there, lacks of what configure would have put in it: each
// entry's role:, baseurl: and pins:, and the client: block. Nothing when
// it lacks nothing, as a file configure wrote does not.
func reportCliConfig(cv CoordinatedValues, l fsLayout, w io.Writer) {
	body, err := ReadFileIfExists(l.mpcli())
	if err != nil || body == "" {
		return
	}
	var lines []string
	have, err := readCliConf(body)
	if err != nil {
		lines = append(lines, fmt.Sprintf("   (it does not read as YAML: %v)", err))
	}
	for _, want := range cliEntries(cv, l) {
		i := slices.IndexFunc(have.ApiServers, func(e tdnscli.ApiDetails) bool { return e.Name == want.Name })
		if i < 0 {
			lines = append(lines, fmt.Sprintf("   no entry named %s; configure would have added it, with", want.Name))
			lines = append(lines, entryLines(want, tdnscli.ApiDetails{}, true)...)
			continue
		}
		if more := entryLines(want, have.ApiServers[i], false); len(more) > 0 {
			lines = append(lines, "   "+want.Name+":")
			lines = append(lines, more...)
		}
	}
	cert, key := clientCertPaths(cv.Global.CertsDir)
	if have.Client.Cert != cert || have.Client.Key != key {
		lines = append(lines, "   client:   (at the top level)")
		lines = append(lines, "      cert:     "+cert+differs(have.Client.Cert, cert))
		lines = append(lines, "      key:      "+key+differs(have.Client.Key, key))
	}
	if len(lines) == 0 {
		return
	}
	fmt.Fprintf(w, "\n%s is left as it is. For network access,\nconfigure would have given it what it lacks:\n%s\n",
		l.mpcli(), strings.Join(lines, "\n"))
}

// entryLines are the lines of want that have lacks: role: (or another
// one), baseurl: (or another one), pins: without want's pin. All of them
// when all is set.
func entryLines(want cliEntry, have tdnscli.ApiDetails, all bool) []string {
	var out []string
	// Exact, as tdns looks the role up (roleToClientKey[e.Role]).
	if all || have.Role != want.Name {
		out = append(out, "      role:     "+want.Name+differs(have.Role, want.Name))
	}
	if all || have.BaseURL != want.BaseURL {
		out = append(out, "      baseurl:  "+want.BaseURL+differs(have.BaseURL, want.BaseURL))
	}
	switch {
	case want.Pin == "" && len(have.Pins) > 0:
		// It has pins, which may well be right: nothing to add, only that
		// they could not be checked.
		out = append(out, "      pins:     "+strings.Join(have.Pins, ", ")+
			fmt.Sprintf("   (not compared: the certificate could not be read: %v)", want.PinErr))
	case want.Pin == "":
		out = append(out, fmt.Sprintf("      pins:     (no pin: %v)", want.PinErr))
	case all || !slices.Contains(have.Pins, want.Pin):
		line := "      pins:     [ '" + want.Pin + "' ]"
		if len(have.Pins) > 0 {
			line += "   (it has " + strings.Join(have.Pins, ", ") + ")"
		}
		out = append(out, line)
	}
	return out
}

// differs is "   (it has <have>)" when have is set and is not want.
func differs(have, want string) string {
	if have == "" || have == want {
		return ""
	}
	return "   (it has " + have + ")"
}
