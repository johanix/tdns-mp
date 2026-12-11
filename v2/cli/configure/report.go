/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * mpcli configure subpackage: the report at the end of a run.
 *
 * configure never replaces tdns-mpcli.yaml once it is there. When the file
 * lacks what configure would have put in it for network access (an entry's
 * role:, baseurl: and pins:, the client: block), the report lists it, so the
 * operator can add it by hand.
 */
package configure

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	tdnscli "github.com/johanix/tdns/v2/cli"
)

// cliEntry is what configure puts in one apiservers entry for network
// access. Pin is "" when the daemon's certificate is not there (pinNote
// then says so).
type cliEntry struct {
	Name, BaseURL, Pin, PinNote string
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
		pin, err := certFilePin(e.cert)
		if err != nil {
			ce.PinNote = fmt.Sprintf("(no pin: %v)", err)
		} else {
			ce.Pin = pin
		}
		out = append(out, ce)
	}
	return out
}

// reportNetworkAccess is the report at the end of a run: what the CLI
// config lacks for network access.
func reportNetworkAccess(cv CoordinatedValues, l fsLayout, w io.Writer) error {
	reportCliConfig(cv, l, w)
	return nil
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
	var have struct {
		Apiservers []tdnscli.ApiDetails  `yaml:"apiservers"`
		Client     tdnscli.CliClientConf `yaml:"client"`
	}
	var lines []string
	if err := yaml.Unmarshal([]byte(body), &have); err != nil {
		lines = append(lines, fmt.Sprintf("   (it does not read as YAML: %v)", err))
	}
	for _, want := range cliEntries(cv, l) {
		i := slices.IndexFunc(have.Apiservers, func(e tdnscli.ApiDetails) bool { return e.Name == want.Name })
		if i < 0 {
			lines = append(lines, fmt.Sprintf("   no entry named %s; configure would have added it, with", want.Name))
			lines = append(lines, entryLines(want, tdnscli.ApiDetails{}, true)...)
			continue
		}
		if more := entryLines(want, have.Apiservers[i], false); len(more) > 0 {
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

// entryLines are the lines of want that have lacks: role:, baseurl: (or
// another one), pins: without want's pin. All of them when all is set.
func entryLines(want cliEntry, have tdnscli.ApiDetails, all bool) []string {
	var out []string
	if all || have.Role == "" {
		out = append(out, "      role:     "+want.Name)
	}
	if all || have.BaseURL != want.BaseURL {
		out = append(out, "      baseurl:  "+want.BaseURL+differs(have.BaseURL, want.BaseURL))
	}
	switch {
	case want.Pin == "":
		out = append(out, "      pins:     "+want.PinNote)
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
