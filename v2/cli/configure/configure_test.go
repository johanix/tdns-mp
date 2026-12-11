/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package configure

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// configure as an operator runs it, into a temporary tree: the interview
// with typed answers, the preview's yes, the material it makes (JOSE keys,
// certificates by openssl, the example zone) and the files it writes. What
// it wrote must load as the daemons and tdns-mpcli load it. A second run
// that takes every default must change nothing: the values configure reads
// back from the configs it wrote are the ones it asked for. TestRenderedConfigsLoad
// checks the templates with material of its own; this checks the command.
func TestConfigureWritesAStackTheDaemonsLoad(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("configure makes the certificates with openssl, which is not on PATH")
	}
	root := t.TempDir()
	l := testLayout(root)
	answers := []string{
		filepath.Join(root, "keys"),  // keys directory
		filepath.Join(root, "certs"), // certs directory
		"203.0.113.5",                // public IP
		"",                           // internal IP: the default, 127.0.0.1
		"agent.alpha.example",        // configure makes it an FQDN
		"signer.alpha.example.",
		"combiner.alpha.example.",
		"y", // an auditor too
		"auditor.alpha.example.",
		"ns1.alpha.example.", // the NS of the agent's identity zone
		"",                   // no NOTIFY targets for it
		"",                   // the port layout
		"yes",                // apply
	}
	out := runConfigure(t, l, answers)
	if !strings.Contains(out, "\nDone.") {
		t.Fatalf("configure did not finish:\n%s", out)
	}

	written := map[string]string{}
	for _, path := range l.configPaths() {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("configure did not write %s: %v", path, err)
		}
		written[path] = string(body)
	}
	for _, path := range []string{l.mpagent(), l.mpsigner(), l.mpcombiner(), l.mpauditor()} {
		loadDaemonConfig(t, path)
	}
	cv, err := readExistingCoordinated(l)
	if err != nil {
		t.Fatal(err)
	}
	if cv.Agent.Identity != "agent.alpha.example." || cv.Auditor.Identity != "auditor.alpha.example." ||
		cv.Global.PublicIP != "203.0.113.5" || cv.Global.InternalIP != "127.0.0.1" {
		t.Errorf("configure wrote %+v, not what it was told", cv)
	}
	checkExampleZone(t, cv, l)
	checkMpcli(t, l, written, cv)

	// Every default, which are the values on disk now: nothing to apply,
	// and no key, certificate or zone file made again.
	p := makeRolePaths(cv.Global.KeysDir, cv.Global.CertsDir)
	material := []string{p.AgentJosePriv, p.SignerJosePriv, p.CombinerJosePriv, p.AuditorJosePriv,
		p.AgentCert, p.SignerCert, p.CombinerCert, p.AuditorCert, l.exampleZoneFile()}
	before := readAll(t, material)
	out = runConfigure(t, l, make([]string, 12))
	if !strings.Contains(out, "No changes to apply.") {
		t.Errorf("a second run with every default would change the configs:\n%s", out)
	}
	for _, path := range l.configPaths() {
		if body, _ := os.ReadFile(path); string(body) != written[path] {
			t.Errorf("a second run with every default rewrote %s", path)
		}
	}
	for path, body := range readAll(t, material) {
		if body != before[path] {
			t.Errorf("a second run made %s again", path)
		}
	}
}

// runConfigure runs the configure flow over layout l with answers typed at
// its prompts, one per line, and returns what it said.
func runConfigure(t *testing.T, l fsLayout, answers []string) string {
	t.Helper()
	var out strings.Builder
	in := bufio.NewReader(strings.NewReader(strings.Join(answers, "\n") + "\n"))
	if err := run(configureSpec(l), &out, in); err != nil {
		t.Fatalf("configure: %v\n%s", err, out.String())
	}
	return out.String()
}

func readAll(t *testing.T, paths []string) map[string]string {
	t.Helper()
	out := make(map[string]string, len(paths))
	for _, path := range paths {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		out[path] = string(body)
	}
	return out
}
