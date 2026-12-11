/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package configure

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// configure as an operator runs it, into a temporary tree: the interview
// with typed answers, the preview's yes, the material it makes (JOSE keys,
// certificates by openssl, the example zone) and the files it writes. What
// it wrote must load as the daemons and tdns-mpcli load it. A second run
// that takes every default must change nothing: the values configure reads
// back from the configs it wrote are the ones it asked for, the port layout,
// the signer's port 53 and its downstream secondaries among them. Without an
// auditor, configure writes no auditor config. TestRenderedConfigsLoad
// checks the templates with material of its own; this checks the command.
func TestConfigureWritesAStackTheDaemonsLoad(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("configure makes the certificates with openssl, which is not on PATH")
	}
	defaults := PortLayout{SignerDns: 8053, SignerApi: 7053, CombinerDns: 8055, CombinerApi: 7055,
		AgentDns: 8054, AgentApi: 7054, AgentSyncApi: 9054, AuditorDns: 8056, AuditorApi: 7056, AuditorSyncApi: 9056}
	for _, tc := range []struct {
		name    string
		auditor bool
		// internalIP is the answer at the internal IP prompt ("": the
		// default, 127.0.0.1), wantInternal the form configure writes.
		internalIP, wantInternal string
		// ports are the answers from the port-53 question to the port
		// layout's last yes.
		ports           []string
		want            PortLayout
		wantSecondaries []string
	}{
		{
			name:    "the default layout, no port 53",
			auditor: true,
			ports: []string{
				"", // signer on 53: the default, no
				"", // no downstream secondaries
				"", // the layout: yes
			},
			want: defaults,
		},
		{
			name:    "three roles: no auditor, so no auditor config",
			auditor: false,
			ports:   []string{"", "", ""},
			want:    defaults,
		},
		{
			name:    "ports changed, the signer on 53, two secondaries",
			auditor: true,
			ports: []string{
				"y",                            // signer on 53
				"192.0.2.7 198.51.100.53:5353", // downstream secondaries
				"n",                            // the layout: change it
				"53", "8153", "7153",           // signer DNS (53 refused), management API
				"", "", // combiner: the defaults
				"8154", "", "9154", // agent DNS, management API, sync API
				"", "", "9156", // auditor DNS, management API, sync API
				"", // signer on 53: still yes
				"", // the layout: yes
			},
			want: PortLayout{SignerDns: 8153, SignerApi: 7153, SignerPort53: true, CombinerDns: 8055, CombinerApi: 7055,
				AgentDns: 8154, AgentApi: 7054, AgentSyncApi: 9154, AuditorDns: 8056, AuditorApi: 7056, AuditorSyncApi: 9156},
			wantSecondaries: []string{"192.0.2.7:53", "198.51.100.53:5353"},
		},
		{
			// Typed in another form than net.IP prints, the internal IP
			// is written in that form, so a re-run reads the agent's
			// NOTIFY entry back as the agent, not as a secondary.
			name:         "an IPv6 internal IP in uppercase, two secondaries",
			auditor:      true,
			internalIP:   "2001:DB8::5",
			wantInternal: "2001:db8::5",
			ports: []string{
				"",                                   // signer on 53: no
				"[2001:DB8::53]:5353 2001:db8:0::54", // downstream secondaries
				"",                                   // the layout: yes
			},
			want:            defaults,
			wantSecondaries: []string{"[2001:db8::53]:5353", "[2001:db8::54]:53"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			l := testLayout(root)
			answers := []string{
				filepath.Join(root, "keys"),  // keys directory
				filepath.Join(root, "certs"), // certs directory
				"203.0.113.5",                // public IP
				tc.internalIP,                // internal IP
				"agent.alpha.example",        // configure makes it an FQDN
				"signer.alpha.example.",
				"combiner.alpha.example.",
			}
			if tc.auditor {
				answers = append(answers, "y", "auditor.alpha.example.")
			} else {
				answers = append(answers, "") // no auditor: the default
			}
			answers = append(answers,
				"ns1.alpha.example.", // the NS of the agent's identity zone
				"",                   // no NOTIFY targets for it
			)
			answers = append(answers, tc.ports...)
			answers = append(answers, "yes") // apply
			out := runConfigure(t, l, answers)
			if !strings.Contains(out, "\nDone.") {
				t.Fatalf("configure did not finish:\n%s", out)
			}
			if !strings.Contains(out, "(zone file "+l.exampleZoneFile()+",") {
				t.Errorf("the example zone line does not name %s:\n%s", l.exampleZoneFile(), out)
			}
			// The preview shows the pins of the certificates it has not
			// made yet as stand-ins; the CLI config written has the pins.
			if !strings.Contains(out, pendingPinPrefix) {
				t.Errorf("the preview shows no stand-in for a pin of a certificate not made yet:\n%s", out)
			}
			if fi, err := os.Stat(l.mpcli()); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("the CLI config: stat %v (%v), want mode 0600", fi, err)
			}
			if strings.Contains(out, "is left as it is. For network access") {
				t.Errorf("a CLI config configure wrote is reported as lacking something:\n%s", out)
			}
			internal := OrDefault(tc.wantInternal, "127.0.0.1")

			paths := []string{l.mpagent(), l.mpsigner(), l.mpcombiner(), l.mpcli()}
			if tc.auditor {
				paths = append(paths, l.mpauditor())
			} else if _, err := os.Lstat(l.mpauditor()); err == nil {
				t.Errorf("configure without an auditor wrote %s", l.mpauditor())
			}
			written := map[string]string{}
			for _, path := range paths {
				body, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("configure did not write %s: %v", path, err)
				}
				written[path] = string(body)
			}
			if strings.Contains(written[l.mpcli()], pendingPinPrefix) {
				t.Errorf("the CLI config written has a stand-in for a pin:\n%s", written[l.mpcli()])
			}
			signer, _ := loadDaemonConfig(t, l.mpsigner())
			for _, path := range paths {
				if path != l.mpcli() && path != l.mpsigner() {
					loadDaemonConfig(t, path)
				}
			}
			has53 := listensOn(t, signer, net.JoinHostPort(internal, "53"))
			if has53 != tc.want.SignerPort53 {
				t.Errorf("the signer listens on %v: port 53 %v, want %v", signer.Listeners.Addresses, has53, tc.want.SignerPort53)
			}
			_, notify := zonePeers(t, signer, exampleZone)
			wantNotify := append([]string{net.JoinHostPort(internal, strconv.Itoa(tc.want.AgentDns))}, tc.wantSecondaries...)
			if !slices.Equal(notify, wantNotify) {
				t.Errorf("the signer notifies %v, want %v", notify, wantNotify)
			}
			cv, err := readExistingCoordinated(l)
			if err != nil {
				t.Fatal(err)
			}
			wantAuditor := ""
			if tc.auditor {
				wantAuditor = "auditor.alpha.example."
			}
			if cv.Agent.Identity != "agent.alpha.example." || cv.Auditor.Identity != wantAuditor ||
				cv.Global.PublicIP != "203.0.113.5" || cv.Global.InternalIP != internal {
				t.Errorf("configure wrote %+v, not what it was told", cv)
			}
			// What a config without an auditor reads back for the auditor's
			// ports is not known (zero): the defaults then.
			if got := cv.Ports.withDefaults(); got != tc.want {
				t.Errorf("configure wrote the ports %+v, want %+v", got, tc.want)
			}
			if !slices.Equal(cv.Signer.Secondaries, tc.wantSecondaries) {
				t.Errorf("configure wrote the secondaries %v, want %v", cv.Signer.Secondaries, tc.wantSecondaries)
			}
			checkExampleZone(t, cv, l)
			checkMpcli(t, l, written, cv)

			// Every default, which are the values on disk now: nothing to
			// apply, and no key, certificate or zone file made again. The
			// layout, port 53 and the secondaries are kept.
			p := makeRolePaths(cv.Global.KeysDir, cv.Global.CertsDir)
			clientCert, clientKey := clientCertPaths(cv.Global.CertsDir)
			material := []string{p.AgentJosePriv, p.SignerJosePriv, p.CombinerJosePriv,
				p.AgentCert, p.SignerCert, p.CombinerCert, l.exampleZoneFile(), clientCert, clientKey}
			if tc.auditor {
				material = append(material, p.AuditorJosePriv, p.AuditorCert)
			}
			before := readAll(t, material)
			out = runConfigure(t, l, make([]string, 14))
			if !strings.Contains(out, "No changes to apply.") {
				t.Errorf("a second run with every default would change the configs:\n%s", out)
			}
			for _, path := range paths {
				if body, _ := os.ReadFile(path); string(body) != written[path] {
					t.Errorf("a second run with every default rewrote %s", path)
				}
			}
			for path, body := range readAll(t, material) {
				if body != before[path] {
					t.Errorf("a second run made %s again", path)
				}
			}
		})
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

// An existing tdns-mpcli.yaml is left as it is (configure never replaces
// it), and the run says what configure would have put in it that it lacks:
// each entry's role:, baseurl: and pins:, an entry it has not at all, and
// the client: block. A file that has all of it gets no notice.
func TestExistingCliConfigLeftAloneWithNotice(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("configure makes the certificates with openssl, which is not on PATH")
	}
	root := t.TempDir()
	l := testLayout(root)
	// An old file: the socket model, no auditor, no client: block.
	old := `apiservers:
   - name:         signer
     config-file:  ` + l.mpsigner() + `
   - name:         combiner
     config-file:  ` + l.mpcombiner() + `
     baseurl:      https://198.51.100.9:7055/api/v1
   - name:         agent
     config-file:  ` + l.mpagent() + `
`
	if err := os.MkdirAll(l.ConfigDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.mpcli(), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	answers := []string{
		filepath.Join(root, "keys"), filepath.Join(root, "certs"),
		"203.0.113.5", "", // public IP, internal IP
		"agent.alpha.example.", "signer.alpha.example.", "combiner.alpha.example.",
		"y", "auditor.alpha.example.",
		"ns1.alpha.example.", "",
		"", "", "", // no port 53, no secondaries, the layout
		"yes",
	}
	out := runConfigure(t, l, answers)
	if !strings.Contains(out, "\nDone.") {
		t.Fatalf("configure did not finish:\n%s", out)
	}
	if body, _ := os.ReadFile(l.mpcli()); string(body) != old {
		t.Fatalf("configure changed the existing CLI config:\n%s", body)
	}
	cv, err := readExistingCoordinated(l)
	if err != nil {
		t.Fatal(err)
	}
	p := makeRolePaths(cv.Global.KeysDir, cv.Global.CertsDir)
	clientCert, clientKey := clientCertPaths(cv.Global.CertsDir)
	_, notice, found := strings.Cut(out, l.mpcli()+" is left as it is. For network access")
	if !found {
		t.Fatalf("no notice for the CLI config left as it is:\n%s", out)
	}
	for _, want := range []string{
		"   signer:\n      role:     signer\n      baseurl:  https://203.0.113.5:7053/api/v1\n      pins:     [ '" + spkiPin(t, p.SignerCert) + "' ]",
		"      baseurl:  https://203.0.113.5:7055/api/v1   (it has https://198.51.100.9:7055/api/v1)",
		"   no entry named auditor; configure would have added it, with\n      role:     auditor",
		"      pins:     [ '" + spkiPin(t, p.AuditorCert) + "' ]",
		"   client:   (at the top level)\n      cert:     " + clientCert + "\n      key:      " + clientKey,
	} {
		if !strings.Contains(notice, want) {
			t.Errorf("the notice lacks %q:\n%s", want, notice)
		}
	}

	// The file as configure would write it lacks nothing: no notice.
	full, err := renderFinalIn(cv, l)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.mpcli(), []byte(full[l.mpcli()]), 0o600); err != nil {
		t.Fatal(err)
	}
	out = runConfigure(t, l, make([]string, 14))
	if strings.Contains(out, "is left as it is. For network access") {
		t.Errorf("a CLI config with everything is reported as lacking something:\n%s", out)
	}
}
