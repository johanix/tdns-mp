/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package configure

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	tdns "github.com/johanix/tdns/v2"
	tdnscli "github.com/johanix/tdns/v2/cli"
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
			access := map[string]string{ // access file -> tdns-mpcli's name of its daemon
				l.accessFile(l.mpagent()): "agent", l.accessFile(l.mpsigner()): "signer",
				l.accessFile(l.mpcombiner()): "combiner",
			}
			if tc.auditor {
				paths = append(paths, l.mpauditor())
				access[l.accessFile(l.mpauditor())] = "auditor"
			} else {
				for _, path := range []string{l.mpauditor(), l.accessFile(l.mpauditor())} {
					if _, err := os.Lstat(path); err == nil {
						t.Errorf("configure without an auditor wrote %s", path)
					}
				}
			}
			for path := range access {
				paths = append(paths, path)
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
				if _, isAccess := access[path]; !isAccess && path != l.mpcli() && path != l.mpsigner() {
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
			clientCert, clientKey := clientCertPaths(cv.Global.CertsDir)
			for path, name := range access {
				checkAccessFile(t, path, spkiPin(t, clientCert))
				// The report says how to switch it on.
				if !strings.Contains(out, fmt.Sprintf("     %-9s %s\n", name, path)) {
					t.Errorf("the report does not name %s's access file %s:\n%s", name, path, out)
				}
			}
			for _, want := range []string{"1. uncomment the client in its access file",
				"2. tdns-mpcli <name> config reload", "3. tdns-mpcli --tcp <name> ping",
				// baseurl: is the API's listen address: root on this host
				// keeps the socket, and --tcp reaches the API there.
				"The management APIs listen on " + internal + ", which the CLI entries'\nbaseurl: names: as root on this host tdns-mpcli uses the local\nadmin socket, and --tcp reaches the APIs at " + internal + ".\n"} {
				if !strings.Contains(out, want) {
					t.Errorf("the report lacks %q:\n%s", want, out)
				}
			}

			// Every default, which are the values on disk now: nothing to
			// apply, and no key, certificate or zone file made again. The
			// layout, port 53 and the secondaries are kept.
			p := makeRolePaths(cv.Global.KeysDir, cv.Global.CertsDir)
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
			if !strings.Contains(out, "3. tdns-mpcli --tcp <name> ping") {
				t.Errorf("a second run does not say how to switch network access on:\n%s", out)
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
	// Its keys in another case, as viper (tdns-mpcli) takes them, and
	// the agent entry with another role.
	old := `ApiServers:
   - name:         signer
     config-file:  ` + l.mpsigner() + `
   - name:         combiner
     config-file:  ` + l.mpcombiner() + `
     baseurl:      https://198.51.100.9:7055/api/v1
   - name:         agent
     Role:         signer
     config-file:  ` + l.mpagent() + `
`
	if err := os.MkdirAll(l.ConfigDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.mpcli(), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	// An access file of the signer's, with a client of its own.
	signerAccess := l.accessFile(l.mpsigner())
	const otherPin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	ownAccess := "clients:\n   - name: someone\n     pin: " + otherPin + "\n     role: read-only\n"
	if err := os.WriteFile(signerAccess, []byte(ownAccess), 0o600); err != nil {
		t.Fatal(err)
	}
	// And one of the combiner's that group may write: the daemon refuses it.
	combinerAccess := l.accessFile(l.mpcombiner())
	if err := os.WriteFile(combinerAccess, []byte("clients:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(combinerAccess, 0o620); err != nil {
		t.Fatal(err)
	}
	// And an empty one of the agent's: no clients: line to add under.
	agentAccess := l.accessFile(l.mpagent())
	if err := os.WriteFile(agentAccess, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// And one of the auditor's with clients: [ ]: no entry can be added
	// under that line.
	auditorAccess := l.accessFile(l.mpauditor())
	if err := os.WriteFile(auditorAccess, []byte("clients: []\n"), 0o600); err != nil {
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
	if body, _ := os.ReadFile(signerAccess); string(body) != ownAccess {
		t.Fatalf("configure changed the existing access file:\n%s", body)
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
	wantAccess := signerAccess + " is left as it is, and has\nno client with the pin of " + clientCert +
		".\nFor network access, add under clients:, at the indentation of any\nentries there:\n   - name: operator\n     pin: " + spkiPin(t, clientCert) +
		"\n     role: read-write\nthen run tdns-mpcli signer config reload, and check with\n   tdns-mpcli --tcp signer ping\n"
	if !strings.Contains(out, wantAccess) {
		t.Errorf("no notice for the access file that lacks the client:\nwant %s\nin\n%s", wantAccess, out)
	}
	wantEmpty := agentAccess + " is left as it is, and has\nno client with the pin of " + clientCert +
		".\nFor network access, add the clients: block:\nclients:\n   - name: operator\n     pin: " + spkiPin(t, clientCert) +
		"\n     role: read-write\nthen run tdns-mpcli agent config reload"
	if !strings.Contains(out, wantEmpty) {
		t.Errorf("no notice for the empty access file:\nwant %s\nin\n%s", wantEmpty, out)
	}
	wantFlow := auditorAccess + " is left as it is, and has\nno client with the pin of " + clientCert +
		".\nFor network access, write its clients: as a block list (keeping any\nentries it has), with:\nclients:\n   - name: operator\n     pin: " + spkiPin(t, clientCert) +
		"\n     role: read-write\nthen run tdns-mpcli auditor config reload"
	if !strings.Contains(out, wantFlow) {
		t.Errorf("no notice for the access file with clients: []:\nwant %s\nin\n%s", wantFlow, out)
	}
	if strings.Contains(out, "     signer    "+signerAccess) {
		t.Errorf("the access file without the client is in the list to uncomment:\n%s", out)
	}
	if !strings.Contains(out, combinerAccess+": combiner refuses it:\naccess file "+combinerAccess+" is writable by group or others") {
		t.Errorf("no notice that the daemon refuses the group-writable access file:\n%s", out)
	}
	if strings.Contains(out, "     combiner  "+combinerAccess) {
		t.Errorf("the refused access file is in the list to uncomment:\n%s", out)
	}
	if strings.Contains(notice0(out, l), "no entry named signer") {
		t.Errorf("the entries under ApiServers: are taken as missing:\n%s", out)
	}
	for _, want := range []string{
		"   signer:\n      role:     signer\n      baseurl:  https://127.0.0.1:7053/api/v1\n      pins:     [ '" + spkiPin(t, p.SignerCert) + "' ]",
		"      baseurl:  https://127.0.0.1:7055/api/v1   (it has https://198.51.100.9:7055/api/v1)",
		"   agent:\n      role:     agent   (it has signer)\n",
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

// An entry that has pins, for a daemon whose certificate cannot be read,
// is not told to add a pin: the report says its pins could not be compared.
// An entry without pins gets why there is no pin to add.
func TestEntryLinesUnreadableCertificate(t *testing.T) {
	want := cliEntry{Name: "signer", BaseURL: "https://127.0.0.1:7053/api/v1",
		PinErr: errors.New("open /etc/tdns/certs/signer.crt: permission denied")}
	have := tdnscli.ApiDetails{Name: "signer", Role: "signer", BaseURL: want.BaseURL,
		Pins: []string{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}
	got := strings.Join(entryLines(want, have, false), "\n")
	wantLine := "      pins:     AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=   (not compared: the certificate could not be read: open /etc/tdns/certs/signer.crt: permission denied)"
	if got != wantLine {
		t.Errorf("entry with pins, certificate unreadable:\n%s\nwant\n%s", got, wantLine)
	}
	have.Pins = nil
	got = strings.Join(entryLines(want, have, false), "\n")
	if !strings.Contains(got, "      pins:     (no pin: open /etc/tdns/certs/signer.crt: permission denied)") {
		t.Errorf("entry without pins, certificate unreadable:\n%s", got)
	}
}

// checkAccessFile checks an access file configure wrote: mode 0600, and it
// loads as the daemon loads it (tdns.ParseAccessFile, strict, and
// tdns.ValidateAccessFile) with no client; with the client's three lines
// uncommented, as the file says to, it loads with the one client: the
// client certificate's pin, read-write.
func checkAccessFile(t *testing.T, path, clientPin string) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("access file: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("%s: mode %v, want 0600", path, fi.Mode().Perm())
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	af, err := tdns.ParseAccessFile(body)
	if err == nil {
		err = tdns.ValidateAccessFile(af)
	}
	if err != nil {
		t.Fatalf("%s as written does not load: %v\n%s", path, err, body)
	}
	if len(af.Clients) != 0 {
		t.Errorf("%s as written has clients %+v; network access must be off", path, af.Clients)
	}
	// Uncomment the client: the "#" off each line below clients:.
	head, tail, ok := strings.Cut(string(body), "\nclients:\n")
	if !ok {
		t.Fatalf("%s has no clients: line:\n%s", path, body)
	}
	var lines []string
	for _, line := range strings.Split(tail, "\n") {
		lines = append(lines, strings.TrimPrefix(line, "#"))
	}
	on := head + "\nclients:\n" + strings.Join(lines, "\n")
	af, err = tdns.ParseAccessFile([]byte(on))
	if err == nil {
		err = tdns.ValidateAccessFile(af)
	}
	if err != nil {
		t.Fatalf("%s with the client uncommented does not load: %v\n%s", path, err, on)
	}
	want := []tdns.AccessClient{{Name: "operator", Pin: clientPin, Role: "read-write"}}
	if !reflect.DeepEqual(af.Clients, want) {
		t.Errorf("%s with the client uncommented has %+v, want %+v", path, af.Clients, want)
	}
}

// notice0 is the CLI config notice in out, "" when there is none.
func notice0(out string, l fsLayout) string {
	_, notice, _ := strings.Cut(out, l.mpcli()+" is left as it is. For network access")
	return notice
}

// stackAnswers are the answers of a first run into root that takes the
// defaults where it can, with an auditor, and applies.
func stackAnswers(root string) []string {
	return []string{
		filepath.Join(root, "keys"), filepath.Join(root, "certs"),
		"203.0.113.5", "", // public IP, internal IP
		"agent.alpha.example.", "signer.alpha.example.", "combiner.alpha.example.",
		"y", "auditor.alpha.example.",
		"ns1.alpha.example.", "",
		"", "", "", // no port 53, no secondaries, the layout
		"yes",
	}
}

// The client pair, deleted after a run, is made again by a re-run that
// changes no config, and the report says what the access files, left as
// they are with the old pin, need of the new one.
func TestMissingClientPairIsMadeOnARerunWithNoChanges(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("configure makes the certificates with openssl, which is not on PATH")
	}
	root := t.TempDir()
	l := testLayout(root)
	if out := runConfigure(t, l, stackAnswers(root)); !strings.Contains(out, "\nDone.") {
		t.Fatalf("configure did not finish:\n%s", out)
	}
	clientCert, clientKey := clientCertPaths(filepath.Join(root, "certs"))
	oldPin := spkiPin(t, clientCert)
	for _, p := range []string{clientCert, clientKey} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	out := runConfigure(t, l, make([]string, 14))
	if !strings.Contains(out, "No changes to apply.") {
		t.Fatalf("the re-run would change the configs:\n%s", out)
	}
	if _, err := tls.LoadX509KeyPair(clientCert, clientKey); err != nil {
		t.Fatalf("the re-run did not make the client pair again: %v", err)
	}
	newPin := spkiPin(t, clientCert)
	if newPin == oldPin {
		t.Fatalf("the new client certificate has the old pin")
	}
	if strings.Contains(out, "No client certificate") {
		t.Errorf("the report says there is no client certificate:\n%s", out)
	}
	for _, cfg := range []string{l.mpsigner(), l.mpcombiner(), l.mpagent(), l.mpauditor()} {
		want := l.accessFile(cfg) + " is left as it is, and has\nno client with the pin of " + clientCert +
			".\nFor network access, add under clients:, at the indentation of any\nentries there:\n   - name: operator\n     pin: " + newPin + "\n"
		if !strings.Contains(out, want) {
			t.Errorf("the report does not say what %s needs:\n%s", l.accessFile(cfg), out)
		}
	}
}

// A client certificate without its key, or a key without its certificate,
// is refused before the preview: no key, certificate or config is made.
func TestABadClientPairIsRefusedBeforeThePreview(t *testing.T) {
	certPEM, keyPEM := selfSignedPEM(t)
	for _, tc := range []struct {
		name string
		cert []byte
		key  []byte
		want string
	}{
		{"the certificate without its key", certPEM, nil, "are not a usable pair"},
		{"the key without its certificate", nil, keyPEM, "exists without its certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			l := testLayout(root)
			certsDir := filepath.Join(root, "certs")
			if err := os.MkdirAll(certsDir, 0o700); err != nil {
				t.Fatal(err)
			}
			clientCert, clientKey := clientCertPaths(certsDir)
			if tc.cert != nil {
				if err := os.WriteFile(clientCert, tc.cert, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.key != nil {
				if err := os.WriteFile(clientKey, tc.key, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var out strings.Builder
			in := bufio.NewReader(strings.NewReader(strings.Join(stackAnswers(root), "\n") + "\n"))
			err := run(configureSpec(l), &out, in)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("configure: err %v, want %q\n%s", err, tc.want, out.String())
			}
			if strings.Contains(out.String(), "file change(s)? Type") {
				t.Errorf("the preview was shown:\n%s", out.String())
			}
			p := makeRolePaths(filepath.Join(root, "keys"), certsDir)
			for _, f := range []string{p.AgentJosePriv, p.SignerCert, l.mpsigner(), l.mpcli()} {
				if _, err := os.Stat(f); err == nil {
					t.Errorf("%s was made", f)
				}
			}
		})
	}
}

// The internal IP is one address of this host: the unspecified address is
// refused at the prompt, and one in the configs on disk is not offered as
// the default, which would be refused on every Enter.
func TestInternalIPRefusesTheUnspecifiedAddress(t *testing.T) {
	for _, tc := range []struct{ ip, want string }{
		{"127.0.0.1", ""},
		{"::1", ""},
		{"192.0.2.5", ""},
		{"2001:db8::5", ""},
		{"0.0.0.0", "unspecified"},
		{"::", "unspecified"},
		{"", "required"},
		{"ns1.example.net", "not an IP literal"},
	} {
		err := internalIP(tc.ip)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%q: refused (%v), want it taken", tc.ip, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%q: err %v, want a refusal with %q", tc.ip, err, tc.want)
		}
	}

	answers := append([]string{"", "", "203.0.113.5",
		"0.0.0.0", // refused
		"::",      // refused
		"",        // the default, 127.0.0.1
	}, firstRunAnswers[4:]...)
	answers = append(answers, layoutDefaults...)
	cv, out, err := interview(t, CoordinatedValues{}, answers)
	if err != nil {
		t.Fatal(err)
	}
	if cv.Global.InternalIP != "127.0.0.1" {
		t.Errorf("internal IP %q, want 127.0.0.1", cv.Global.InternalIP)
	}
	if !strings.Contains(out, "invalid: 0.0.0.0 is the unspecified address") || !strings.Contains(out, "invalid: :: is the unspecified address") {
		t.Errorf("0.0.0.0 and :: are not both refused:\n%s", out)
	}

	rerun := CoordinatedValues{Global: GlobalValues{PublicIP: "203.0.113.5", InternalIP: "0.0.0.0"}}
	answers = append([]string{"", "", "", ""}, firstRunAnswers[4:]...)
	answers = append(answers, layoutDefaults...)
	if cv, out, err = interview(t, rerun, answers); err != nil {
		t.Fatal(err)
	}
	if cv.Global.InternalIP != "127.0.0.1" || !strings.Contains(out, "not offered as the internal IP: 0.0.0.0 is the unspecified address") {
		t.Errorf("internal IP %q, want 0.0.0.0 not offered and 127.0.0.1 taken:\n%s", cv.Global.InternalIP, out)
	}
}

// An access file that lacks the client is told how to add it by the form
// of its clients: key, and the advice, followed, gives a file that loads
// with the client: under a block list (or an empty clients:) the entry at
// the entries' indentation; clients: [ ] or ~ written as a block list; no
// clients: at all the block.
func TestClientsKeyForm(t *testing.T) {
	const pin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	entry := func(indent string) string {
		return indent + "- name: operator\n" + indent + "  pin: " + pin + "\n" + indent + "  role: read-write\n"
	}
	other := "  - name: someone\n    pin: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n    role: read-only\n"
	for _, tc := range []struct {
		name, body string
		want       clientsForm
		fixed      string // the file with the advice followed
	}{
		{"empty file", "", clientsAbsent, "clients:\n" + entry("   ")},
		{"no clients key", "# nothing yet\n", clientsAbsent, "# nothing yet\nclients:\n" + entry("   ")},
		{"empty value", "clients:\n#   - name: x\n", clientsBlock, "clients:\n#   - name: x\n" + entry("   ")},
		{"block list at 2", "clients:\n" + other, clientsBlock, "clients:\n" + other + entry("  ")},
		{"flow, empty", "clients: []\n", clientsOther, "clients:\n" + entry("   ")},
		{"tilde", "clients: ~\n", clientsOther, "clients:\n" + entry("   ")},
		{"null", "clients: null\n", clientsOther, "clients:\n" + entry("   ")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "access.yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := clientsKeyForm(path); got != tc.want {
				t.Errorf("form %d, want %d", got, tc.want)
			}
			if _, err := tdns.ParseAccessFile([]byte(tc.body)); err != nil {
				t.Fatalf("the file as it is does not load: %v", err)
			}
			af, err := tdns.ParseAccessFile([]byte(tc.fixed))
			if err != nil {
				t.Fatalf("followed, the advice gives a file that does not load: %v\n%s", err, tc.fixed)
			}
			if !slices.ContainsFunc(af.Clients, func(c tdns.AccessClient) bool { return c.Pin == pin }) {
				t.Errorf("followed, the advice gives a file without the client:\n%s", tc.fixed)
			}
		})
	}
}
