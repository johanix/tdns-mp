/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package configure

import (
	"bufio"
	"os"
	"slices"
	"strings"
	"testing"
)

// interview runs the interview from current with answers typed at its
// prompts, one per line.
func interview(t *testing.T, current CoordinatedValues, answers []string) (CoordinatedValues, string, error) {
	t.Helper()
	return interviewIn(t, defaultLayout, current, answers)
}

// interviewIn is interview with the files of layout l.
func interviewIn(t *testing.T, l fsLayout, current CoordinatedValues, answers []string) (CoordinatedValues, string, error) {
	t.Helper()
	var out strings.Builder
	p := &Prompter{In: bufio.NewReader(strings.NewReader(strings.Join(answers, "\n") + "\n")), Out: &out}
	cv, err := runInterview(p, current, l)
	return cv, out.String(), err
}

// The prompts before the port layout, on a first run without an auditor.
var firstRunAnswers = []string{
	"", "", // keys, certs: the defaults
	"203.0.113.5", // public IP: a first run has no default
	"",            // internal IP: the default
	"agent.alpha.example.", "signer.alpha.example.", "combiner.alpha.example.",
	"n",    // no auditor
	"", "", // the agent zone's NS and NOTIFY: none
}

// The answers from the port-53 question to the layout's yes, all defaults:
// signer on 53, its downstream secondaries, the layout.
var layoutDefaults = []string{"", "", ""}

// A first run that takes every default: the built-in layout, and no
// port 53 for the signer.
func TestFirstRunTakesTheDefaultLayoutWithoutPort53(t *testing.T) {
	cv, out, err := interview(t, CoordinatedValues{}, append(firstRunAnswers, layoutDefaults...))
	if err != nil {
		t.Fatal(err)
	}
	if want := (PortLayout{}).withDefaults(); cv.Ports != want {
		t.Errorf("ports %+v, want the defaults %+v", cv.Ports, want)
	}
	if cv.Ports.SignerPort53 {
		t.Errorf("the signer serves port 53 though nobody said so")
	}
	if !strings.Contains(out, "tdns-mpsigner     8053 ") {
		t.Errorf("the table does not show the signer on 8053 alone:\n%s", out)
	}
}

// "n" at the layout asks every port, refuses one that is not a port and a
// layout that uses a port twice, and asks again until the answer is yes.
func TestNoToTheLayoutAsksEachPort(t *testing.T) {
	answers := append([]string{}, firstRunAnswers...)
	answers = append(answers,
		"",                    // signer on 53: no
		"",                    // no downstream secondaries
		"n",                   // the layout: change it
		"70000", "53", "8153", // signer DNS: refused, 53 refused, then 8153
		"",         // signer management API
		"8054", "", // combiner DNS: the agent's port, which check refuses below
		"", "", "", // agent
		"y", // signer on 53
		// the layout is invalid: asked again
		"", "", // signer
		"8155", "", // combiner
		"", "", "", // agent
		"",  // signer on 53: still yes
		"n", // the layout: change it once more
		"", "", "", "", "", "", "",
		"",  // signer on 53
		"y", // the layout: yes
	)
	cv, out, err := interview(t, CoordinatedValues{}, answers)
	if err != nil {
		t.Fatal(err)
	}
	want := PortLayout{}.withDefaults()
	want.SignerDns, want.CombinerDns, want.SignerPort53 = 8153, 8155, true
	if cv.Ports != want {
		t.Errorf("ports %+v, want %+v", cv.Ports, want)
	}
	for _, said := range []string{
		`"70000" is not a port number`,
		"port 53 is the port-53 question's, asked after the ports",
		"port 8054 is used twice: tdns-mpcombiner DNS and tdns-mpagent DNS",
		"tdns-mpsigner     8153, 53 ",
	} {
		if !strings.Contains(out, said) {
			t.Errorf("output does not say %q:\n%s", said, out)
		}
	}
	if strings.Contains(out, "these defaults will be used now") {
		t.Errorf("the interview still goes on with the defaults after a no:\n%s", out)
	}
}

// A re-run starts from the layout on disk: the signer's port 53 is the
// default when its config has it.
func TestReRunKeepsTheLayoutAndPort53(t *testing.T) {
	current := CoordinatedValues{Ports: PortLayout{SignerDns: 8153, SignerPort53: true, AgentSyncApi: 9154}}
	cv, _, err := interview(t, current, append(firstRunAnswers, layoutDefaults...))
	if err != nil {
		t.Fatal(err)
	}
	want := current.Ports.withDefaults()
	if cv.Ports != want {
		t.Errorf("ports %+v, want %+v", cv.Ports, want)
	}
	cv, _, err = interview(t, current, append(firstRunAnswers, "n", "", ""))
	if err != nil {
		t.Fatal(err)
	}
	if cv.Ports.SignerPort53 {
		t.Errorf("no to port 53 on a re-run kept it")
	}
}

// An invalid layout on disk with the input closed is an error, not a loop.
func TestInvalidLayoutWithInputClosedFails(t *testing.T) {
	current := CoordinatedValues{Ports: PortLayout{SignerDns: 8054}} // the agent's port
	if _, _, err := interview(t, current, firstRunAnswers); err == nil || !strings.Contains(err.Error(), "used twice") {
		t.Errorf("err %v, want the layout refused", err)
	}
}

func TestSignerDnsPortsReadsPort53(t *testing.T) {
	for _, tc := range []struct {
		addrs  []string
		port   int
		port53 bool
	}{
		{[]string{"0.0.0.0:8053"}, 8053, false},
		{[]string{"0.0.0.0:8053", "0.0.0.0:53"}, 8053, true},
		{[]string{"[::]:53", "[::]:8153"}, 8153, true},
		{[]string{"0.0.0.0:53"}, 0, true}, // 53 only: the default DNS port is added
		{nil, 0, false},
	} {
		port, port53 := signerDnsPorts(tc.addrs)
		if port != tc.port || port53 != tc.port53 {
			t.Errorf("%v: %d %v, want %d %v", tc.addrs, port, port53, tc.port, tc.port53)
		}
	}
}

// NS records name hosts: an address is refused, as it would become the
// name "1.2.3.4.".
func TestFqdnListRefusesIPLiterals(t *testing.T) {
	for _, bad := range []string{"1.2.3.4", "1.2.3.4.", "ns1.example. 192.0.2.1", "2001:db8::1",
		"[2001:db8::1]", "[2001:db8::1].", "fe80::1%en0", "ns1.example:53",
		"127.1", "01.2.3.4", "0x7f000001", "2130706433", "- ns1.example.", "ns1.example. -"} {
		if err := fqdnList(bad); err == nil {
			t.Errorf("fqdnList(%q) accepted an IP address", bad)
		}
	}
	for _, bad := range []string{".", "ns1.example. ."} {
		if err := fqdnList(bad); err == nil || !strings.Contains(err.Error(), "is the root") {
			t.Errorf("fqdnList(%q): err %v, want the root refused", bad, err)
		}
	}
	for _, good := range []string{"", "-", "ns1.example.", "ns1.example ns2.example.net.", "ns1.4.example.", "ns-1.example."} {
		if err := fqdnList(good); err != nil {
			t.Errorf("fqdnList(%q): %v", good, err)
		}
	}
	answers := append([]string{}, firstRunAnswers[:8]...)
	answers = append(answers, "1.2.3.4", "ns1.alpha.example.", "", "", "", "")
	cv, out, err := interview(t, CoordinatedValues{}, answers)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"1.2.3.4" is an IP address`) {
		t.Errorf("the prompt does not refuse the address:\n%s", out)
	}
	if len(cv.Agent.LocalNameservers) != 1 || cv.Agent.LocalNameservers[0] != "ns1.alpha.example." {
		t.Errorf("nameservers %v, want [ns1.alpha.example.]", cv.Agent.LocalNameservers)
	}
}

// An earlier configure accepted an address as a nameserver. On the
// re-run it is not offered as the default (Enter would be refused
// forever), and "-" clears a default that is left.
func TestNameserverSeedDropsIPLiterals(t *testing.T) {
	current := CoordinatedValues{}
	current.Agent.LocalNameservers = []string{"1.2.3.4.", "ns1.alpha.example.", "[2001:db8::1].", "."}
	current.Agent.LocalNotify = []string{"192.0.2.7:53"}

	answers := append([]string{}, firstRunAnswers...) // Enter at NS and NOTIFY
	cv, out, err := interview(t, current, append(answers, layoutDefaults...))
	if err != nil {
		t.Fatal(err)
	}
	// Each dropped name with its own reason.
	for _, want := range []string{
		"  not offered as a nameserver: 1.2.3.4. is an IP address\n",
		"  not offered as a nameserver: [2001:db8::1]. is an IP address\n",
		"  not offered as a nameserver: . is the root, not a host\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "not addresses") {
		t.Errorf("a dropped name is reported as an address that is none:\n%s", out)
	}
	if strings.Contains(out, "NS records name hosts") {
		t.Errorf("the default was refused:\n%s", out)
	}
	if got := cv.Agent.LocalNameservers; len(got) != 1 || got[0] != "ns1.alpha.example." {
		t.Errorf("nameservers %v, want [ns1.alpha.example.]", got)
	}
	if got := cv.Agent.LocalNotify; len(got) != 1 || got[0] != "192.0.2.7:53" {
		t.Errorf("notify %v, want the default kept", got)
	}

	// Only an address: nothing is offered, and Enter gives none.
	current.Agent.LocalNameservers = []string{"1.2.3.4."}
	cv, _, err = interview(t, current, append(append([]string{}, firstRunAnswers...), layoutDefaults...))
	if err != nil {
		t.Fatal(err)
	}
	if len(cv.Agent.LocalNameservers) != 0 {
		t.Errorf("nameservers %v, want none", cv.Agent.LocalNameservers)
	}

	// "-" clears a default.
	current.Agent.LocalNameservers = []string{"ns1.alpha.example."}
	answers = append([]string{}, firstRunAnswers[:8]...)
	answers = append(answers, "-", "-", "", "", "")
	cv, _, err = interview(t, current, answers)
	if err != nil {
		t.Fatal(err)
	}
	if len(cv.Agent.LocalNameservers) != 0 || len(cv.Agent.LocalNotify) != 0 {
		t.Errorf("nameservers %v notify %v, want none after \"-\"", cv.Agent.LocalNameservers, cv.Agent.LocalNotify)
	}
}

// A clash with the signer's port 53 names it. 53 as the signer's own DNS
// port is refused: it is the port-53 question's.
func TestPort53ClashIsLabelled(t *testing.T) {
	err := PortLayout{AgentDns: 53, SignerPort53: true}.withDefaults().check(false)
	if err == nil || !strings.Contains(err.Error(), "tdns-mpsigner DNS (port 53) and tdns-mpagent DNS") {
		t.Errorf("err %v", err)
	}
	for _, pl := range []PortLayout{{SignerDns: 53}, {SignerDns: 53, SignerPort53: true}} {
		if err := pl.withDefaults().check(false); err == nil || !strings.Contains(err.Error(), "port-53 question") {
			t.Errorf("%+v: err %v, want the signer's DNS port 53 refused", pl, err)
		}
	}
}

// The signer's downstream secondaries: an IP with or without a port (53),
// each once; a name, a bad port or "-" among others is refused.
func TestSecondaryList(t *testing.T) {
	for _, bad := range []string{"ns1.example.", "ns1.example:53", "192.0.2.7:0", "192.0.2.7:70000",
		"fe80::1%en0", "- 192.0.2.7", "192.0.2.7/32"} {
		if err := secondaryList(bad); err == nil {
			t.Errorf("secondaryList(%q) accepted it", bad)
		}
	}
	for _, good := range []string{"", "-", "192.0.2.7", "192.0.2.7:5353 2001:db8::53 [2001:db8::54]:53"} {
		if err := secondaryList(good); err != nil {
			t.Errorf("secondaryList(%q): %v", good, err)
		}
	}
	got := parseSecondaryList("192.0.2.7 192.0.2.7:53 2001:db8::53 [2001:db8::54]:5353")
	want := []string{"192.0.2.7:53", "[2001:db8::53]:53", "[2001:db8::54]:5353"}
	if !slices.Equal(got, want) {
		t.Errorf("parseSecondaryList: %v, want %v", got, want)
	}
	if got := parseSecondaryList("-"); len(got) != 0 {
		t.Errorf(`parseSecondaryList("-"): %v, want none`, got)
	}

	// The prompt: a name refused, an address of the other family than
	// the internal IP's, the agent's NOTIFY address and the signer's own
	// too, then two addresses; a re-run offers them, and "-" clears them.
	answers := append(append([]string{}, firstRunAnswers...), "", "ns1.example.",
		"192.0.2.7 [2001:db8::53]:5353", "127.0.0.1:8054", "127.0.0.1:08053",
		"192.0.2.7 198.51.100.53:05353", "")
	cv, out, err := interview(t, CoordinatedValues{}, answers)
	if err != nil {
		t.Fatal(err)
	}
	for _, said := range []string{
		`"ns1.example." is not an IP address`,
		"[2001:db8::53]:5353 is IPv6, but tdns-mpsigner listens on 0.0.0.0",
		"127.0.0.1:8054 is tdns-mpagent's DNS address",
		"127.0.0.1:8053 is tdns-mpsigner's own DNS address",
	} {
		if !strings.Contains(out, said) {
			t.Errorf("the prompt does not say %q:\n%s", said, out)
		}
	}
	want = []string{"192.0.2.7:53", "198.51.100.53:5353"}
	if !slices.Equal(cv.Signer.Secondaries, want) {
		t.Errorf("secondaries %v, want %v", cv.Signer.Secondaries, want)
	}
	cv, _, err = interview(t, cv, append(append([]string{}, firstRunAnswers...), layoutDefaults...))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cv.Signer.Secondaries, want) {
		t.Errorf("a re-run with every default: secondaries %v, want %v", cv.Signer.Secondaries, want)
	}
	cv, _, err = interview(t, cv, append(append([]string{}, firstRunAnswers...), "", "-", ""))
	if err != nil {
		t.Fatal(err)
	}
	if len(cv.Signer.Secondaries) != 0 {
		t.Errorf(`secondaries %v after "-", want none`, cv.Signer.Secondaries)
	}
}

// renderAllIn refuses a layout that uses a port twice, for a caller that
// did not interview.
func TestRenderRefusesAPortUsedTwice(t *testing.T) {
	root := t.TempDir()
	cv := testValues(root, "127.0.0.1", "203.0.113.5", false)
	cv.Ports = PortLayout{AgentDns: 53, SignerPort53: true}
	if _, err := renderAllIn(cv, testLayout(root)); err == nil || !strings.Contains(err.Error(), "used twice") {
		t.Errorf("err %v, want port 53 refused as used twice", err)
	}
}

// A re-run reads the port layout, port 53 and the signer's downstream
// secondaries back from the configs on disk (not from seeded values): the
// secondaries are the mpzone NOTIFY targets but the agent. A quoted sync
// API port reads too, and a notify: entry of another shape (a hand edit)
// is skipped, not an error.
func TestReadBackFromDisk(t *testing.T) {
	root := t.TempDir()
	l := testLayout(root)
	cv := testValues(root, "127.0.0.1", "203.0.113.5", false)
	cv.Ports = PortLayout{SignerDns: 8153, SignerPort53: true, AgentDns: 8154, AgentSyncApi: 9154}
	cv.Signer.Secondaries = []string{"198.51.100.7:53", "198.51.100.53:5353"}
	renderToDisk(t, cv, l)

	got, err := readExistingCoordinated(l)
	if err != nil {
		t.Fatal(err)
	}
	if want := cv.Ports.withDefaults(); got.Ports.withDefaults() != want {
		t.Errorf("ports %+v, want %+v", got.Ports.withDefaults(), want)
	}
	if !slices.Equal(got.Signer.Secondaries, cv.Signer.Secondaries) {
		t.Errorf("secondaries %v, want %v", got.Signer.Secondaries, cv.Signer.Secondaries)
	}

	// Hand edits: a quoted port: and no listen address for the agent's
	// sync API; a bare-string notify entry in the signer's mpzone.
	edit := func(path, old, new string) {
		t.Helper()
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(body), old) {
			t.Fatalf("%s has no %q", path, old)
		}
		if err := os.WriteFile(path, []byte(strings.Replace(string(body), old, new, 1)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	agent, _ := os.ReadFile(l.mpagent())
	if !strings.Contains(string(agent), "'127.0.0.1:9154'") {
		t.Fatalf("the agent config has no sync API listen address 127.0.0.1:9154:\n%s", agent)
	}
	edit(l.mpagent(), "'127.0.0.1:9154'", "'127.0.0.1'")
	edit(l.mpagent(), "port:          9154", `port:          "9154"`)
	edit(l.mpsigner(), "- { addr: '198.51.100.7:53', key: NOKEY }", "- '192.0.2.99:53'")
	got, err = readExistingCoordinated(l)
	if err != nil {
		t.Fatalf("a hand-edited config: %v", err)
	}
	if got.Ports.AgentSyncApi != 9154 {
		t.Errorf("agent sync API port %d, want 9154 from the quoted port:", got.Ports.AgentSyncApi)
	}
	if want := []string{"198.51.100.53:5353"}; !slices.Equal(got.Signer.Secondaries, want) {
		t.Errorf("secondaries %v, want %v", got.Signer.Secondaries, want)
	}
}

// A downstream secondary is refused when it is the agent's NOTIFY address
// or the signer's own (also on 53 when the signer serves it), or the
// combiner's or (with one) the auditor's DNS address, at any
// address of this host, or of the other address family than the internal
// IP's, whose wildcard the signer listens on. The address is compared in one form whichever way it is typed.
func TestSecondaryError(t *testing.T) {
	v4 := CoordinatedValues{Global: GlobalValues{InternalIP: "192.0.2.5", PublicIP: "203.0.113.5"}}
	v4.Ports.SignerPort53 = true
	v6 := CoordinatedValues{Global: GlobalValues{InternalIP: "2001:DB8::5"}}
	withAuditor := v4
	withAuditor.Auditor.Identity = "auditor.alpha.example."
	for _, tc := range []struct {
		cv   CoordinatedValues
		tok  string
		want string // "" when it is a secondary
	}{
		{v4, "192.0.2.5:8054", "tdns-mpagent's DNS address"},
		{v4, "192.0.2.5:8053", "tdns-mpsigner's own DNS address"},
		{v4, "192.0.2.5", "tdns-mpsigner's own DNS address"}, // port 53, which it serves
		{v4, "2001:db8::53", "is IPv6, but tdns-mpsigner listens on 0.0.0.0, the wildcard of the internal IP 192.0.2.5, which takes no IPv6"},
		// The agent and the signer bind the wildcard: their DNS port at
		// loopback, the unspecified address or the public IP is theirs.
		{v4, "127.0.0.1:8054", "tdns-mpagent's DNS address"},
		{v4, "127.0.0.2:8053", "tdns-mpsigner's own DNS address"},
		{v4, "0.0.0.0:8053", "tdns-mpsigner's own DNS address"},
		{v4, "203.0.113.5:8054", "tdns-mpagent's DNS address"},
		{v4, "203.0.113.5:53", "tdns-mpsigner's own DNS address"},
		{v4, "127.0.0.1:5353", ""},
		{v4, "198.51.100.7:8054", ""}, // another host, on the agent's port
		{v4, "192.0.2.5:5353", ""},
		{v4, "198.51.100.7", ""},
		{v6, "[2001:db8::5]:8054", "tdns-mpagent's DNS address"},
		{v6, "[2001:DB8:0::5]:08053", "tdns-mpsigner's own DNS address"},
		{v6, "2001:db8::5", ""}, // the signer serves no 53
		{v6, "192.0.2.7", "is IPv4, but tdns-mpsigner listens on ::, the wildcard of the internal IP 2001:db8::5, which takes IPv4 on some platforms only"},
		{v6, "[::1]:8054", "tdns-mpagent's DNS address"},
		// The combiner's and the auditor's DNS ports too, which bind the
		// wildcard as well; the auditor's only with an auditor.
		{v4, "192.0.2.5:8055", "tdns-mpcombiner's DNS address"},
		{v4, "127.0.0.1:8055", "tdns-mpcombiner's DNS address"},
		{v4, "192.0.2.5:8056", ""},
		{withAuditor, "192.0.2.5:8056", "tdns-mpauditor's DNS address"},
		{withAuditor, "203.0.113.5:8056", "tdns-mpauditor's DNS address"},
		{v6, "[2001:db8::5]:8055", "tdns-mpcombiner's DNS address"},
	} {
		addr, err := secondaryAddr(tc.tok)
		if err != nil {
			t.Fatalf("%q: %v", tc.tok, err)
		}
		err = secondaryError(addr, tc.cv)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s (internal %s): %v", tc.tok, tc.cv.Global.InternalIP, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s (internal %s): err %v, want %q", tc.tok, tc.cv.Global.InternalIP, err, tc.want)
		}
	}
}

// A port changed at the layout that makes a downstream secondary the
// agent's address is refused there; renderAllIn refuses it too, for a
// caller that did not interview.
func TestLayoutRefusesAPortThatMakesASecondaryTheAgent(t *testing.T) {
	answers := append([]string{}, firstRunAnswers...)
	answers = append(answers,
		"",               // signer on 53: no
		"127.0.0.1:5300", // a secondary on this host
		"n",              // the layout: change it
		"", "", "", "",   // signer and combiner: the defaults
		"5300", "", "", // the agent's DNS port: the secondary's
		"", // signer on 53: no; then the input closes with the layout refused
	)
	_, out, err := interview(t, CoordinatedValues{}, answers)
	if err == nil || !strings.Contains(err.Error(), "127.0.0.1:5300 is tdns-mpagent's DNS address") {
		t.Errorf("err %v, want the secondary refused as the agent's address:\n%s", err, out)
	}

	root := t.TempDir()
	cv := testValues(root, "127.0.0.1", "203.0.113.5", false)
	cv.Ports.AgentDns = 5300
	cv.Signer.Secondaries = []string{"127.0.0.1:5300"}
	if _, err := renderAllIn(cv, testLayout(root)); err == nil || !strings.Contains(err.Error(), "tdns-mpagent's DNS address") {
		t.Errorf("render: err %v, want the secondary refused", err)
	}
}

// A re-run whose answer drops the auditor says that its config stays on
// disk, and what that means; its access file too, when there is one.
func TestDroppingTheAuditorSaysItsConfigStays(t *testing.T) {
	current := CoordinatedValues{}
	current.Auditor.Identity = "auditor.alpha.example."
	l := testLayout(t.TempDir())
	answers := append(append([]string{}, firstRunAnswers...), layoutDefaults...)
	cv, out, err := interviewIn(t, l, current, answers)
	if err != nil {
		t.Fatal(err)
	}
	if cv.Auditor.Identity != "" {
		t.Errorf("auditor %q, want none after no", cv.Auditor.Identity)
	}
	// Neither an access file nor a CLI config: only the auditor config.
	want := "note: " + l.mpauditor() + " stays on disk"
	if !strings.Contains(out, want) || !strings.Contains(out, "next run offers it again") {
		t.Errorf("no word that the auditor config stays:\n%s", out)
	}
	if strings.Contains(out, l.accessFile(l.mpauditor())) || strings.Contains(out, "auditor entry") {
		t.Errorf("the note names an access file or a CLI entry that is not there:\n%s", out)
	}
	if err := os.MkdirAll(l.ConfigDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.accessFile(l.mpauditor()), []byte("clients:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A CLI config written before the auditor was added: no auditor entry.
	cli := "apiservers:\n   - name: signer\n     baseurl: https://127.0.0.1:7053/api/v1\n"
	if err := os.WriteFile(l.mpcli(), []byte(cli), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, err = interviewIn(t, l, current, answers)
	if err != nil {
		t.Fatal(err)
	}
	want = "note: " + l.mpauditor() + " and " + l.accessFile(l.mpauditor()) + " stay on disk"
	if !strings.Contains(out, want) || strings.Contains(out, "auditor entry") {
		t.Errorf("no word that the auditor config and access file stay, or a CLI entry named that is not there:\n%s", out)
	}
	cli += "   - name: auditor\n     baseurl: https://127.0.0.1:7056/api/v1\n"
	if err := os.WriteFile(l.mpcli(), []byte(cli), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, err = interviewIn(t, l, current, answers)
	if err != nil {
		t.Fatal(err)
	}
	want = "note: " + l.mpauditor() + ", " + l.accessFile(l.mpauditor()) + " and the auditor entry in " + l.mpcli() + " stay on disk"
	if !strings.Contains(out, want) {
		t.Errorf("no word that the auditor config, access file and CLI entry stay:\n%s", out)
	}
	_, out, err = interview(t, CoordinatedValues{}, append(append([]string{}, firstRunAnswers...), layoutDefaults...))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "on disk, unchanged") {
		t.Errorf("a run that never had an auditor speaks of its config:\n%s", out)
	}
}
