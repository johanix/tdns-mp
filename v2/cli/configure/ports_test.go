/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package configure

import (
	"bufio"
	"strings"
	"testing"
)

// interview runs the interview from current with answers typed at its
// prompts, one per line.
func interview(t *testing.T, current CoordinatedValues, answers []string) (CoordinatedValues, string, error) {
	t.Helper()
	var out strings.Builder
	p := &Prompter{In: bufio.NewReader(strings.NewReader(strings.Join(answers, "\n") + "\n")), Out: &out}
	cv, err := runInterview(p, current)
	return cv, out.String(), err
}

// The prompts before the port layout, on a first run without an auditor.
var firstRunAnswers = []string{
	"", "", "", "", // keys, certs, public IP, internal IP: the defaults
	"agent.alpha.example.", "signer.alpha.example.", "combiner.alpha.example.",
	"n",    // no auditor
	"", "", // the agent zone's NS and NOTIFY: none
}

// A first run that takes every default: the built-in layout, and no
// port 53 for the signer.
func TestFirstRunTakesTheDefaultLayoutWithoutPort53(t *testing.T) {
	cv, out, err := interview(t, CoordinatedValues{}, append(firstRunAnswers, "", ""))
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
		"",              // signer on 53: no
		"n",             // the layout: change it
		"70000", "8153", // signer DNS: refused, then 8153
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
	cv, _, err := interview(t, current, append(firstRunAnswers, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	want := current.Ports.withDefaults()
	if cv.Ports != want {
		t.Errorf("ports %+v, want %+v", cv.Ports, want)
	}
	cv, _, err = interview(t, current, append(firstRunAnswers, "n", ""))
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
		{[]string{"0.0.0.0:53"}, 53, false},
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
		"[2001:db8::1]", "[2001:db8::1].", "fe80::1%en0", "ns1.example:53"} {
		if err := fqdnList(bad); err == nil {
			t.Errorf("fqdnList(%q) accepted an IP address", bad)
		}
	}
	for _, good := range []string{"", "-", "ns1.example.", "ns1.example ns2.example.net."} {
		if err := fqdnList(good); err != nil {
			t.Errorf("fqdnList(%q): %v", good, err)
		}
	}
	answers := append([]string{}, firstRunAnswers[:8]...)
	answers = append(answers, "1.2.3.4", "ns1.alpha.example.", "", "", "")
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
	current.Agent.LocalNameservers = []string{"1.2.3.4.", "ns1.alpha.example.", "[2001:db8::1]."}
	current.Agent.LocalNotify = []string{"192.0.2.7:53"}

	answers := append([]string{}, firstRunAnswers...) // Enter at NS and NOTIFY
	cv, out, err := interview(t, current, append(answers, "", ""))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "not offered as nameservers") || !strings.Contains(out, "1.2.3.4.") {
		t.Errorf("the dropped address is not reported:\n%s", out)
	}
	if strings.Contains(out, "is an IP address") {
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
	cv, _, err = interview(t, current, append(append([]string{}, firstRunAnswers...), "", ""))
	if err != nil {
		t.Fatal(err)
	}
	if len(cv.Agent.LocalNameservers) != 0 {
		t.Errorf("nameservers %v, want none", cv.Agent.LocalNameservers)
	}

	// "-" clears a default.
	current.Agent.LocalNameservers = []string{"ns1.alpha.example."}
	answers = append([]string{}, firstRunAnswers[:8]...)
	answers = append(answers, "-", "-", "", "")
	cv, _, err = interview(t, current, answers)
	if err != nil {
		t.Fatal(err)
	}
	if len(cv.Agent.LocalNameservers) != 0 || len(cv.Agent.LocalNotify) != 0 {
		t.Errorf("nameservers %v notify %v, want none after \"-\"", cv.Agent.LocalNameservers, cv.Agent.LocalNotify)
	}
}

// A clash with port 53 names it, not the signer's DNS port twice.
func TestPort53ClashIsLabelled(t *testing.T) {
	err := PortLayout{SignerDns: 53, SignerPort53: true}.withDefaults().check(false)
	if err == nil || !strings.Contains(err.Error(), "tdns-mpsigner DNS and tdns-mpsigner DNS (port 53)") {
		t.Errorf("err %v", err)
	}
}

// renderAllIn refuses a layout that uses a port twice, for a caller that
// did not interview.
func TestRenderRefusesAPortUsedTwice(t *testing.T) {
	root := t.TempDir()
	cv := testValues(root, "127.0.0.1", "203.0.113.5", false)
	cv.Ports = PortLayout{SignerDns: 53, SignerPort53: true}
	if _, err := renderAllIn(cv, testLayout(root)); err == nil || !strings.Contains(err.Error(), "used twice") {
		t.Errorf("err %v, want port 53 refused as used twice", err)
	}
}
