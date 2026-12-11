/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package configure

import (
	"strings"
	"testing"
)

// The public IP is where peers and a tdns-mpcli on another host reach the
// provider: loopback, unspecified, multicast, link-local and broadcast
// addresses are refused; private ones (RFC 1918, ULA) are taken, for a
// local test.
func TestPublicIPValidator(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		want string // "" when taken, else part of the refusal
	}{
		{"203.0.113.5", ""},
		{"2001:db8::5", ""},
		{"10.0.0.5", ""},
		{"172.16.0.5", ""},
		{"192.168.1.5", ""},
		{"fd00::5", ""},
		{"127.0.0.1", "loopback"},
		{"127.5.6.7", "loopback"},
		{"::1", "loopback"},
		{"::ffff:127.0.0.1", "loopback"},
		{"0.0.0.0", "unspecified"},
		{"::", "unspecified"},
		{"224.0.0.1", "multicast"},
		{"239.1.2.3", "multicast"},
		{"ff02::1", "multicast"},
		{"169.254.1.1", "link-local"},
		{"fe80::1", "link-local"},
		{"255.255.255.255", "broadcast"},
		{"0.1.2.3", "this network"},
		{"240.0.0.1", "reserved"},
		{"250.1.2.3", "reserved"},
		{"::127.0.0.1", "IPv4-compatible"},
		{"::192.0.2.5", "IPv4-compatible"},
		{"223.255.255.254", ""},
		{"", "required"},
		{"ns1.example.net", "not an IP literal"},
		{"fe80::1%en0", "not an IP literal"},
	} {
		err := publicIP(tc.ip)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%q: refused (%v), want it taken", tc.ip, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%q: err %v, want a refusal with %q", tc.ip, err, tc.want)
		}
	}
}

// The public IP prompt's default: the configs' public IP when the prompt
// takes it, else their internal IP when it takes that, else none. 127.0.0.1,
// the default of earlier runs, is never offered.
func TestPublicIPDefault(t *testing.T) {
	for _, tc := range []struct {
		public, internal, want string
	}{
		{"203.0.113.5", "192.0.2.5", "203.0.113.5"},
		{"127.0.0.1", "192.0.2.5", "192.0.2.5"},
		{"", "10.0.0.5", "10.0.0.5"},
		{"127.0.0.1", "127.0.0.1", ""},
		{"", "::1", ""},
		{"", "", ""},
		{"fe80::1", "fd00::5", "fd00::5"},
	} {
		if got := publicIPDefault(GlobalValues{PublicIP: tc.public, InternalIP: tc.internal}); got != tc.want {
			t.Errorf("public %q, internal %q: default %q, want %q", tc.public, tc.internal, got, tc.want)
		}
	}
}

// With no default, the operator must type a public IP: Enter is refused,
// and so is a loopback address. A re-run whose configs name 127.0.0.1 (an
// earlier configure's default) offers the internal IP instead. Input that
// closes with no public IP is an error, not an empty address.
func TestPublicIPPrompt(t *testing.T) {
	answers := append([]string{"", "", // keys, certs
		"",             // public IP: no default, refused
		"127.0.0.1",    // refused
		"198.51.100.5", // taken
	}, firstRunAnswers[3:]...)
	answers = append(answers, layoutDefaults...)
	cv, out, err := interview(t, CoordinatedValues{}, answers)
	if err != nil {
		t.Fatal(err)
	}
	if cv.Global.PublicIP != "198.51.100.5" {
		t.Errorf("public IP %q, want 198.51.100.5", cv.Global.PublicIP)
	}
	if !strings.Contains(out, "reaches the APIs): ") {
		t.Errorf("the prompt offers a default on a first run:\n%s", out)
	}
	if !strings.Contains(out, "invalid: IP address is required") || !strings.Contains(out, "invalid: 127.0.0.1 is a loopback address") {
		t.Errorf("Enter and 127.0.0.1 are not both refused:\n%s", out)
	}

	rerun := CoordinatedValues{Global: GlobalValues{PublicIP: "127.0.0.1", InternalIP: "192.0.2.5"}}
	answers = append([]string{"", "", ""}, firstRunAnswers[3:]...) // the public IP's default
	answers = append(answers, layoutDefaults...)
	if cv, out, err = interview(t, rerun, answers); err != nil {
		t.Fatal(err)
	}
	if cv.Global.PublicIP != "192.0.2.5" || !strings.Contains(out, "reaches the APIs) [192.0.2.5]: ") {
		t.Errorf("public IP %q, want the internal IP offered and taken:\n%s", cv.Global.PublicIP, out)
	}

	if _, out, err = interview(t, CoordinatedValues{}, []string{"", "", ""}); err == nil ||
		!strings.Contains(err.Error(), "no public IP") {
		t.Errorf("closed input with no public IP: err %v, want an error\n%s", err, out)
	}
}
