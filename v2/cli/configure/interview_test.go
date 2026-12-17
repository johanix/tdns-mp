/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package configure

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// binDir makes a directory with an executable stub for each of programs.
func binDir(t *testing.T, programs ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, p := range programs {
		if err := os.WriteFile(filepath.Join(dir, p), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// The binaries' directory is accepted only with each daemon's program in
// it, as an executable file: service.binary names it, and daemon start
// runs it.
func TestBinDirWithChecksEachProgram(t *testing.T) {
	good := binDir(t, coreDaemons...)
	if err := binDirWith(coreDaemons...)(good); err != nil {
		t.Errorf("a directory with the three binaries: %v", err)
	}
	notExec := binDir(t, "tdns-mpsigner", "tdns-mpcombiner")
	if err := os.WriteFile(filepath.Join(notExec, "tdns-mpagent"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ dir, want string }{
		{"", "directory is required"},
		{"relative/bin", "absolute"},
		{filepath.Join(good, "nonexistent"), "is not a directory"},
		{binDir(t, "tdns-mpsigner"), "tdns-mpcombiner does not exist"},
		{notExec, "tdns-mpagent is not executable"},
	} {
		err := binDirWith(coreDaemons...)(tc.dir)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %v, want an error with %q", tc.dir, err, tc.want)
		}
	}
}

// A re-run offers the directory the existing configs' service.binary
// names, the signer's first, and knows every directory they name.
func TestBinDirOfTheExistingConfigs(t *testing.T) {
	for _, tc := range []struct {
		bins []string
		want string
		dirs []string
	}{
		{[]string{"", "", "", ""}, "", nil},
		{[]string{"/opt/mp/tdns-mpsigner", "/opt/mp/tdns-mpcombiner", "", ""}, "/opt/mp", []string{"/opt/mp"}},
		{[]string{"", "/a/tdns-mpcombiner", "/b/tdns-mpagent", ""}, "/a", []string{"/a", "/b"}},
		{[]string{"tdns-mpsigner", "/b/tdns-mpcombiner", "", ""}, "/b", []string{"/b"}},
	} {
		dir, dirs := binDirOf(tc.bins)
		if dir != tc.want || !slices.Equal(dirs, tc.dirs) {
			t.Errorf("%q: %q %q, want %q %q", tc.bins, dir, dirs, tc.want, tc.dirs)
		}
	}
}

// interviewWith runs the interview from seed with the answers, one a line,
// and returns the values and what it said.
func interviewWith(seed CoordinatedValues, answers ...string) (CoordinatedValues, string) {
	var out strings.Builder
	p := &Prompter{In: bufio.NewReader(strings.NewReader(strings.Join(answers, "\n") + "\n")), Out: &out}
	return runInterview(p, seed), out.String()
}

// The interview asks for the binaries' directory with no default on a
// first run, and asks again until it has the binaries. The auditor's
// binary is checked when an auditor is asked for, and without it there is
// no auditor.
func TestInterviewAsksForTheBinaries(t *testing.T) {
	dir := binDir(t, coreDaemons...)
	empty := t.TempDir()
	cv, said := interviewWith(CoordinatedValues{},
		"", "", // keys and certs directories: their defaults
		"", empty, dir+"/", // binaries: no default, then one without them, then the right one, with a trailing slash
		"", "", // public and internal IP
		"agent.alpha.example", "signer.alpha.example", "combiner.alpha.example",
		"",         // port 53: the seed's answer (none here: no)
		"y",        // an auditor: its binary is missing
		"n",        // then no
		"", "", "", // agent zone NS and notify, accept
	)
	if cv.Global.BinDir != dir {
		t.Errorf("BinDir %q, want %q\n%s", cv.Global.BinDir, dir, said)
	}
	for _, want := range []string{
		"directory of the daemon binaries (tdns-mpsigner, tdns-mpcombiner, tdns-mpagent): ",
		"invalid: directory is required",
		"invalid: " + filepath.Join(empty, "tdns-mpsigner") + " does not exist",
		"cannot: " + filepath.Join(dir, "tdns-mpauditor") + " does not exist",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("the interview did not say %q:\n%s", want, said)
		}
	}
	if cv.Auditor.Identity != "" {
		t.Errorf("an auditor without its binary: %q", cv.Auditor.Identity)
	}

	// A re-run offers the existing directory: an empty answer takes it.
	seed := CoordinatedValues{Global: GlobalValues{BinDir: dir, binDirs: []string{dir, "/elsewhere"}}}
	cv, said = interviewWith(seed, "", "", "", "", "", "agent.alpha.example", "signer.alpha.example", "combiner.alpha.example", "", "n", "", "", "")
	if cv.Global.BinDir != dir || !strings.Contains(said, "binaries (tdns-mpsigner, tdns-mpcombiner, tdns-mpagent) ["+dir+"]: ") ||
		!strings.Contains(said, "the existing configs name binaries in "+dir+", /elsewhere") {
		t.Errorf("re-run: BinDir %q\n%s", cv.Global.BinDir, said)
	}
}

// Nothing is rendered without a binaries' directory: no daemon config
// would name its binary.
func TestRenderRefusesNoBinDir(t *testing.T) {
	root := t.TempDir()
	cv := testValues(root, "127.0.0.1", "203.0.113.5", false)
	cv.Global.BinDir = ""
	if _, err := renderAllIn(cv, testLayout(root)); err == nil || !strings.Contains(err.Error(), "no directory for the daemon binaries") {
		t.Errorf("render without BinDir: %v", err)
	}
}

// The signer serves on port 53 only when asked to: on a host where
// another nameserver has port 53, it is a hidden master on its own port.
// A re-run offers what the signer config on disk has.
func TestSignerPort53IsAsked(t *testing.T) {
	for _, port53 := range []bool{true, false} {
		root := t.TempDir()
		l := testLayout(root)
		cv := testValues(root, "127.0.0.1", "203.0.113.5", false)
		cv.Signer.Port53 = port53
		renderToDisk(t, cv, l)
		signer, _ := loadDaemonConfig(t, l.mpsigner())
		on53 := false
		for _, a := range signer.Listeners.Addresses {
			if _, port, _ := net.SplitHostPort(a); port == "53" {
				on53 = true
			}
		}
		if on53 != port53 {
			t.Errorf("Port53 %v: the signer listens on %v", port53, signer.Listeners.Addresses)
		}
		var seeded SignerValues
		var bin string
		if err := parseSignerFile(l.mpsigner(), &seeded, &bin); err != nil || seeded.Port53 != port53 {
			t.Errorf("Port53 %v: a re-run offers %v (%v)", port53, seeded.Port53, err)
		}
	}
	// No signer config yet: port 53 is offered.
	var first SignerValues
	var bin string
	if err := parseSignerFile(filepath.Join(t.TempDir(), "absent.yaml"), &first, &bin); err != nil || !first.Port53 {
		t.Errorf("first run: Port53 %v (%v), want it offered", first.Port53, err)
	}
	// The port table says what the signer binds.
	var b strings.Builder
	showPortTable(&b, false, false)
	if strings.Contains(b.String(), "8053, 53") || !strings.Contains(b.String(), "tdns-mpsigner     8053 ") {
		t.Errorf("hidden master's port table:\n%s", b.String())
	}
}

// A notify address is an IP address and a port: the agent's transfer ACL
// takes addresses, and the agent does not start with a hostname there.
func TestNotifyAddressesAreIPs(t *testing.T) {
	for _, ok := range []string{"", "192.0.2.53:53", "192.0.2.53:53 [2001:db8::53]:53"} {
		if err := ipPortList(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"ns1.alpha.example.:53", "192.0.2.53", "192.0.2.53:0", "192.0.2.53:53 ns1:53"} {
		if err := ipPortList(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A directory the configs name unquoted may hold nothing YAML reads
// otherwise: it is refused, not quoted (CodeRabbit on #445).
func TestAbsDirRefusesWhatYAMLReadsOtherwise(t *testing.T) {
	for _, d := range []string{"/opt/mp # staging", "/opt/my dir", "/opt/a: b", "/opt/'q'"} {
		if AbsDir(d) == nil {
			t.Errorf("AbsDir(%q) accepted", d)
		}
	}
	for _, d := range []string{"/usr/local/libexec", "/opt/tdns-mp_1.2+x/bin", "/"} {
		if err := AbsDir(d); err != nil {
			t.Errorf("AbsDir(%q): %v", d, err)
		}
	}
}
