/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * The quickstart guide is config mwe's prerequisite: it is held to what
 * config mwe does.
 */
package configure

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The quickstart guide quotes every question the interview asks, and the
// port layout of its example (no auditor, the signer on port 53); config
// mwe's intro points to it. A question changed here and not there fails
// this test.
func TestQuickstartHasTheInterview(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "..", "guide", "quickstart.md"))
	if err != nil {
		t.Fatal(err)
	}
	guide := string(doc)

	dir := binDir(t, append(coreDaemons, "tdns-mpauditor")...)
	answers := []string{
		"", "", dir, "", "", // directories, public and internal IP
		"agent.alpha.example", "signer.alpha.example", "combiner.alpha.example",
		"",                           // port 53
		"y", "auditor.alpha.example", // an auditor, so that every question is asked
		"ns1.alpha.example.", "192.0.2.53:53",
		"", // accept
	}
	var asked []string
	p := &Prompter{
		In:    bufio.NewReader(strings.NewReader(strings.Join(answers, "\n") + "\n")),
		Out:   io.Discard,
		asked: func(q string) { asked = append(asked, q) },
	}
	runInterview(p, CoordinatedValues{})
	if len(asked) != len(answers) {
		t.Fatalf("%d questions for %d answers: %q", len(asked), len(answers), asked)
	}
	for _, q := range asked {
		if !strings.Contains(guide, q) {
			t.Errorf("the quickstart does not quote the question %q", q)
		}
	}

	var table strings.Builder
	showPortTable(&table, false, true)
	for _, line := range strings.Split(strings.TrimSpace(table.String()), "\n") {
		if !strings.Contains(guide, line) {
			t.Errorf("the quickstart's port layout lacks %q", line)
		}
	}

	if !strings.HasSuffix(quickstartURL, "/guide/quickstart.md") || !strings.Contains(mweIntro("x"), quickstartURL) {
		t.Errorf("the intro does not point to the quickstart: %s", quickstartURL)
	}
}
