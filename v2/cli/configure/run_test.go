/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package configure

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// AfterApply runs once the files are as confirmed: after the write, and
// also when nothing changed (it adds what an earlier run could not). Not
// when the operator declines.
func TestAfterApplyRunsOnceTheFilesAreThere(t *testing.T) {
	for _, tc := range []struct {
		name    string
		old     string // the daemon config before
		answer  string // to the confirmation
		wantRun bool
	}{
		{name: "written", old: "agent: old\n", answer: "yes\n", wantRun: true},
		{name: "unchanged", old: "agent: new\n", answer: "", wantRun: true},
		{name: "declined", old: "agent: old\n", answer: "no\n", wantRun: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			daemon := filepath.Join(dir, "tdns-mpagent.yaml")
			if err := os.WriteFile(daemon, []byte(tc.old), 0o600); err != nil {
				t.Fatal(err)
			}
			var ran string // the daemon config as AfterApply saw it
			spec := Spec{
				Paths:        []string{daemon},
				ReadExisting: func() (any, error) { return nil, nil },
				RunInterview: func(*Prompter, any) (any, error) { return nil, nil },
				RenderAll: func(any) (map[string]string, error) {
					return map[string]string{daemon: "agent: new\n"}, nil
				},
				AfterApply: func(any) error {
					b, err := os.ReadFile(daemon)
					ran = string(b)
					return err
				},
			}
			var out strings.Builder
			if err := run(spec, &out, bufio.NewReader(strings.NewReader(tc.answer))); err != nil {
				t.Fatalf("run: %v\n%s", err, out.String())
			}
			switch {
			case tc.wantRun && ran != "agent: new\n":
				t.Errorf("AfterApply saw %q, want the confirmed file\n%s", ran, out.String())
			case !tc.wantRun && ran != "":
				t.Errorf("AfterApply ran after the operator declined\n%s", out.String())
			}
		})
	}
}

// createFile creates an absent file, mode 0644, and leaves an
// existing one as it is; no tempfile stays either way.
func TestCreateFileNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	created, err := createFile(path, "a: 1\n")
	if err != nil || !created {
		t.Fatalf("absent: created %v, err %v; want created", created, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("absent: stat %v (%v), want mode 0644", fi, err)
	}
	created, err = createFile(path, "a: 2\n")
	if err != nil || created {
		t.Fatalf("present: created %v, err %v; want neither", created, err)
	}
	if got, _ := os.ReadFile(path); string(got) != "a: 1\n" {
		t.Errorf("present: content %q, want the first write's", got)
	}
	if _, err := createFile(path, "a: [\n"); err == nil {
		t.Errorf("invalid YAML: no error")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "c.yaml.*")); len(left) > 0 {
		t.Errorf("tempfiles left: %v", left)
	}
}
