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

// With an Intro, the flow says what it will do and goes on only on a yes:
// a no, or the end of the input, reads nothing and writes nothing.
func TestIntroNeedsAYes(t *testing.T) {
	for _, tc := range []struct {
		answer string
		goOn   bool
	}{
		{"y\n", true},
		{"yes\n", true},
		{"n\n", false},
		{"\n", false},
		{"", false}, // the end of the input
		{"ok\n", false},
	} {
		dir := t.TempDir()
		daemon := filepath.Join(dir, "tdns-mpagent.yaml")
		read := false
		spec := Spec{
			Intro:        "config mwe writes things.",
			Paths:        []string{daemon},
			ReadExisting: func() (any, error) { read = true; return nil, nil },
			RunInterview: func(*Prompter, any) (any, error) { return nil, nil },
			RenderAll: func(any) (map[string]string, error) {
				return map[string]string{daemon: "agent: new\n"}, nil
			},
		}
		input := tc.answer
		if tc.goOn {
			input += "yes\n" // and to the change preview
		}
		var out strings.Builder
		if err := run(spec, &out, bufio.NewReader(strings.NewReader(input))); err != nil {
			t.Fatalf("%q: run: %v", tc.answer, err)
		}
		said := out.String()
		if !strings.HasPrefix(said, "config mwe writes things.\n\nGo on? [y/N]: ") {
			t.Errorf("%q: does not start with the intro:\n%s", tc.answer, said)
		}
		_, err := os.Stat(daemon)
		if wrote := err == nil; read != tc.goOn || wrote != tc.goOn {
			t.Errorf("%q: read %v, wrote %v; want both %v\n%s", tc.answer, read, wrote, tc.goOn, said)
		}
		if !tc.goOn && !strings.Contains(said, "Nothing written.") {
			t.Errorf("%q: does not say nothing was written:\n%s", tc.answer, said)
		}
	}
}

// A path RenderAll leaves out is left as it is when it is optional (the
// auditor's config, when no auditor is asked for), there or not; any
// other path RenderAll leaves out is an error, before anything is
// written.
func TestOptionalPathIsLeftAsItIs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		optional bool
		existing *string // the left-out path's content; nil: not there
	}{
		{"optional absent", true, nil},
		{"optional present", true, ptr("auditor: kept\n")},
		{"required", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			daemon := filepath.Join(dir, "tdns-mpagent.yaml")
			auditor := filepath.Join(dir, "tdns-mpauditor.yaml")
			if tc.existing != nil {
				if err := os.WriteFile(auditor, []byte(*tc.existing), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			spec := Spec{
				Paths:        []string{daemon, auditor},
				ReadExisting: func() (any, error) { return nil, nil },
				RunInterview: func(*Prompter, any) (any, error) { return nil, nil },
				RenderAll: func(any) (map[string]string, error) {
					return map[string]string{daemon: "agent: new\n"}, nil
				},
			}
			if tc.optional {
				spec.Optional = []string{auditor}
			}
			var out strings.Builder
			err := run(spec, &out, bufio.NewReader(strings.NewReader("yes\n")))
			if !tc.optional {
				if err == nil || !strings.Contains(err.Error(), "did not produce content for "+auditor) {
					t.Errorf("a required path left out: %v", err)
				}
				if _, err := os.Stat(daemon); err == nil {
					t.Errorf("a file was written before the refusal")
				}
				return
			}
			if err != nil {
				t.Fatalf("run: %v\n%s", err, out.String())
			}
			if got, _ := os.ReadFile(daemon); string(got) != "agent: new\n" {
				t.Errorf("the daemon config is %q, want it written", got)
			}
			got, err := os.ReadFile(auditor)
			switch {
			case tc.existing == nil && err == nil:
				t.Errorf("the left-out path was created: %q", got)
			case tc.existing != nil && string(got) != *tc.existing:
				t.Errorf("the left-out path is %q, want it as it was", got)
			}
		})
	}
}

func ptr(s string) *string { return &s }
