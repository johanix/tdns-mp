/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package configure

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A CreateOnly file is written when it is not there, and left as it is
// when it is, empty or not: tdns-mpcli.yaml, which config add and config
// update maintain once it exists. The other files are written as before.
func TestCreateOnlyFileIsWrittenOnlyWhenAbsent(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing *string // the CreateOnly file's content; nil: not there
		want     string  // its content afterwards
	}{
		{name: "absent", existing: nil, want: "cli: new\n"},
		{name: "present", existing: ptr("cli: kept\n"), want: "cli: kept\n"},
		{name: "empty", existing: ptr(""), want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			daemon := filepath.Join(dir, "tdns-mpagent.yaml")
			cli := filepath.Join(dir, "tdns-mpcli.yaml")
			if err := os.WriteFile(daemon, []byte("agent: old\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.existing != nil {
				if err := os.WriteFile(cli, []byte(*tc.existing), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			spec := Spec{
				Paths:        []string{daemon, cli},
				CreateOnly:   []string{cli},
				ReadExisting: func() (any, error) { return nil, nil },
				RunInterview: func(*Prompter, any) (any, error) { return nil, nil },
				RenderAll: func(any) (map[string]string, error) {
					return map[string]string{daemon: "agent: new\n", cli: "cli: new\n"}, nil
				},
			}
			var out strings.Builder
			if err := run(spec, &out, bufio.NewReader(strings.NewReader("yes\n"))); err != nil {
				t.Fatalf("run: %v\n%s", err, out.String())
			}
			if got, _ := os.ReadFile(daemon); string(got) != "agent: new\n" {
				t.Errorf("the daemon config is %q, want it written", got)
			}
			got, err := os.ReadFile(cli)
			if err != nil || string(got) != tc.want {
				t.Errorf("the CLI config is %q (%v), want %q", got, err, tc.want)
			}
			if kept := strings.Contains(out.String(), cli+": "); tc.existing != nil &&
				(!kept || !strings.Contains(out.String(), "left as it is")) {
				t.Errorf("output does not say the CLI config is left as it is:\n%s", out.String())
			}
			if tc.existing != nil && strings.Contains(out.String(), "wrote "+cli) {
				t.Errorf("the CLI config was written:\n%s", out.String())
			}
		})
	}
}

// A CreateOnly file that another tool creates while configure runs
// (config add, during the interview) is left as it is: configure
// looked before it prompted, but the write checks again. Nothing is
// backed up, and no tempfile is left behind.
func TestCreateOnlyFileCreatedMeanwhileIsLeftAlone(t *testing.T) {
	dir := t.TempDir()
	daemon := filepath.Join(dir, "tdns-mpagent.yaml")
	cli := filepath.Join(dir, "tdns-mpcli.yaml")
	const added = "apiservers:\n  - name: agent\n"
	spec := Spec{
		Paths:        []string{daemon, cli},
		CreateOnly:   []string{cli},
		ReadExisting: func() (any, error) { return nil, nil },
		RunInterview: func(*Prompter, any) (any, error) {
			return nil, os.WriteFile(cli, []byte(added), 0o600)
		},
		RenderAll: func(any) (map[string]string, error) {
			return map[string]string{daemon: "agent: new\n", cli: "cli: new\n"}, nil
		},
	}
	var out strings.Builder
	if err := run(spec, &out, bufio.NewReader(strings.NewReader("yes\n"))); err != nil {
		t.Fatalf("run: %v\n%s", err, out.String())
	}
	if got, _ := os.ReadFile(daemon); string(got) != "agent: new\n" {
		t.Errorf("the daemon config is %q, want it written", got)
	}
	if got, err := os.ReadFile(cli); err != nil || string(got) != added {
		t.Errorf("the CLI config is %q (%v), want %q", got, err, added)
	}
	if !strings.Contains(out.String(), cli+": created meanwhile, left as it is") {
		t.Errorf("output does not say the CLI config is left as it is:\n%s", out.String())
	}
	left, err := filepath.Glob(filepath.Join(dir, "tdns-mpcli.yaml.*"))
	if err != nil || len(left) > 0 {
		t.Errorf("backups or tempfiles left: %v (%v)", left, err)
	}
}

// createFile creates an absent file, with the mode it is given, and
// leaves an existing one as it is; no tempfile stays either way.
func TestCreateFileNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	created, err := createFile(path, "a: 1\n", 0o644)
	if err != nil || !created {
		t.Fatalf("absent: created %v, err %v; want created", created, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("absent: stat %v (%v), want mode 0644", fi, err)
	}
	created, err = createFile(path, "a: 2\n", 0o644)
	if err != nil || created {
		t.Fatalf("present: created %v, err %v; want neither", created, err)
	}
	if got, _ := os.ReadFile(path); string(got) != "a: 1\n" {
		t.Errorf("present: content %q, want the first write's", got)
	}
	if _, err := createFile(path, "a: [\n", 0o644); err == nil {
		t.Errorf("invalid YAML: no error")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "c.yaml.*")); len(left) > 0 {
		t.Errorf("tempfiles left: %v", left)
	}
	private := filepath.Join(dir, "p.yaml")
	if created, err := createFile(private, "a: 1\n", 0o600); err != nil || !created {
		t.Fatalf("private: created %v, err %v; want created", created, err)
	}
	if fi, err := os.Stat(private); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("private: stat %v (%v), want mode 0600", fi, err)
	}
}

func ptr(s string) *string { return &s }

// An Optional path that RenderAll leaves out is left as it is, absent or
// not: the auditor's config when the operator chose no auditor. Any other
// path left out is still refused.
func TestOptionalPathLeftOutIsLeftAlone(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing *string
	}{
		{name: "absent", existing: nil},
		{name: "present", existing: ptr("auditor: old\n")},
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
				Optional:     []string{auditor},
				ReadExisting: func() (any, error) { return nil, nil },
				RunInterview: func(*Prompter, any) (any, error) { return nil, nil },
				RenderAll: func(any) (map[string]string, error) {
					return map[string]string{daemon: "agent: new\n"}, nil
				},
			}
			var out strings.Builder
			if err := run(spec, &out, bufio.NewReader(strings.NewReader("yes\n"))); err != nil {
				t.Fatalf("run: %v\n%s", err, out.String())
			}
			if got, _ := os.ReadFile(daemon); string(got) != "agent: new\n" {
				t.Errorf("the daemon config is %q, want it written", got)
			}
			got, err := os.ReadFile(auditor)
			switch {
			case tc.existing == nil && err == nil:
				t.Errorf("the left-out auditor config was written: %q", got)
			case tc.existing != nil && string(got) != *tc.existing:
				t.Errorf("the left-out auditor config is %q (%v), want it left as it was", got, err)
			}

			// Without Optional, leaving it out is an error.
			spec.Optional = nil
			out.Reset()
			if err := run(spec, &out, bufio.NewReader(strings.NewReader("yes\n"))); err == nil ||
				!strings.Contains(err.Error(), "did not produce content") {
				t.Errorf("run without Optional: err %v, want the missing path refused", err)
			}
		})
	}
}

// RenderFinal's content is what is written, in place of what the preview
// showed, and Private files are created mode 0600. Report runs after the
// write, and after a run with nothing to apply, but not after an abort.
func TestRenderFinalReplacesThePreviewAndReportRuns(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "tdns-mpagent.yaml")
	cli := filepath.Join(dir, "tdns-mpcli.yaml")
	reports := 0
	spec := Spec{
		Paths:        []string{cfg, cli},
		CreateOnly:   []string{cli},
		Private:      []string{cli},
		ReadExisting: func() (any, error) { return nil, nil },
		RunInterview: func(*Prompter, any) (any, error) { return nil, nil },
		RenderAll: func(any) (map[string]string, error) {
			return map[string]string{cfg: "agent: new\n", cli: "pin: (made on apply)\n"}, nil
		},
		RenderFinal: func(any) (map[string]string, error) {
			return map[string]string{cfg: "agent: new\n", cli: "pin: abc\n"}, nil
		},
		Report: func(_ any, w io.Writer) error {
			reports++
			fmt.Fprintln(w, "the report")
			return nil
		},
	}
	var out strings.Builder
	if err := run(spec, &out, bufio.NewReader(strings.NewReader("no\n"))); err != nil {
		t.Fatalf("run: %v\n%s", err, out.String())
	}
	if reports != 0 {
		t.Errorf("an aborted run reported")
	}
	out.Reset()
	if err := run(spec, &out, bufio.NewReader(strings.NewReader("yes\n"))); err != nil {
		t.Fatalf("run: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "+ pin: (made on apply)") {
		t.Errorf("the preview does not show what RenderAll gave:\n%s", out.String())
	}
	if got, _ := os.ReadFile(cli); string(got) != "pin: abc\n" {
		t.Errorf("wrote %q, want what RenderFinal gave", got)
	}
	if fi, err := os.Stat(cli); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the private file: stat %v (%v), want mode 0600", fi, err)
	}
	if fi, err := os.Stat(cfg); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("the other file: stat %v (%v), want mode 0644", fi, err)
	}
	if reports != 1 || !strings.HasSuffix(out.String(), "Done.\nthe report\n") {
		t.Errorf("reports %d, want 1, after Done:\n%s", reports, out.String())
	}
	out.Reset()
	if err := run(spec, &out, bufio.NewReader(strings.NewReader(""))); err != nil {
		t.Fatalf("run: %v\n%s", err, out.String())
	}
	if reports != 2 || !strings.Contains(out.String(), "No changes to apply.\nthe report\n") {
		t.Errorf("reports %d, want 2, after no changes:\n%s", reports, out.String())
	}
}

// A Private file that is not CreateOnly is written mode 0600 when it is
// replaced, as when it is created.
func TestPrivateFileReplacedKeepsMode0600(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "private.yaml")
	if err := os.WriteFile(priv, []byte("old: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	spec := Spec{
		Paths:        []string{priv},
		Private:      []string{priv},
		ReadExisting: func() (any, error) { return nil, nil },
		RunInterview: func(*Prompter, any) (any, error) { return nil, nil },
		RenderAll: func(any) (map[string]string, error) {
			return map[string]string{priv: "new: 1\n"}, nil
		},
	}
	var out strings.Builder
	if err := run(spec, &out, bufio.NewReader(strings.NewReader("yes\n"))); err != nil {
		t.Fatalf("run: %v\n%s", err, out.String())
	}
	if got, _ := os.ReadFile(priv); string(got) != "new: 1\n" {
		t.Errorf("wrote %q, want the new content", got)
	}
	if fi, err := os.Stat(priv); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the replaced private file: stat %v (%v), want mode 0600", fi, err)
	}
}

// A run with no changes to apply still makes the material that is missing
// (GenerateMaterial), with no confirm: the configs name it.
func TestGenerateMaterialRunsWithNoChanges(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "tdns-mpagent.yaml")
	if err := os.WriteFile(cfg, []byte("agent: old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	generated := 0
	spec := Spec{
		Paths:        []string{cfg},
		ReadExisting: func() (any, error) { return nil, nil },
		RunInterview: func(*Prompter, any) (any, error) { return nil, nil },
		RenderAll: func(any) (map[string]string, error) {
			return map[string]string{cfg: "agent: old\n"}, nil
		},
		GenerateMaterial: func(any) error { generated++; return nil },
	}
	var out strings.Builder
	if err := run(spec, &out, bufio.NewReader(strings.NewReader(""))); err != nil {
		t.Fatalf("run: %v\n%s", err, out.String())
	}
	if generated != 1 || !strings.Contains(out.String(), "No changes to apply.") {
		t.Errorf("GenerateMaterial ran %d times, want 1, on a run with no changes:\n%s", generated, out.String())
	}
}
