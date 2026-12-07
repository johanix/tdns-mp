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

func ptr(s string) *string { return &s }
