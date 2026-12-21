/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package configure

import (
	"strings"
	"testing"
)

// config mwe refuses --role, saying why and what to run, before it does
// or asks anything.
func TestMweRefusesRole(t *testing.T) {
	c := NewMweCmd()
	c.SetArgs([]string{"--role", "signer"})
	c.SilenceUsage, c.SilenceErrors = true, true
	err := c.Execute()
	if err == nil || err.Error() != roleRefusal {
		t.Fatalf("config mwe --role signer: %v", err)
	}
	if !strings.Contains(roleRefusal, "   tdns-mpcli config mwe") {
		t.Errorf("the refusal names no command: %q", roleRefusal)
	}
	if f := c.Flags().Lookup("role"); f == nil || !f.Hidden {
		t.Errorf("--role is not a hidden flag: %+v", f)
	}
}

// What config mwe says is at most 72 columns wide.
func TestMweTextIsNarrow(t *testing.T) {
	c := NewMweCmd()
	for name, text := range map[string]string{
		"intro":   mweIntro("/etc/tdns/tdns-mpcli.yaml"),
		"long":    c.Long,
		"refusal": roleRefusal,
	} {
		for _, line := range strings.Split(text, "\n") {
			if len(line) > 72 {
				t.Errorf("%s: %d columns: %q", name, len(line), line)
			}
		}
	}
}
