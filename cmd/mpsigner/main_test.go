/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */

package main

import (
	"testing"

	"github.com/johanix/dnssec-algorithms/registry"
	algs "github.com/johanix/tdns/v2/algorithms"
)

// MLDSA44 is built into every tdns binary, at its IANA codepoint 18, and is
// no row of the registry, so tdns-genalgs does not register it a second time
// (johanix/tdns#760): a DNSKEY this signer emits with it means the same
// algorithm to every server it signs for, PQ-DNSSEC build or not.
func TestMLDSA44IsBuiltIn(t *testing.T) {
	for _, a := range registry.Algorithms {
		if a.Name == "MLDSA44" {
			t.Errorf("the registry this module pins has MLDSA44 as a row (codepoint %d); tdns registers it itself", a.Codepoint)
		}
	}
	if n, ok := algs.AlgorithmNumber("MLDSA44"); !ok || n != 18 {
		t.Errorf("MLDSA44 registered at %d (%v), want tdns's built-in 18", n, ok)
	}
}

// The other PQ-DNSSEC registrations come from tdns-genalgs and the registry,
// so each is at the registry's codepoint, the one every tdns binary uses. The
// expected codepoint is read from the registry this module pins, not written
// here: codepoints have moved before, and generated files left over from an
// older registry checkout are exactly the drift this test is for.
//
// A default build has no algs.list (see algs.list.PQ-DNSSEC) and so no
// PQ-DNSSEC algorithm from the registry: nothing to compare, and the test is
// skipped.
func TestRegistryAlgorithmsAreAtTheRegistryCodepoint(t *testing.T) {
	compared := 0
	for _, a := range registry.Algorithms {
		n, ok := algs.AlgorithmNumber(a.Name)
		if !ok {
			continue
		}
		compared++
		if n != a.Codepoint {
			t.Errorf("%s registered at %d, want the registry's %d: the generated files come from another registry than the one this module pins; run the generate step again", a.Name, n, a.Codepoint)
		}
	}
	if compared == 0 {
		t.Skip("built without the PQ-DNSSEC algorithms: no algs.list, nothing generated (see algs.list.PQ-DNSSEC)")
	}
}
