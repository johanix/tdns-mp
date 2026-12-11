/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Bootstrap-configure library: orchestrator.
 *
 * Apps populate a Spec and call Run. The library handles:
 *
 *   1. read existing configs (Spec.ReadExisting)
 *   2. interview (Spec.RunInterview, using the Prompter)
 *   3. render templates (Spec.RenderAll)
 *   4. diff preview + top-level confirmation
 *   5. live-server gate (Spec.LiveTargets)
 *   6. generation of missing material (Spec.GenerateMaterial), also
 *      on a run with no config change to apply: a key or certificate
 *      deleted since the last run is made again
 *   7. the final rendering (Spec.RenderFinal), for content that names
 *      material the preview could not (a certificate's pin)
 *   8. atomic write + backup of every changed file (a CreateOnly
 *      file is created atomically, never replaced)
 *   9. the report (Spec.Report): what the operator does next
 *
 * State is passed opaquely as `any` — the app owns the shape.
 * The library never inspects it.
 */
package configure

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
)

// Spec describes one app's configure flow. All callbacks receive
// the app-owned state (from ReadExisting, then through Interview).
type Spec struct {
	// Paths is the ordered list of files the flow owns. Iteration
	// order is deterministic for diff output; the first entry
	// usually matches the "primary" role.
	Paths []string

	// ReadExisting is called once at the start to seed the
	// interview with defaults from any existing config files.
	ReadExisting func() (state any, err error)

	// RunInterview drives the prompts. The returned state is
	// passed forward to the render/generate hooks.
	RunInterview func(p *Prompter, seed any) (any, error)

	// RenderAll returns rendered content keyed by Path.
	RenderAll func(state any) (map[string]string, error)

	// LiveTargets returns the ping-gate inputs for each role whose
	// config is about to change. Apps that don't want a gate can
	// return nil.
	LiveTargets func(state any) []LiveTarget

	// GenerateMaterial runs after the top-level confirm and the
	// live-server gate but before the atomic write, and on a run with
	// no changes to apply (no confirm and no gate then: no config
	// changes). Apps call the EnsureXxx helpers here to create missing
	// JOSE keys, TLS certs, etc. Existing files must be left untouched.
	GenerateMaterial func(state any) error

	// CreateOnly are paths of Paths the flow writes only when they do
	// not exist: an existing one is left as it is, whatever RenderAll
	// gives for it, and so is one that appears while the flow runs
	// (the write checks again, atomically). For a file other tools
	// maintain once it is there.
	CreateOnly []string

	// Optional are paths of Paths that RenderAll may leave out of what
	// it returns: one it leaves out is left as it is (absent stays
	// absent). For a file of a role the operator did not choose this
	// run. Any other path RenderAll leaves out is an error.
	Optional []string

	// Private are paths of Paths that are written mode 0600, not 0644,
	// whether created or replaced: files only their owner may write, or
	// read.
	Private []string

	// RenderFinal, when set, renders again after GenerateMaterial, and
	// what it gives is written in place of what the preview showed: for
	// content that names material the flow makes on apply (the pin of a
	// certificate not made yet), which the preview shows as a stand-in.
	// It must give what RenderAll gave for everything else.
	RenderFinal func(state any) (map[string]string, error)

	// Report, when set, is called at the end of a run that applied its
	// changes or had none to apply (not of one the operator aborted):
	// notices about the files left as they are, and the next steps.
	Report func(state any, w io.Writer) error
}

// Run drives the full bootstrap flow.
func Run(spec Spec) error {
	return run(spec, os.Stdout, bufio.NewReader(os.Stdin))
}

// run is the testable body of Run — takes explicit io/reader.
func run(spec Spec, w io.Writer, in *bufio.Reader) error {
	if err := validateSpec(spec); err != nil {
		return err
	}

	fmt.Fprintln(w, "Reading any existing configuration…")
	existing := make(map[string]string, len(spec.Paths))
	keep := map[string]bool{} // CreateOnly paths that exist
	for _, p := range spec.Paths {
		content, err := ReadFileIfExists(p)
		if err != nil {
			return err
		}
		existing[p] = content
		if slices.Contains(spec.CreateOnly, p) {
			// An empty file is there too: Lstat, not the content.
			if _, err := os.Lstat(p); err == nil {
				keep[p] = true
			} else if !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		switch {
		case keep[p]:
			fmt.Fprintf(w, "  %s: %d bytes, left as it is\n", p, len(content))
		case content == "":
			fmt.Fprintf(w, "  %s: (not present)\n", p)
		default:
			fmt.Fprintf(w, "  %s: %d bytes\n", p, len(content))
		}
	}

	seed, err := spec.ReadExisting()
	if err != nil {
		return fmt.Errorf("read existing: %w", err)
	}

	p := &Prompter{In: in, Out: w}
	state, err := spec.RunInterview(p, seed)
	if err != nil {
		return fmt.Errorf("interview: %w", err)
	}

	rendered, err := spec.RenderAll(state)
	if err != nil {
		return fmt.Errorf("render: %w", err)
	}

	changes := make([]FileChange, 0, len(spec.Paths))
	for _, path := range spec.Paths {
		newTxt, ok := rendered[path]
		if !ok && slices.Contains(spec.Optional, path) {
			continue
		}
		if !ok {
			return fmt.Errorf("RenderAll did not produce content for %s; a missing-key here would silently clobber the existing file with empty YAML", path)
		}
		if keep[path] {
			continue
		}
		changes = append(changes, FileChange{
			Path:   path,
			OldTxt: existing[path],
			NewTxt: newTxt,
			// Absent when read, but another tool may create it
			// before the write (config add, while the interview
			// runs): the write replaces no file.
			CreateOnly: slices.Contains(spec.CreateOnly, path),
			Private:    slices.Contains(spec.Private, path),
		})
	}

	if !hasChanges(changes) {
		fmt.Fprintln(w, "\nNo changes to apply.")
		// The configs name material that may have gone since they were
		// written: make what is missing, and only that.
		if spec.GenerateMaterial != nil {
			if err := spec.GenerateMaterial(state); err != nil {
				return fmt.Errorf("generate material: %w", err)
			}
		}
		return report(spec, state, w)
	}
	if !confirmApply(w, in, changes) {
		fmt.Fprintln(w, "\nAborted. No files changed.")
		return nil
	}

	if spec.LiveTargets != nil {
		if err := gateLiveServers(w, in, spec.LiveTargets(state), changes); err != nil {
			fmt.Fprintln(w, "\n"+err.Error())
			return nil
		}
	}

	if spec.GenerateMaterial != nil {
		if err := spec.GenerateMaterial(state); err != nil {
			return fmt.Errorf("generate material: %w", err)
		}
	}

	if spec.RenderFinal != nil {
		final, err := spec.RenderFinal(state)
		if err != nil {
			return fmt.Errorf("render: %w", err)
		}
		for i, c := range changes {
			if !c.Changed() {
				continue
			}
			txt, ok := final[c.Path]
			if !ok {
				return fmt.Errorf("RenderFinal did not produce content for %s, which the preview showed", c.Path)
			}
			changes[i].NewTxt = txt
		}
	}

	if _, err := applyChanges(w, changes); err != nil {
		return fmt.Errorf("apply: %w", err)
	}
	fmt.Fprintln(w, "\nDone.")
	return report(spec, state, w)
}

// hasChanges says whether any of changes moves content.
func hasChanges(changes []FileChange) bool {
	return slices.ContainsFunc(changes, FileChange.Changed)
}

// report runs spec.Report, if any.
func report(spec Spec, state any, w io.Writer) error {
	if spec.Report == nil {
		return nil
	}
	if err := spec.Report(state, w); err != nil {
		return fmt.Errorf("report: %w", err)
	}
	return nil
}

func validateSpec(s Spec) error {
	if len(s.Paths) == 0 {
		return fmt.Errorf("configure.Run: Spec.Paths is empty")
	}
	if s.ReadExisting == nil {
		return fmt.Errorf("configure.Run: Spec.ReadExisting is nil")
	}
	if s.RunInterview == nil {
		return fmt.Errorf("configure.Run: Spec.RunInterview is nil")
	}
	if s.RenderAll == nil {
		return fmt.Errorf("configure.Run: Spec.RenderAll is nil")
	}
	return nil
}
