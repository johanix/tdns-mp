/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * mpcli configure subpackage: the CLI entries and the access files.
 *
 * Once the daemon configs are written, each daemon gets its access file,
 * when it has none, and a complete entry in the CLI config, made by tdns's
 * config add: named after its role, with its command: from the config's
 * service.binary. configure writes no CLI config of its own.
 */
package configure

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	tdns "github.com/johanix/tdns/v2"
	tdnscli "github.com/johanix/tdns/v2/cli"
)

// entryTarget is a daemon whose entry the flow adds: its role, the entry's
// name, and its config.
type entryTarget struct {
	Role   string
	Config string
}

// entryTargets are the daemons of cv, in the order the report names them:
// signer, combiner, agent, and the auditor when there is one.
func entryTargets(cv CoordinatedValues, l fsLayout) []entryTarget {
	t := []entryTarget{
		{"signer", l.mpsigner()},
		{"combiner", l.mpcombiner()},
		{"agent", l.mpagent()},
	}
	if cv.Auditor.Identity != "" {
		t = append(t, entryTarget{"auditor", l.mpauditor()})
	}
	return t
}

// entryOutcome is what the flow did for one daemon.
type entryOutcome struct {
	Target      entryTarget
	Access      string // its access file
	AccessMade  bool   // written now, as it was missing
	Res         *tdnscli.AddResult
	Err         error
	AccessError error
	// Check is config check's verdict on an entry that was there
	// already, when it has a problem: configure leaves it as it is.
	Check string
}

// entryName is the name of the daemon's entry: the one config add kept,
// or the one it added, named after the role.
func (o entryOutcome) entryName() string {
	switch {
	case o.Res != nil && o.Res.AlreadyKnown != "":
		return o.Res.AlreadyKnown
	case o.Res != nil && o.Res.Entry.Name != "":
		return o.Res.Entry.Name
	}
	return o.Target.Role
}

// enrolStep is the command that enrols the operator's client certificate
// with the daemon, when that is still to do; "" when it is not. A new
// entry's is config add's. A kept entry's is config add's when that is
// --cert (the entry has no pins), and otherwise the enrolment when the
// daemon's access file lists no client: an earlier run's enrolment never
// done. config add's --repin, for a kept entry, is a change, not a step.
func (o entryOutcome) enrolStep(cliConfig string) string {
	switch {
	case o.Res.AlreadyKnown == "":
		return o.Res.Update
	case slices.Contains(strings.Fields(o.Res.Update), "--cert"):
		return o.Res.Update
	}
	af, err := tdns.LoadAccessFile(o.Access)
	if err != nil || len(af.Clients) > 0 {
		return ""
	}
	return enrolCommand(cliConfig, o.entryName())
}

// entryOptions say where the entries go and how config add is run.
type entryOptions struct {
	Ctx       context.Context
	CliConfig string
	// Root is the CLI's command tree, for config add's checks of a name
	// against the command words; nil checks nothing.
	Root *cobra.Command
}

// addEntries writes each daemon's access file when it has none and adds
// its entry with config add, then reports, verdict first. One daemon's
// failure does not stop the others; the error says how many failed.
func addEntries(w io.Writer, cv CoordinatedValues, l fsLayout, o entryOptions) error {
	// config add creates the CLI config, not its directory.
	if err := os.MkdirAll(filepath.Dir(o.CliConfig), 0o755); err != nil {
		return fmt.Errorf("the CLI config's directory: %w", err)
	}
	var outs []entryOutcome
	for _, t := range entryTargets(cv, l) {
		out := entryOutcome{Target: t}
		out.Access, out.AccessMade, out.AccessError = ensureAccessFile(t, o.CliConfig)
		if out.AccessError == nil {
			add := tdnscli.AddOptions{Ctx: o.Ctx, CliConfig: o.CliConfig, DaemonConfig: t.Config, Name: t.Role}
			add.CommandWordTaken, add.CommandExists = treeLookups(o.Root)
			out.Res, out.Err = tdnscli.AddDaemonConfig(add)
			// The access file comes first (a running daemon enrols
			// into its access file, and never creates one), so it
			// names the role; config add may keep an entry by
			// another name.
			if out.AccessMade && out.Err == nil {
				out.AccessError = nameInAccessFile(out.Access, t, out.entryName(), o.CliConfig)
			}
		}
		outs = append(outs, out)
	}
	if err := checkKnownEntries(outs, o); err != nil {
		return err
	}
	return reportEntries(w, o.CliConfig, outs)
}

// checkKnownEntries runs config check on each entry that was there
// already, which config add leaves as it is: one an earlier configure
// wrote may lack what an entry needs now (its command:, say). The fix is
// config check's, and the operator's to run.
func checkKnownEntries(outs []entryOutcome, o entryOptions) error {
	var known []int
	for i, out := range outs {
		if out.Res != nil && out.Res.AlreadyKnown != "" {
			known = append(known, i)
		}
	}
	if len(known) == 0 {
		return nil
	}
	body, err := os.ReadFile(o.CliConfig)
	if err != nil {
		return err
	}
	var f struct {
		Apiservers []tdnscli.ApiDetails `yaml:"apiservers"`
	}
	if err := yaml.Unmarshal(body, &f); err != nil {
		return fmt.Errorf("%s: %w", o.CliConfig, err)
	}
	root := o.Root
	if root == nil {
		root = &cobra.Command{Use: tdnscli.ToolName}
	}
	for _, i := range known {
		for _, e := range f.Apiservers {
			if e.Name != outs[i].Res.AlreadyKnown {
				continue
			}
			var buf strings.Builder
			if tdnscli.CheckCliConfig(&buf, root, o.CliConfig, []tdnscli.ApiDetails{e}, nil) > 0 {
				// Its first line names the file and counts the
				// problems, which the report says otherwise.
				_, rest, _ := strings.Cut(buf.String(), "\n")
				outs[i].Check = strings.TrimSpace(rest)
			}
		}
	}
	return nil
}

// ensureAccessFile writes the access file of the daemon of t when it has
// none: no client yet, with a comment that says how the operator's client
// certificate is enrolled once the daemon runs. An existing one is left as
// it is. The daemon never creates it, and without it takes no TLS client.
func ensureAccessFile(t entryTarget, cliConfig string) (path string, made bool, err error) {
	v, err := tdns.ReadDaemonConfigView(t.Config, false)
	if err != nil {
		return "", false, err
	}
	path = v.ApiServer.AccessFile
	switch _, err := os.Lstat(path); {
	case err == nil:
		return path, false, nil
	case !errors.Is(err, fs.ErrNotExist):
		return path, false, err
	}
	made, err = createFile(path, accessFileText(t, t.Role, cliConfig))
	return path, made, err
}

// nameInAccessFile makes the access file at path, which configure has
// just written naming the entry after the role of t, name the entry
// called name instead. A file that is no longer what configure wrote
// (the daemon wrote it since, with an enrolment) is left as it is.
func nameInAccessFile(path string, t entryTarget, name, cliConfig string) error {
	if name == t.Role {
		return nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if string(body) != accessFileText(t, t.Role, cliConfig) {
		return nil
	}
	return os.WriteFile(path, []byte(accessFileText(t, name, cliConfig)), 0)
}

// accessFileText is the access file configure writes for the daemon of t,
// whose entry is called entry.
func accessFileText(t entryTarget, entry, cliConfig string) string {
	return "# The network clients of the daemon whose config is\n" +
		"#    " + t.Config + "\n" +
		"# Each is a client certificate, known by its SPKI pin, with a role:\n" +
		"# read-only or read-write. With no client listed, no one reaches the\n" +
		"# daemon's TCP API; tdns-mpcli, as root on this host, uses its local\n" +
		"# admin socket and needs no entry here.\n" +
		"#\n" +
		"# Once the daemon runs, this enrols your client certificate (the\n" +
		"# daemon writes this file again, with your entry):\n" +
		"#    " + enrolCommand(cliConfig, entry) + "\n" +
		"clients: []\n"
}

// enrolCommand is the command that enrols the operator's client
// certificate with the daemon whose entry is called entry.
func enrolCommand(cliConfig, entry string) string {
	return cliFor(cliConfig) + " config update " + shellQuote(entry) + " --cert"
}

// cliFor is the tdns-mpcli command line for the CLI config cfg: with
// --config when it is not the default.
func cliFor(cfg string) string {
	if cfg == "" || cfg == tdnscli.DefaultCliConfigFile {
		return tdnscli.ToolName
	}
	return tdnscli.ToolName + " --config " + shellQuote(cfg)
}

// reShellSafe matches a word a POSIX shell takes as it stands: no
// expansion, no splitting, no operator. As tdns's config add has it.
var reShellSafe = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,-]+$`)

// shellQuote is s as one shell word: as it stands when that is safe,
// single-quoted otherwise, so that a command pasted into a shell runs as
// printed.
func shellQuote(s string) string {
	if reShellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// treeLookups are config add's checks against the command tree under
// root: whether a name is a command word, and whether a command exists.
func treeLookups(root *cobra.Command) (func(string) bool, func(...string) bool) {
	if root == nil {
		return nil, nil
	}
	find := func(parent *cobra.Command, word string) *cobra.Command {
		for _, c := range parent.Commands() {
			if c.Name() == word || c.HasAlias(word) {
				return c
			}
		}
		return nil
	}
	return func(n string) bool { return find(root, n) != nil },
		func(words ...string) bool {
			c := root
			for _, w := range words {
				if c = find(c, w); c == nil {
					return false
				}
			}
			return true
		}
}

// reportEntries says, per daemon and verdict first, what became of its
// entry and access file, then what to do next: start each daemon, then
// enrol the client certificate with it. At most 72 columns, but for long
// paths.
func reportEntries(w io.Writer, cliConfig string, outs []entryOutcome) error {
	failed := 0
	fmt.Fprintf(w, "\nThe CLI config %s:\n", cliConfig)
	for _, o := range outs {
		role := o.Target.Role
		switch {
		case o.AccessError != nil:
			failed++
			fmt.Fprintf(w, "  %s: FAILURE: its access file: %v\n", role, o.AccessError)
			continue
		case o.Err != nil:
			failed++
			fmt.Fprintf(w, "  %s: FAILURE: no entry added:\n%s\n", role, indent(o.Err.Error(), 4))
		case o.Check != "":
			failed++
			fmt.Fprintf(w, "  %s: FAILURE: its entry %s is there already, and\n    left as it is, but config check finds:\n%s\n", role, o.Res.AlreadyKnown, indent(o.Check, 4))
		case o.Res.AlreadyKnown != "":
			fmt.Fprintf(w, "  %s: ok, its entry is there already (%s)\n", role, o.Res.AlreadyKnown)
		default:
			fmt.Fprintf(w, "  %s: ok, entry added\n", role)
		}
		if o.AccessMade {
			fmt.Fprintf(w, "    wrote its access file %s\n", o.Access)
		}
		if o.Res != nil {
			for _, n := range o.Res.Notes {
				fmt.Fprintf(w, "%s\n", indent("Note: "+n, 4))
			}
		}
	}

	var start, enrol []string
	for _, o := range outs {
		if o.Res == nil || o.Err != nil || o.Check != "" {
			continue
		}
		// The entry's name is its command word, also when config add
		// kept one by another name than the role's.
		if !o.Res.Running {
			start = append(start, cliFor(cliConfig)+" "+shellQuote(o.entryName())+" daemon start")
		}
		if c := o.enrolStep(cliConfig); c != "" {
			enrol = append(enrol, c)
		}
	}
	if len(start) > 0 {
		fmt.Fprintf(w, "\nStart the daemons:\n")
		for _, c := range start {
			fmt.Fprintf(w, "   %s\n", c)
		}
	}
	if len(enrol) > 0 {
		lead := "Then enrol your client certificate with each, for the TCP API:"
		if len(start) == 0 {
			lead = "Enrol your client certificate with each, for the TCP API:"
		}
		fmt.Fprintf(w, "\n%s\n", lead)
		for _, c := range enrol {
			fmt.Fprintf(w, "   %s\n", c)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d daemons have no complete entry; the files written stay", failed, len(outs))
	}
	return nil
}

// indent is s with each line indented by n spaces.
func indent(s string, n int) string {
	pad := strings.Repeat(" ", n)
	return pad + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n"+pad)
}
