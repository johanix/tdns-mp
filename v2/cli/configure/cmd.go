/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * mpcli configure subpackage: cobra command + wiring.
 *
 * NewMweCmd is exported for cmd/mpcli/shared_cmds.go, which mounts it
 * as "config mwe".
 * Both the role-specific logic (types, YAML parsers, interview
 * flow, templates) and the generic plumbing (prompts, diff,
 * atomic write, live-ping over the local admin socket, generation
 * of JOSE keys and TLS certificates) live here in this package.
 */
package configure

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"github.com/spf13/cobra"

	tdnscli "github.com/johanix/tdns/v2/cli"
)

// NewMweCmd is tdns-mpcli's "config mwe", mounted under the config
// command tdns makes (NewCliConfigCmd): a complete provider on this host.
func NewMweCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "mwe",
		Short: "Write a complete provider configuration on this host",
		Long: `Writes a complete provider configuration on this host, under
/etc/tdns: the configs of tdns-mpsigner, tdns-mpcombiner, tdns-mpagent
and, if you want one, tdns-mpauditor; their keys and certificates; the
example zone mptest.example., which the provider loads, signs and
serves; each daemon's access file; and an entry for each daemon in the
CLI config. It says so first, and asks before it does anything.

Each daemon config names its binary (service.binary), in the directory
you give; the binaries must be there. Each entry is made by "config
add": named after its role (signer, combiner, agent, auditor), with
its command: from service.binary. As root on this host, tdns-mpcli
reaches each daemon over its local admin socket; for the TCP API,
enrol your client certificate once the daemon runs:

   tdns-mpcli config update <role> --cert

Safe to run again: existing values are the defaults, and existing
keys, certificates, access files, the example zone and entries are
left as they are. A running daemon's config is replaced only when you
confirm it.

There is no --role: a tdns-mp daemon does not run alone, so config
mwe makes all of them. It writes under /etc/tdns, so it runs as root.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("role") {
				cmd.SilenceUsage = true // the refusal says what to run
				return errors.New(roleRefusal)
			}
			return runConfigureCmd(cmd, args)
		},
	}
	// Taken only to refuse it, saying why: tdns-cli's config mwe has one.
	c.Flags().String("role", "", "not taken: config mwe makes every daemon")
	_ = c.Flags().MarkHidden("role")
	return c
}

// roleRefusal is config mwe's answer to --role.
const roleRefusal = `config mwe takes no --role: a tdns-mp daemon does not run
alone. config mwe makes the whole provider, every daemon at once:
   tdns-mpcli config mwe`

// mweIntro is what config mwe will do, said before it asks anything.
func mweIntro(cliConfig string) string {
	return `config mwe writes a complete provider configuration on this host:

  - in /etc/tdns, the configs of tdns-mpsigner, tdns-mpcombiner,
    tdns-mpagent and, if you want one, tdns-mpauditor
  - their keys and certificates, where missing
  - each daemon's access file, where missing
  - the example zone mptest.example., where missing
  - an entry for each daemon in the CLI config
       ` + cliConfig + `

It asks some questions first, and shows each change to a file before
it writes any. Existing values are the defaults; existing keys,
certificates, access files, the example zone and entries stay as they
are.`
}

func runConfigureCmd(cmd *cobra.Command, args []string) error {
	cliConfig := tdnscli.DefaultCliConfigFile
	if f := cmd.Flag("config"); f != nil && f.Changed {
		cliConfig = f.Value.String()
	}
	if err := checkWritable(defaultLayout.ConfigDir, filepath.Dir(cliConfig)); err != nil {
		return err
	}
	return Run(Spec{
		Paths: allConfigPaths(),
		// The auditor's config is generated only when one is asked for.
		Optional: []string{pathMpauditor},
		Intro:    mweIntro(cliConfig),

		ReadExisting: func() (any, error) {
			return readExistingCoordinated()
		},

		RunInterview: func(p *Prompter, seed any) (any, error) {
			return runInterview(p, seed.(CoordinatedValues)), nil
		},

		RenderAll: func(state any) (map[string]string, error) {
			return renderAll(state.(CoordinatedValues))
		},

		LiveTargets: func(state any) []LiveTarget {
			return liveTargetsFor(state.(CoordinatedValues))
		},

		GenerateMaterial: func(state any) error {
			return generateMissingMaterial(state.(CoordinatedValues), defaultLayout)
		},

		AfterApply: func(state any) error {
			return addEntries(os.Stdout, state.(CoordinatedValues), defaultLayout,
				entryOptions{Ctx: cmd.Context(), CliConfig: cliConfig, Root: cmd.Root()})
		},
	})
}

// checkWritable refuses, before any question, a run that could not write
// its files: the daemon configs, keys and certificates under dirs[0], and
// the CLI config in dirs[1]. A directory that is not there yet is judged
// by the nearest one above it that is, where it would be made.
func checkWritable(dirs ...string) error {
	for _, d := range dirs {
		for {
			if _, err := os.Stat(d); err == nil || filepath.Dir(d) == d {
				break
			}
			d = filepath.Dir(d)
		}
		if err := syscall.Access(d, 0x2); err != nil { // W_OK
			return fmt.Errorf("cannot write in %s (%v); this writes the daemon configs and the CLI config there, so run it as root. Nothing was asked or written", d, err)
		}
	}
	return nil
}

// liveTargetsFor lists the daemons whose configs the flow may
// replace, for the live-server gate.
// Each is probed on the local admin socket its config on disk names
// (the running daemon's), so the paths are the configs themselves.
func liveTargetsFor(cv CoordinatedValues) []LiveTarget {
	targets := []LiveTarget{
		{Role: "mpagent", Path: pathMpagent},
		{Role: "mpsigner", Path: pathMpsigner},
		{Role: "mpcombiner", Path: pathMpcombiner},
	}
	if cv.Auditor.Identity != "" {
		targets = append(targets, LiveTarget{Role: "mpauditor", Path: pathMpauditor})
	}
	return targets
}

// generateMissingMaterial generates any missing JOSE keypairs, TLS
// certs and the example zone file. Existing files are left untouched.
func generateMissingMaterial(cv CoordinatedValues, l fsLayout) error {
	paths := makeRolePaths(cv.Global.KeysDir, cv.Global.CertsDir)

	roles := []struct {
		label    string
		privKey  string
		certFile string
		keyFile  string
		identity string
	}{
		{"agent", paths.AgentJosePriv, paths.AgentCert, paths.AgentKey, cv.Agent.Identity},
		{"signer", paths.SignerJosePriv, paths.SignerCert, paths.SignerKey, cv.Signer.Identity},
		{"combiner", paths.CombinerJosePriv, paths.CombinerCert, paths.CombinerKey, cv.Combiner.Identity},
	}
	if cv.Auditor.Identity != "" {
		roles = append(roles, struct {
			label    string
			privKey  string
			certFile string
			keyFile  string
			identity string
		}{"auditor", paths.AuditorJosePriv, paths.AuditorCert, paths.AuditorKey, cv.Auditor.Identity})
	}

	for _, role := range roles {
		pub, keyID, gen, err := EnsureJoseKeypair(role.privKey)
		if err != nil {
			return fmt.Errorf("%s jose: %w", role.label, err)
		}
		if gen {
			fmt.Printf("  generated %s JOSE keypair (KeyID %s)\n    priv: %s\n    pub:  %s\n",
				role.label, keyID, role.privKey, pub)
		}
		certGen, err := EnsureTLSCert(role.certFile, role.keyFile, role.identity, net.JoinHostPort(cv.Global.PublicIP, "0"))
		if err != nil {
			return fmt.Errorf("%s tls: %w", role.label, err)
		}
		if certGen {
			fmt.Printf("  generated %s TLS cert/key\n    cert: %s\n    key:  %s\n",
				role.label, role.certFile, role.keyFile)
		}
	}

	zoneGen, err := ensureExampleZone(cv, l, os.Stdout)
	if err != nil {
		return fmt.Errorf("example zone: %w", err)
	}
	if zoneGen {
		fmt.Printf("  generated example zone %s\n    file: %s\n", exampleZone, l.exampleZoneFile())
	}
	return nil
}
