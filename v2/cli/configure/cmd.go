/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * mpcli configure subpackage: cobra command + wiring.
 *
 * Cmd is exported for registration from cmd/mpcli/shared_cmds.go.
 * Both the role-specific logic (types, YAML parsers, interview
 * flow, templates) and the generic plumbing (prompts, diff,
 * atomic write, live-ping over the local admin socket, generation
 * of JOSE keys and TLS certificates) live here in this package.
 */
package configure

import (
	"fmt"
	"io"
	"net"
	"os"

	"github.com/spf13/cobra"
)

// Cmd is the `tdns-mpcli configure` cobra command.
var Cmd = &cobra.Command{
	Use:   "configure",
	Short: "Interactive bootstrap for tdns-mp config files",
	Long: `Interview the user and emit coordinated configs for
tdns-mpagent, tdns-mpsigner, tdns-mpcombiner, tdns-mpcli and,
optionally, tdns-mpauditor under /etc/tdns/, plus the example
zone mptest.example. that the generated stack loads, signs
and serves.

The generated CLI config has one entry per daemon (signer,
combiner, agent, auditor), with its role, its config and its
management API over TCP: the address the API listens on (the
internal IP and API port), and the pin of the daemon's API
certificate. tdns-mpcli run as root on this host reaches the
daemon over the local admin socket its config names; with
--tcp (or where the socket cannot be used), over TCP,
presenting the client certificate <certs dir>/client.crt
(made when it is not there, as "tdns-mpcli client init" makes
one). With an internal IP other than loopback, a comment
beside each baseurl: gives the public IP's URL, for a copy of
the file on another host once the public IP reaches the API;
with the default 127.0.0.1, no other host reaches the APIs.
The internal IP is one address of this host: 0.0.0.0 and ::
are refused.

Safe to re-run: existing values become the prompt defaults,
and existing keys, certificates and the example zone file
are left alone; missing ones are made, also on a run that
changes no config. Live servers (those that answer a ping on
their local admin socket) must be explicitly confirmed before
their config is replaced.

tdns-mpcli.yaml is written only when it does not exist yet,
mode 0600. Once it does, "tdns-mpcli config add" and "config
update" maintain it, and configure leaves it alone, saying what
it would have put in it that it lacks.

Network access is set up but switched off: each daemon gets an
access file (<its config>-access.yaml, mode 0600, written only
when it does not exist) with the client certificate's pin in a
commented-out client. The run ends with how to switch it on.`,
	RunE: runConfigureCmd,
}

func runConfigureCmd(cmd *cobra.Command, args []string) error {
	return Run(configureSpec(defaultLayout))
}

// configureSpec is the configure flow over layout l: defaultLayout for
// the command, a temporary tree for the tests.
func configureSpec(l fsLayout) Spec {
	return Spec{
		Paths: l.configPaths(),
		// config add and config update maintain it once it exists:
		// replacing it would undo what they wrote.
		// So do the daemons' access files, which the daemons write
		// themselves (tdns-mpcli <name> client add) and the operator
		// edits.
		CreateOnly: append([]string{l.mpcli()}, l.accessFiles()...),
		// Rendered only with an auditor: without one, an auditor
		// config and access file are neither written nor touched.
		Optional: []string{l.mpauditor(), l.accessFile(l.mpauditor())},
		// The CLI config names the client certificate's key, as config
		// add's does; who may write an access file may grant access.
		Private: append([]string{l.mpcli()}, l.accessFiles()...),

		ReadExisting: func() (any, error) {
			return readExistingCoordinated(l)
		},

		RunInterview: func(p *Prompter, seed any) (any, error) {
			return runInterview(p, seed.(CoordinatedValues), l)
		},

		RenderAll: func(state any) (map[string]string, error) {
			return renderAllIn(state.(CoordinatedValues), l)
		},

		// The CLI config's pins are the pins of the API certificates,
		// and the access files' the client certificate's, which a first
		// run makes on apply.
		RenderFinal: func(state any) (map[string]string, error) {
			return renderFinalIn(state.(CoordinatedValues), l)
		},

		Report: func(state any, w io.Writer) error {
			return reportNetworkAccess(state.(CoordinatedValues), l, w)
		},

		LiveTargets: func(state any) []LiveTarget {
			return liveTargetsFor(state.(CoordinatedValues), l)
		},

		GenerateMaterial: func(state any) error {
			return generateMissingMaterial(state.(CoordinatedValues), l)
		},
	}
}

// liveTargetsFor lists the daemons whose configs the flow may
// replace, for the live-server gate. mpcli itself is not a server.
// Each is probed on the local admin socket its config on disk names
// (the running daemon's), so the paths are the configs themselves.
func liveTargetsFor(cv CoordinatedValues, l fsLayout) []LiveTarget {
	targets := []LiveTarget{
		{Role: "mpagent", Path: l.mpagent()},
		{Role: "mpsigner", Path: l.mpsigner()},
		{Role: "mpcombiner", Path: l.mpcombiner()},
	}
	if cv.Auditor.Identity != "" {
		targets = append(targets, LiveTarget{Role: "mpauditor", Path: l.mpauditor()})
	}
	return targets
}

// generateMissingMaterial generates any missing JOSE keypairs, TLS
// certs, the client certificate and the example zone file. Existing
// files are left untouched.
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

	clientCert, clientKey := clientCertPaths(cv.Global.CertsDir)
	pin, clientGen, err := EnsureClientCert(clientCert, clientKey, accessClientName)
	if err != nil {
		return fmt.Errorf("client certificate: %w", err)
	}
	if clientGen {
		fmt.Printf("  generated the client certificate tdns-mpcli presents over TCP\n    cert: %s\n    key:  %s\n    pin:  %s\n",
			clientCert, clientKey, pin)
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
