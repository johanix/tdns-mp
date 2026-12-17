/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * mpcli configure subpackage: interview flow.
 *
 * Prompts:
 *   global:      keys dir, certs dir, binaries dir, public IP, internal IP
 *   identities:  agent, signer, combiner, and optionally auditor
 *   agent zone:  NS names and NOTIFY targets of the agent's identity zone
 *
 * Port assignment is deterministic (see constants below) and
 * shown as a table. The user accepts or proceeds and edits
 * afterwards — there is no per-port prompt loop.
 */
package configure

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// Defaults used when a prompt has no seed value (first run).
const (
	defaultKeysDir    = "/etc/tdns/keys"
	defaultCertsDir   = "/etc/tdns/certs"
	defaultPublicIP   = "127.0.0.1"
	defaultInternalIP = "127.0.0.1"
)

// Built-in port layout (same box, all four roles).
const (
	signerDnsPort   = 8053
	signerDns53Port = 53
	signerApiPort   = 7053

	combinerDnsPort = 8055
	combinerApiPort = 7055

	agentDnsPort     = 8054
	agentApiPort     = 7054
	agentSyncApiPort = 9054

	auditorDnsPort     = 8056
	auditorApiPort     = 7056
	auditorSyncApiPort = 9056
)

// runInterview walks the minimum prompt set. `current` seeds
// defaults; on first run pass a zero CoordinatedValues.
func runInterview(p *Prompter, current CoordinatedValues) CoordinatedValues {
	out := current

	fmt.Fprintln(p.Out, "\n=== Global ===")
	// The directories are kept clean: "/usr/local/libexec/" would
	// otherwise give service.binary a double slash.
	out.Global.KeysDir = filepath.Clean(p.Ask("keys directory", OrDefault(current.Global.KeysDir, defaultKeysDir), AbsDir))
	out.Global.CertsDir = filepath.Clean(p.Ask("certs directory", OrDefault(current.Global.CertsDir, defaultCertsDir), AbsDir))
	// The daemon binaries: no default on a first run, as nothing in a
	// config is a default. A re-run offers the existing configs' directory.
	if len(current.Global.binDirs) > 1 {
		fmt.Fprintf(p.Out, "  the existing configs name binaries in %s; offering the first\n", strings.Join(current.Global.binDirs, ", "))
	}
	out.Global.BinDir = filepath.Clean(p.Ask("directory of the daemon binaries (tdns-mpsigner, tdns-mpcombiner, tdns-mpagent)", current.Global.BinDir, binDirWith(coreDaemons...)))
	out.Global.PublicIP = p.Ask("public IP (advertised to peers, in TLS certs and in the example zone)", OrDefault(current.Global.PublicIP, defaultPublicIP), ipLiteral)

	// InternalIP is what each role binds and what the roles dial each other on.
	// On a same-host deployment 127.0.0.1 is correct; on AWS EC2 / multi-host
	// setups the operator must supply a private IP that is actually on the
	// local interface (the public IP often is not).
	internalSeed := OrDefault(current.Global.InternalIP, defaultInternalIP)
	out.Global.InternalIP = p.Ask("internal IP (bind address + inter-role dial target; 127.0.0.1 for single-host)", internalSeed, ipLiteral)

	fmt.Fprintln(p.Out, "\n=== Identities ===")
	out.Agent.Identity = p.AskIdentity("agent identity", current.Agent.Identity)
	out.Signer.Identity = p.AskIdentity("signer identity", current.Signer.Identity)
	out.Combiner.Identity = p.AskIdentity("combiner identity", current.Combiner.Identity)

	// Port 53 may be another nameserver's: then the signer is a hidden
	// master, on its own port only.
	out.Signer.Port53 = p.AskYesNo(fmt.Sprintf("\nsigner also serves DNS on port %d? (no: a hidden master, on port %d only)", signerDns53Port, signerDnsPort), current.Signer.Port53)

	// Optional auditor role. The auditor is a read-only MP
	// participant — it joins gossip and observes signaling but
	// never contributes zone data. Default to yes on re-runs where
	// an auditor identity is already on disk; default to no on
	// first run so the common three-role setup stays minimal.
	auditorDefault := current.Auditor.Identity != ""
	out.Auditor.Identity = ""
	for p.AskYesNo("\nAlso generate a tdns-mpauditor config?", auditorDefault) {
		// Its binary is in the same directory, checked only now that it
		// is asked for.
		if err := binDirWith("tdns-mpauditor")(out.Global.BinDir); err != nil {
			fmt.Fprintf(p.Out, "  cannot: %v\n", err)
			auditorDefault = false
			continue
		}
		out.Auditor.Identity = p.AskIdentity("auditor identity", current.Auditor.Identity)
		break
	}

	// The agent has an auto-created zone (the agent identity itself, e.g.
	// agent.hare.mp.axfr.net.). The two prompts below configure that
	// zone's published NS RDATA and the downstream secondaries it
	// NOTIFYs. Both are optional and can be edited later in the YAML.
	fmt.Fprintln(p.Out, "\n=== Agent auto-zone ===")
	nsSeed := strings.Join(current.Agent.LocalNameservers, " ")
	nsAns := p.Ask("nameservers for agent zone (FQDNs published as NS records; whitespace-separated, blank ok)", nsSeed, fqdnList)
	out.Agent.LocalNameservers = parseFqdnList(nsAns)
	notifySeed := strings.Join(current.Agent.LocalNotify, " ")
	notifyAns := p.Ask("notify addresses for agent zone (IP:port of each secondary, the only addresses allowed to transfer it; whitespace-separated, blank ok)", notifySeed, ipPortList)
	out.Agent.LocalNotify = parseHostPortList(notifyAns)

	showPortTable(p.Out, out.Auditor.Identity != "", out.Signer.Port53)
	fmt.Fprintf(p.Out, "\nExample zone: %s, this provider's label %q\n  (zone file %s, written only if absent)\n",
		exampleZone, providerLabel(out.Agent.Identity), defaultLayout.exampleZoneFile())
	if !p.AskYesNo("\nAccept these defaults?", true) {
		fmt.Fprintln(p.Out, "OK — these defaults will be used now; edit the generated configs afterwards to change them.")
	}
	return out
}

// coreDaemons are the daemons every provider runs; the auditor is asked
// for apart.
var coreDaemons = []string{"tdns-mpsigner", "tdns-mpcombiner", "tdns-mpagent"}

// binDirWith accepts an absolute directory that holds each of programs as
// an executable regular file: what each daemon config's service.binary
// will name, and daemon start will run.
func binDirWith(programs ...string) Validator {
	return func(dir string) error {
		if err := AbsDir(dir); err != nil {
			return err
		}
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
		for _, prog := range programs {
			path := filepath.Join(dir, prog)
			fi, err := os.Stat(path)
			switch {
			case err != nil:
				return fmt.Errorf("%s does not exist", path)
			case !fi.Mode().IsRegular():
				return fmt.Errorf("%s is not a file", path)
			case fi.Mode().Perm()&0o111 == 0:
				return fmt.Errorf("%s is not executable", path)
			}
		}
		return nil
	}
}

// fqdnList accepts whitespace-separated FQDN-like tokens. Empty is
// allowed. Each token must look like a domain name; a trailing dot
// is added automatically by parseFqdnList.
func fqdnList(s string) error {
	for _, tok := range strings.Fields(s) {
		// dns.IsDomainName accepts both fqdn and partial; we
		// only need a coarse check that it is not garbage.
		if _, ok := dns.IsDomainName(tok); !ok {
			return fmt.Errorf("%q is not a valid domain name", tok)
		}
	}
	return nil
}

// parseFqdnList splits whitespace-separated input into FQDNs (with
// trailing dots added if missing).
func parseFqdnList(s string) []string {
	tokens := strings.Fields(s)
	out := make([]string, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, dns.Fqdn(t))
	}
	return out
}

// ipPortList accepts whitespace-separated IP:port tokens. Empty is
// allowed. A hostname is refused: the agent grants the notify addresses
// transfer of its zone, its transfer ACL takes addresses, and it refuses
// to start with a notify entry that is not one.
func ipPortList(s string) error {
	for _, tok := range strings.Fields(s) {
		if err := HostPort(tok); err != nil {
			return fmt.Errorf("%q: %v", tok, err)
		}
		host, _, _ := net.SplitHostPort(tok)
		if net.ParseIP(host) == nil {
			return fmt.Errorf("%q: %s is not an IP address (the zone's transfer ACL takes addresses)", tok, host)
		}
	}
	return nil
}

// parseHostPortList splits whitespace-separated input into IP:port
// strings, returning them as-is (already validated by ipPortList).
func parseHostPortList(s string) []string {
	return strings.Fields(s)
}

// ipLiteral rejects non-IP input. Used by both the PublicIP and
// InternalIP prompts; accepting hostnames here would silently
// produce invalid entries in fields that expect IPs (cert SANs,
// listen addresses for binds). Users who want a hostname can edit
// the generated configs afterwards.
func ipLiteral(s string) error {
	if err := NonEmpty("IP address")(s); err != nil {
		return err
	}
	if net.ParseIP(s) == nil {
		return fmt.Errorf("%q is not an IP literal (hostnames not accepted here)", s)
	}
	return nil
}

// showPortTable prints the fixed port layout so the user knows
// what is about to be baked in. The auditor row is included only
// when the auditor role was opted into in the interview, and the
// signer's port 53 only when it serves there.
func showPortTable(w io.Writer, withAuditor, port53 bool) {
	signerDns := strconv.Itoa(signerDnsPort)
	if port53 {
		signerDns += ", " + strconv.Itoa(signerDns53Port)
	}
	fmt.Fprintln(w, "\nPort layout (same-box defaults):")
	fmt.Fprintf(w, "   %-17s %-12s %-10s %s\n", "role", "DNS", "mgmt API", "sync API")
	fmt.Fprintf(w, "   %-17s %-12s %-10d %s\n", "tdns-mpsigner", signerDns, signerApiPort, "-")
	fmt.Fprintf(w, "   %-17s %-12d %-10d %s\n", "tdns-mpcombiner", combinerDnsPort, combinerApiPort, "-")
	fmt.Fprintf(w, "   %-17s %-12d %-10d %d\n", "tdns-mpagent", agentDnsPort, agentApiPort, agentSyncApiPort)
	if withAuditor {
		fmt.Fprintf(w, "   %-17s %-12d %-10d %d\n", "tdns-mpauditor", auditorDnsPort, auditorApiPort, auditorSyncApiPort)
	}
}
