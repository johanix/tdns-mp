/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * mpcli configure subpackage: interview flow.
 *
 * Prompts:
 *   global:      keys dir, certs dir, public IP, internal IP
 *   identities:  agent, signer, combiner, and optionally auditor
 *   agent zone:  NS names and NOTIFY targets of the agent's identity zone
 *   signer:      whether tdns-mpsigner also serves DNS on port 53
 *   ports:       the port layout, shown as a table; an operator who
 *                does not accept it is asked each port (ports.go)
 */
package configure

import (
	"fmt"
	"net"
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

// runInterview walks the minimum prompt set. `current` seeds
// defaults; on first run pass a zero CoordinatedValues. It fails only
// when the input closes while the port layout is invalid.
func runInterview(p *Prompter, current CoordinatedValues) (CoordinatedValues, error) {
	out := current

	fmt.Fprintln(p.Out, "\n=== Global ===")
	out.Global.KeysDir = p.Ask("keys directory", OrDefault(current.Global.KeysDir, defaultKeysDir), AbsDir)
	out.Global.CertsDir = p.Ask("certs directory", OrDefault(current.Global.CertsDir, defaultCertsDir), AbsDir)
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

	// Optional auditor role. The auditor is a read-only MP
	// participant — it joins gossip and observes signaling but
	// never contributes zone data. Default to yes on re-runs where
	// an auditor identity is already on disk; default to no on
	// first run so the common three-role setup stays minimal.
	auditorDefault := current.Auditor.Identity != ""
	if p.AskYesNo("\nAlso generate a tdns-mpauditor config?", auditorDefault) {
		out.Auditor.Identity = p.AskIdentity("auditor identity", current.Auditor.Identity)
	} else {
		out.Auditor.Identity = ""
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
	notifyAns := p.Ask("notify addresses for agent zone (host:port of downstream secondaries; whitespace-separated, blank ok)", notifySeed, hostPortList)
	out.Agent.LocalNotify = parseHostPortList(notifyAns)

	withAuditor := out.Auditor.Identity != ""
	out.Ports = current.Ports.withDefaults()
	out.Ports.SignerPort53 = askSignerPort53(p, out.Ports.SignerPort53)

	fmt.Fprintf(p.Out, "\nExample zone: %s, this provider's label %q\n  (zone file %s, written only if absent)\n",
		exampleZone, providerLabel(out.Agent.Identity), defaultLayout.exampleZoneFile())
	for {
		showPortTable(p.Out, out.Ports, withAuditor)
		if err := out.Ports.check(withAuditor); err != nil {
			if p.closed {
				return out, fmt.Errorf("input closed with the port layout invalid: %w", err)
			}
			fmt.Fprintf(p.Out, "  invalid: %v\n", err)
		} else if p.AskYesNo("\nAccept this port layout?", true) {
			break
		}
		out.Ports = askPorts(p, out.Ports, withAuditor)
	}
	return out, nil
}

// fqdnList accepts whitespace-separated FQDN-like tokens. Empty is
// allowed. Each token must look like a domain name and not be an IP
// address literal; a trailing dot is added automatically by
// parseFqdnList.
func fqdnList(s string) error {
	for _, tok := range strings.Fields(s) {
		// dns.IsDomainName accepts both fqdn and partial; we
		// only need a coarse check that it is not garbage.
		if _, ok := dns.IsDomainName(tok); !ok {
			return fmt.Errorf("%q is not a valid domain name", tok)
		}
		// An NS record names a host, never an address: "1.2.3.4"
		// would become the name "1.2.3.4.".
		if net.ParseIP(strings.TrimSuffix(tok, ".")) != nil {
			return fmt.Errorf("%q is an IP address; NS records name hosts (e.g. ns1.example.net.)", tok)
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

// hostPortList accepts whitespace-separated host:port tokens. Empty
// is allowed. Each token must split via net.SplitHostPort.
func hostPortList(s string) error {
	for _, tok := range strings.Fields(s) {
		if _, _, err := net.SplitHostPort(tok); err != nil {
			return fmt.Errorf("%q is not a valid host:port: %v", tok, err)
		}
	}
	return nil
}

// parseHostPortList splits whitespace-separated input into host:port
// strings, returning them as-is (already validated by hostPortList).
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
