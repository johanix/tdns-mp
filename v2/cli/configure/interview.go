/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * mpcli configure subpackage: interview flow.
 *
 * Prompts:
 *   global:      keys dir, certs dir, public IP, internal IP
 *   identities:  agent, signer, combiner, and optionally auditor
 *   agent zone:  NS names and NOTIFY targets of the agent's identity zone
 *   signer:      whether tdns-mpsigner also serves DNS on port 53, and
 *                its downstream secondaries
 *   ports:       the port layout, shown as a table; an operator who
 *                does not accept it is asked each port (ports.go)
 */
package configure

import (
	"fmt"
	"io"
	"net"
	"slices"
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
	// Enter keeps the default, so "-" is how to say "none" when there
	// is one.
	nsSeed := strings.Join(hostNamesOnly(p.Out, current.Agent.LocalNameservers), " ")
	nsAns := p.Ask(`nameservers for agent zone (host names published as NS records; whitespace-separated; "-" for none)`, nsSeed, fqdnList)
	out.Agent.LocalNameservers = parseFqdnList(nsAns)
	notifySeed := strings.Join(current.Agent.LocalNotify, " ")
	notifyAns := p.Ask(`notify addresses for agent zone (host:port of downstream secondaries; whitespace-separated; "-" for none)`, notifySeed, hostPortList)
	out.Agent.LocalNotify = parseHostPortList(notifyAns)

	withAuditor := out.Auditor.Identity != ""
	out.Ports = current.Ports.withDefaults()
	out.Ports.SignerPort53 = askSignerPort53(p, out.Ports.SignerPort53)
	// The downstream secondaries are how the signed zones reach the
	// public when the signer serves no DNS on port 53: configure renders
	// them into the signer's config and reads them back on a re-run, so a
	// re-run keeps them.
	secSeed := strings.Join(current.Signer.Secondaries, " ")
	secAns := p.Ask(`downstream secondaries of tdns-mpsigner (IP or IP:port of each nameserver that transfers the signed zones and gets the signer's NOTIFYs; port 53 if none; whitespace-separated; "-" for none)`, secSeed, secondaryList)
	out.Signer.Secondaries = parseSecondaryList(secAns)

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

// noneAnswer is the answer to a list prompt that means "no entries":
// an empty answer takes the default, which may not be empty.
const noneAnswer = "-"

// fqdnList accepts whitespace-separated host names, or noneAnswer.
// Empty is allowed. A trailing dot is added by parseFqdnList.
func fqdnList(s string) error {
	toks := strings.Fields(s)
	if len(toks) == 1 && toks[0] == noneAnswer {
		return nil
	}
	for _, tok := range toks {
		if tok == noneAnswer {
			return fmt.Errorf("%q means none and goes alone", noneAnswer)
		}
		if err := nsNameError(tok); err != nil {
			return err
		}
	}
	return nil
}

// nsNameError says why tok cannot be an NS target, or returns nil.
// An NS record names a host, never an address: "1.2.3.4" would become
// the name "1.2.3.4.".
func nsNameError(tok string) error {
	if isIPLiteral(tok) {
		return fmt.Errorf("%q is an IP address; NS records name hosts (e.g. ns1.example.net.)", tok)
	}
	// dns.IsDomainName accepts both fqdn and partial; we only need a
	// coarse check that it is not garbage.
	if _, ok := dns.IsDomainName(tok); !ok {
		return fmt.Errorf("%q is not a valid domain name", tok)
	}
	// No host name has these; an address in another form (host:port,
	// a URL) does.
	if strings.ContainsAny(tok, ":[]%/") {
		return fmt.Errorf("%q is not a host name; NS records name hosts (e.g. ns1.example.net.)", tok)
	}
	return nil
}

// isIPLiteral reports whether tok is an IPv4 or IPv6 address, also in
// the forms "1.2.3.4.", "[2001:db8::1]" and "fe80::1%en0", and in the
// short forms inet_aton takes ("127.1", "01.2.3.4", "0x7f000001"): a
// name whose last label is all digits, or a number, is no host name.
func isIPLiteral(tok string) bool {
	s := strings.TrimSuffix(tok, ".")
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	if net.ParseIP(s) != nil {
		return true
	}
	if _, err := strconv.ParseUint(s, 0, 32); err == nil {
		return true
	}
	last := s[strings.LastIndexByte(s, '.')+1:]
	if last == "" {
		return false
	}
	for _, c := range last {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// hostNamesOnly returns the names that can be NS targets, and says in
// one line which it dropped. An earlier configure accepted an address
// here; kept as the default, it would be refused on every Enter.
func hostNamesOnly(w io.Writer, names []string) []string {
	var keep, dropped []string
	for _, n := range names {
		if nsNameError(n) != nil {
			dropped = append(dropped, n)
			continue
		}
		keep = append(keep, n)
	}
	if len(dropped) > 0 {
		fmt.Fprintf(w, "  not offered as nameservers (NS records name hosts, not addresses): %s\n", strings.Join(dropped, " "))
	}
	return keep
}

// parseFqdnList splits whitespace-separated input into FQDNs (with
// trailing dots added if missing). noneAnswer gives none.
func parseFqdnList(s string) []string {
	if strings.TrimSpace(s) == noneAnswer {
		return []string{}
	}
	tokens := strings.Fields(s)
	out := make([]string, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, dns.Fqdn(t))
	}
	return out
}

// hostPortList accepts whitespace-separated host:port tokens, or
// noneAnswer. Empty is allowed. Each token must split via
// net.SplitHostPort.
func hostPortList(s string) error {
	if strings.TrimSpace(s) == noneAnswer {
		return nil
	}
	for _, tok := range strings.Fields(s) {
		if _, _, err := net.SplitHostPort(tok); err != nil {
			return fmt.Errorf("%q is not a valid host:port: %v", tok, err)
		}
	}
	return nil
}

// parseHostPortList splits whitespace-separated input into host:port
// strings, returning them as-is (already validated by hostPortList).
// noneAnswer gives none.
func parseHostPortList(s string) []string {
	if strings.TrimSpace(s) == noneAnswer {
		return []string{}
	}
	return strings.Fields(s)
}

// secondaryAddr returns tok, an IP address with or without a port, as
// IP:port (port 53 when it has none). The address must be an IP: the
// signer's downstreams ACL names it as a prefix.
func secondaryAddr(tok string) (string, error) {
	host, port := tok, "53"
	if h, p, err := net.SplitHostPort(tok); err == nil {
		host, port = h, p
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(tok, "["), "]")
	}
	ip := net.ParseIP(host)
	if ip == nil || strings.Contains(host, "%") {
		return "", fmt.Errorf("%q is not an IP address or IP:port (the signer allows transfers by address)", tok)
	}
	if portNumber(port) != nil {
		return "", fmt.Errorf("%q: %q is not a port number (1-65535)", tok, port)
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// secondaryList accepts whitespace-separated IP or IP:port tokens, or
// noneAnswer. Empty is allowed.
func secondaryList(s string) error {
	toks := strings.Fields(s)
	if len(toks) == 1 && toks[0] == noneAnswer {
		return nil
	}
	for _, tok := range toks {
		if tok == noneAnswer {
			return fmt.Errorf("%q means none and goes alone", noneAnswer)
		}
		if _, err := secondaryAddr(tok); err != nil {
			return err
		}
	}
	return nil
}

// parseSecondaryList gives the IP:port of each token, each once (already
// validated by secondaryList). noneAnswer gives none.
func parseSecondaryList(s string) []string {
	if strings.TrimSpace(s) == noneAnswer {
		return []string{}
	}
	out := []string{}
	for _, tok := range strings.Fields(s) {
		addr, err := secondaryAddr(tok)
		if err != nil || slices.Contains(out, addr) {
			continue
		}
		out = append(out, addr)
	}
	return out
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
