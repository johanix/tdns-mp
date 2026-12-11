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
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// Defaults used when a prompt has no seed value (first run). The public
// IP has none: publicIPDefault.
const (
	defaultKeysDir    = "/etc/tdns/keys"
	defaultCertsDir   = "/etc/tdns/certs"
	defaultInternalIP = "127.0.0.1"
)

// runInterview walks the minimum prompt set. `current` seeds
// defaults; on first run pass a zero CoordinatedValues. It fails only
// when the input closes while the port layout is invalid.
func runInterview(p *Prompter, current CoordinatedValues, l fsLayout) (CoordinatedValues, error) {
	out := current

	fmt.Fprintln(p.Out, "\n=== Global ===")
	out.Global.KeysDir = p.Ask("keys directory", OrDefault(current.Global.KeysDir, defaultKeysDir), AbsDir)
	out.Global.CertsDir = p.Ask("certs directory", OrDefault(current.Global.CertsDir, defaultCertsDir), AbsDir)
	out.Global.PublicIP = askIP(p, "public IP (advertised to peers, in TLS certs and in the example zone; with an internal IP other than loopback, where tdns-mpcli on another host reaches the APIs)",
		publicIPDefault(current.Global), publicIP)
	if out.Global.PublicIP == "" {
		// Only when the input closed: the prompt takes no empty answer.
		return out, fmt.Errorf("input closed with no public IP")
	}

	// InternalIP is what each role binds and what the roles dial each other on.
	// On a same-host deployment 127.0.0.1 is correct; on AWS EC2 / multi-host
	// setups the operator must supply a private IP that is actually on the
	// local interface (the public IP often is not).
	out.Global.InternalIP = askIP(p, "internal IP (bind address + inter-role dial target; 127.0.0.1 for single-host)", internalIPDefault(p.Out, current.Global), internalIP)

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
		if current.Auditor.Identity != "" {
			// configure neither writes nor removes it, and reads it
			// back: the next run offers the auditor again.
			// Its access file only when there is one.
			// Its access file and its CLI entry only when they are there.
			files := []string{l.mpauditor()}
			if _, err := os.Stat(l.accessFile(l.mpauditor())); err == nil {
				files = append(files, l.accessFile(l.mpauditor()))
			}
			if cliHasEntry(l.mpcli(), "auditor") {
				files = append(files, "the auditor entry in "+l.mpcli())
			}
			verb := "stays"
			if len(files) > 1 {
				verb = "stay"
			}
			fmt.Fprintf(p.Out, "  note: %s %s on disk, unchanged; the auditor config is no longer checked against the port layout. Remove the auditor config to drop the auditor for good, or the next run offers it again\n",
				joinAnd(files), verb)
		}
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
	secSeed := strings.Join(usableSecondaries(p.Out, current.Signer.Secondaries, out), " ")
	secAns := p.Ask(`downstream secondaries of tdns-mpsigner (IP or IP:port of each nameserver that transfers the signed zones and gets the signer's NOTIFYs; port 53 if none; whitespace-separated; "-" for none)`, secSeed, secondaryListFor(out))
	out.Signer.Secondaries = parseSecondaryList(secAns)

	fmt.Fprintf(p.Out, "\nExample zone: %s, this provider's label %q\n  (zone file %s, written only if absent)\n",
		exampleZone, providerLabel(out.Agent.Identity), l.exampleZoneFile())
	for {
		showPortTable(p.Out, out.Ports, withAuditor)
		// A port changed here may make a downstream secondary the
		// agent's or the signer's own address.
		err := out.Ports.check(withAuditor)
		if err == nil {
			err = secondariesError(out)
		}
		if err != nil {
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
	reason, hint := nsNameReason(tok)
	if reason == "" {
		return nil
	}
	if hint {
		return fmt.Errorf("%q %s; NS records name hosts (e.g. ns1.example.net.)", tok, reason)
	}
	return fmt.Errorf("%q %s", tok, reason)
}

// nsNameReason is why tok cannot be an NS target ("is an IP address"), or
// "" when it can. hint is set when the reason is that tok is something
// other than a host, where an example of a host name helps.
func nsNameReason(tok string) (reason string, hint bool) {
	if isIPLiteral(tok) {
		return "is an IP address", true
	}
	if dns.Fqdn(tok) == "." {
		return "is the root, not a host", true
	}
	// dns.IsDomainName accepts both fqdn and partial; we only need a
	// coarse check that it is not garbage.
	if _, ok := dns.IsDomainName(tok); !ok {
		return "is not a valid domain name", false
	}
	// No host name has these; an address in another form (host:port,
	// a URL) does.
	if strings.ContainsAny(tok, ":[]%/") {
		return "is not a host name", true
	}
	return "", false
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

// hostNamesOnly returns the names that can be NS targets, and says for
// each it dropped why, one line each. An earlier configure accepted an
// address here; kept as the default, it would be refused on every Enter.
func hostNamesOnly(w io.Writer, names []string) []string {
	var keep []string
	for _, n := range names {
		if reason, _ := nsNameReason(n); reason != "" {
			fmt.Fprintf(w, "  not offered as a nameserver: %s %s\n", n, reason)
			continue
		}
		keep = append(keep, n)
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
	n, _ := strconv.Atoi(port)
	return hostPortAddr(ip.String(), n), nil
}

// hostPortAddr is the address of host, an IP address, on port, in the one
// form configure writes and compares: the IP as canonicalIP gives it,
// "2001:db8::5" for "2001:DB8::5", and the port without leading zeros.
func hostPortAddr(host string, port int) string {
	return net.JoinHostPort(canonicalIP(host), strconv.Itoa(port))
}

// secondaryError says why addr, a downstream secondary as secondaryAddr
// gives it, cannot be one of the signer that cv configures, or returns nil.
// The signer's DNS service listens on the wildcard of the internal IP's
// address family (makeRenderCtx). An IPv4 wildcard never takes IPv6; an
// IPv6 one takes IPv4 on some platforms only (not on OpenBSD), so a
// secondary of the other family may not be able to transfer the zones.
// The agent's NOTIFY address and the signer's own are no downstream
// secondaries: configure notifies the agent itself, and a signer that
// notified itself would serve no one. Nor are the combiner's and the
// auditor's: neither serves the signed zones. All of them bind the
// wildcard, so their DNS port at any address of this host (the internal
// IP, the public IP, loopback) is one of them.
func secondaryError(addr string, cv CoordinatedValues) error {
	internal := canonicalIP(OrDefault(cv.Global.InternalIP, defaultInternalIP))
	ports := cv.Ports.withDefaults()
	host := hostOnly(addr)
	if isIPv6(host) != isIPv6(internal) {
		if isIPv6(internal) {
			return fmt.Errorf("downstream secondary %s is IPv4, but tdns-mpsigner listens on ::, the wildcard of the internal IP %s, which takes IPv4 on some platforms only: give the secondary's IPv6 address, or an IPv4 internal IP", addr, internal)
		}
		return fmt.Errorf("downstream secondary %s is IPv6, but tdns-mpsigner listens on 0.0.0.0, the wildcard of the internal IP %s, which takes no IPv6: give the secondary's IPv4 address, or an IPv6 internal IP", addr, internal)
	}
	if !thisHostAddr(host, cv) {
		return nil
	}
	_, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	switch {
	case port == ports.AgentDns:
		return fmt.Errorf("downstream secondary %s is tdns-mpagent's DNS address (this host, agent DNS port %d), which the signer notifies already; a secondary is another nameserver", addr, port)
	case port == ports.SignerDns, ports.SignerPort53 && port == signerDns53Port:
		return fmt.Errorf("downstream secondary %s is tdns-mpsigner's own DNS address (this host, signer DNS port %d); a secondary is another nameserver", addr, port)
	case port == ports.CombinerDns:
		return fmt.Errorf("downstream secondary %s is tdns-mpcombiner's DNS address (this host, combiner DNS port %d), which sends the signer the unsigned zones; a secondary is another nameserver", addr, port)
	case cv.Auditor.Identity != "" && port == ports.AuditorDns:
		return fmt.Errorf("downstream secondary %s is tdns-mpauditor's DNS address (this host, auditor DNS port %d); a secondary is another nameserver", addr, port)
	}
	return nil
}

// thisHostAddr says whether host, an IP address, is one the roles of cv
// listen on through their wildcard: the internal IP, the public IP, a
// loopback or the unspecified address.
func thisHostAddr(host string, cv CoordinatedValues) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	for _, own := range []string{OrDefault(cv.Global.InternalIP, defaultInternalIP), cv.Global.PublicIP} {
		if o := net.ParseIP(own); o != nil && o.Equal(ip) {
			return true
		}
	}
	return false
}

// secondariesError is secondaryError for the first of cv's secondaries
// that cannot be one, or nil.
func secondariesError(cv CoordinatedValues) error {
	for _, a := range cv.Signer.Secondaries {
		if err := secondaryError(a, cv); err != nil {
			return err
		}
	}
	return nil
}

// usableSecondaries returns the secondaries that can be ones of the signer
// cv configures, and says in one line each which it dropped and why. Kept
// as the default, such a secondary would be refused on every Enter (the
// internal IP's family changed, say).
func usableSecondaries(w io.Writer, secondaries []string, cv CoordinatedValues) []string {
	var keep []string
	for _, a := range secondaries {
		if err := secondaryError(a, cv); err != nil {
			fmt.Fprintf(w, "  not offered as a downstream secondary: %v\n", err)
			continue
		}
		keep = append(keep, a)
	}
	return keep
}

// secondaryListFor is secondaryList for the signer that cv configures:
// each secondary must also pass secondaryError.
func secondaryListFor(cv CoordinatedValues) Validator {
	return func(s string) error {
		if err := secondaryList(s); err != nil {
			return err
		}
		for _, a := range parseSecondaryList(s) {
			if err := secondaryError(a, cv); err != nil {
				return err
			}
		}
		return nil
	}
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

// internalIP accepts an IP address of this host for the internal IP: not
// the unspecified address (0.0.0.0, ::). The APIs listen on the internal
// IP, the roles dial each other on it, and the signer and the combiner
// allow transfers from it as a single-address prefix: a wildcard is none
// of these.
func internalIP(s string) error {
	if err := ipLiteral(s); err != nil {
		return err
	}
	if net.ParseIP(s).IsUnspecified() {
		return fmt.Errorf("%s is the unspecified address; the internal IP is one address of this host, which the APIs listen on and the roles dial each other on (127.0.0.1 for single-host)", s)
	}
	return nil
}

// internalIPDefault is the internal IP prompt's default: the configs'
// internal IP when the prompt takes it, else defaultInternalIP, saying in
// one line why it dropped the configs' one. Kept as the default, it would
// be refused on every Enter.
func internalIPDefault(w io.Writer, g GlobalValues) string {
	if g.InternalIP == "" {
		return defaultInternalIP
	}
	if err := internalIP(canonicalIP(g.InternalIP)); err != nil {
		fmt.Fprintf(w, "  not offered as the internal IP: %v\n", err)
		return defaultInternalIP
	}
	return g.InternalIP
}

// joinAnd joins items as a list in prose: "a", "a and b", "a, b and c".
func joinAnd(items []string) string {
	if len(items) <= 1 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// publicIP accepts an IP address that peers and a tdns-mpcli on another
// host can reach this provider at: not loopback (all of 127.0.0.0/8, ::1),
// not unspecified (0.0.0.0, ::), not multicast, not link-local, not the
// limited broadcast address, nor in 0.0.0.0/8 ("this network") or
// 240.0.0.0/4 (reserved), nor IPv4-compatible IPv6 (::a.b.c.d, deprecated).
// Private addresses (RFC 1918, IPv6 ULA) are
// accepted, so a stack can be tried out on a local network.
func publicIP(s string) error {
	if err := ipLiteral(s); err != nil {
		return err
	}
	ip := net.ParseIP(s)
	var why string
	switch {
	case ip.IsLoopback():
		why = "a loopback address"
	case ip.IsUnspecified():
		why = "the unspecified address"
	case ip.IsMulticast():
		why = "a multicast address"
	case ip.IsLinkLocalUnicast():
		why = "a link-local address"
	case ip.Equal(net.IPv4bcast):
		why = "the broadcast address"
	case ip.To4() != nil && ip.To4()[0] == 0:
		why = `in 0.0.0.0/8, "this network"`
	case ip.To4() != nil && ip.To4()[0] >= 240:
		why = "in 240.0.0.0/4, which is reserved"
	case ip.To4() == nil && ip[:12].Equal(net.IPv6unspecified[:12]):
		why = "an IPv4-compatible IPv6 address, which is deprecated (RFC 4291)"
	default:
		return nil
	}
	return fmt.Errorf("%s is %s; the public IP is where peers and a tdns-mpcli on another host reach this provider (a private address such as 10.0.0.5 or fd00::5 is fine for a local test)", s, why)
}

// publicIPDefault is the public IP prompt's default: the public IP of the
// configs on disk when the prompt takes it, else their internal IP when it
// does, else none, and the operator types one.
func publicIPDefault(g GlobalValues) string {
	for _, ip := range []string{g.PublicIP, g.InternalIP} {
		if ip != "" && publicIP(canonicalIP(ip)) == nil {
			return ip
		}
	}
	return ""
}

// askIP asks for an IP address that v takes and returns it as canonicalIP
// gives it, saying so when that is not how it was typed: the address is
// written into the configs and compared with what a re-run reads back, so
// it has one form. "" only when the input closed with no default.
func askIP(p *Prompter, label, dflt string, v Validator) string {
	raw := p.Ask(label, canonicalIP(dflt), v)
	ip := canonicalIP(raw)
	if ip != raw {
		fmt.Fprintf(p.Out, "  using %s\n", ip)
	}
	return ip
}

// canonicalIP returns s, an IP address, in the form net.IP prints it
// ("2001:db8::5" for "2001:DB8::5", "::1" for "0:0:0:0:0:0:0:1"), and
// anything else as it is.
func canonicalIP(s string) string {
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return s
}
