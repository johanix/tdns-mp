/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * mpcli configure subpackage: template rendering.
 *
 * Templates live under templates/ and are embedded at build
 * time. The render context exposes the coordinated role values
 * plus a derived block of per-role file paths and listen
 * addresses computed from Global.KeysDir / CertsDir / PublicIP
 * + the port layout, so templates never have to do string
 * manipulation.
 */
package configure

import (
	"bytes"
	"embed"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"text/template"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

// exampleZone is the zone every generated config carries, so that a
// fresh stack has data to move end to end: the combiner loads it from a
// zone file standing in for the zone owner, the signer signs it, and the
// agent (and the auditor) pull it.
const exampleZone = "mptest.example."

// signerZoneTemplate is the signer's zone template, which the example zone
// and customer zones use; its notify: and downstreams: name the downstream
// secondaries.
const signerZoneTemplate = "mpzone"

// signerSecondary is a downstream secondary of the signer: the address
// it is NOTIFYed on, and the prefix that lets it transfer the zones.
type signerSecondary struct {
	Addr   string
	Prefix string
}

type renderCtx struct {
	Global   GlobalValues
	Agent    AgentValues
	Signer   SignerValues
	Combiner CombinerValues
	Auditor  AuditorValues

	Layout fsLayout
	Paths  rolePaths

	// *Dns* bind the wildcard of InternalIP's address family (0.0.0.0
	// or ::) because the DNS engine serves external clients and the
	// local interface IP isn't known here.
	// *Api* bind InternalIP (127.0.0.1 single-host), and only it: the
	// CLI entries' baseurl: names that address. tdns-mpcli as root on this
	// host reaches them over the local admin socket (tdns does not use it
	// for an entry whose baseurl: is an address of another host), and with
	// --tcp over TCP at InternalIP. One on another host uses the public
	// IP, once it reaches InternalIP (a NAT forward); none does when
	// InternalIP is loopback.
	// *Dial are the intra-component peer addresses each role uses
	// to talk to the others; InternalIP works for both same-host
	// (127.0.0.1) and multi-host (private IP) deployments.
	AgentDnsListen  string
	AgentApiListen  string
	AgentDnsDial    string
	SignerDnsListen string
	// SignerDnsListen53 is the signer's port 53 listener, "" unless
	// the operator said the signer serves DNS on port 53.
	SignerDnsListen53 string
	SignerApiListen   string
	SignerDnsDial     string
	CombinerDnsListen string
	CombinerApiListen string
	CombinerDnsDial   string
	AuditorDnsListen  string
	AuditorApiListen  string
	AuditorDnsDial    string

	// *SyncApiListen is where the agent and the auditor start their
	// agent-to-agent sync API (multi-provider.api). It binds InternalIP
	// and is not advertised to peers.
	AgentSyncApiListen   string
	AuditorSyncApiListen string

	// AgentDnsPort is the numeric port the agent's signaling DNS
	// service listens on. Used in the multi-provider.dns block of
	// the agent config, where `port:` and the port in `listen:`
	// must match what the listeners: block actually binds.
	AgentDnsPort       int
	AuditorDnsPort     int
	AgentSyncApiPort   int
	AuditorSyncApiPort int

	// InternalPrefix is InternalIP as a single-address prefix: the
	// downstreams: ACL that lets the local roles transfer zones from
	// each other.
	InternalPrefix string

	// SignerSecondaries are the signer's downstream secondaries.
	// SignerSecondaryPrefixes are their prefixes for the downstreams:
	// ACL, each once and without InternalPrefix, which it has already.
	SignerZoneTemplate      string
	SignerSecondaries       []signerSecondary
	SignerSecondaryPrefixes []string

	// ExampleZone and the HSYNC3 labels of its parties. PublicIPRRType
	// is A or AAAA, for the address records the example zone publishes.
	ExampleZone    string
	ProviderLabel  string
	AuditorLabel   string
	PublicIPRRType string

	// InternalLoopback is set when InternalIP is a loopback address: the
	// APIs listen there only, so no other host reaches them, not even
	// through a forward of the public IP.
	InternalLoopback bool

	// The CLI config's entries: each daemon's management API over TCP at
	// the address it listens on (*BaseURL), and the SPKI pin of its API
	// certificate (*Pin). *PublicURL is the same API at the public IP, what
	// a tdns-mpcli on another host would use; "" when that is *BaseURL, and
	// when InternalLoopback, as no other host reaches the API.
	// ClientCert and ClientKey are the client certificate pair tdns-mpcli
	// presents over TCP.
	SignerBaseURL     string
	CombinerBaseURL   string
	AgentBaseURL      string
	AuditorBaseURL    string
	SignerPublicURL   string
	CombinerPublicURL string
	AgentPublicURL    string
	AuditorPublicURL  string
	SignerPin         string
	CombinerPin       string
	AgentPin          string
	AuditorPin        string
	ClientCert        string
	ClientKey         string
}

// rolePaths collects the deterministic per-role filenames.
type rolePaths struct {
	AgentJosePriv string
	AgentJosePub  string
	AgentCert     string
	AgentKey      string

	SignerJosePriv string
	SignerJosePub  string
	SignerCert     string
	SignerKey      string

	CombinerJosePriv string
	CombinerJosePub  string
	CombinerCert     string
	CombinerKey      string

	AuditorJosePriv string
	AuditorJosePub  string
	AuditorCert     string
	AuditorKey      string

	ExampleZoneFile string
}

func makeRolePaths(keysDir, certsDir string) rolePaths {
	jose := func(role string) (priv, pub string) {
		priv = filepath.Join(keysDir, role+".jose.priv.json")
		pub = filepath.Join(keysDir, role+".jose.pub.json")
		return
	}
	cert := func(role string) (crt, key string) {
		crt = filepath.Join(certsDir, role+".crt")
		key = filepath.Join(certsDir, role+".key")
		return
	}
	var p rolePaths
	p.AgentJosePriv, p.AgentJosePub = jose("agent")
	p.AgentCert, p.AgentKey = cert("agent")
	p.SignerJosePriv, p.SignerJosePub = jose("signer")
	p.SignerCert, p.SignerKey = cert("signer")
	p.CombinerJosePriv, p.CombinerJosePub = jose("combiner")
	p.CombinerCert, p.CombinerKey = cert("combiner")
	p.AuditorJosePriv, p.AuditorJosePub = jose("auditor")
	p.AuditorCert, p.AuditorKey = cert("auditor")
	return p
}

// providerLabel derives this provider's HSYNC3 label from the agent
// identity: "alpha" for agent.alpha.example., otherwise the identity's
// first label.
func providerLabel(agentIdentity string) string {
	labels := dns.SplitDomainName(agentIdentity)
	switch {
	case len(labels) == 0:
		return "provider"
	case len(labels) >= 2 && core.EqualNames(labels[0], "agent"):
		return core.CanonicalizeName(labels[1])
	default:
		return core.CanonicalizeName(labels[0])
	}
}

// checkProviderLabel refuses an agent identity whose provider label is not
// a Label: 1 to 16 characters, each a lowercase letter, a digit or a hyphen.
// tdns refuses any other label in HSYNC3 and HSYNCPARAM, so the example zone
// would not load.
func checkProviderLabel(agentIdentity string) error {
	label := providerLabel(agentIdentity)
	ok := len(label) >= 1 && len(label) <= 16
	for i := 0; ok && i < len(label); i++ {
		c := label[i]
		ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
	}
	if !ok {
		return fmt.Errorf("agent identity %s gives the provider label %q, which is not a Label (1-16 of a-z, 0-9, -): choose an identity whose label is shorter, of those characters only", agentIdentity, label)
	}
	return nil
}

// auditorLabel is the auditor's HSYNC3 label, kept distinct from the
// provider's.
func auditorLabel(provider string) string {
	if provider == "auditor" {
		return "audit"
	}
	return "auditor"
}

func isIPv6(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.To4() == nil
}

func makeRenderCtx(cv CoordinatedValues, l fsLayout) renderCtx {
	// One form for each address, as the interview and a re-run give it,
	// also for a caller that did not interview.
	cv.Global.InternalIP = canonicalIP(cv.Global.InternalIP)
	cv.Global.PublicIP = canonicalIP(cv.Global.PublicIP)
	internal := cv.Global.InternalIP
	hpInternal := func(port int) string {
		return net.JoinHostPort(internal, strconv.Itoa(port))
	}
	// The wildcard follows the family of InternalIP, which every role
	// dials: an IPv4 wildcard does not accept an IPv6 connection.
	wildcard := "0.0.0.0"
	if isIPv6(internal) {
		wildcard = "::"
	}
	hpAny := func(port int) string {
		return net.JoinHostPort(wildcard, strconv.Itoa(port))
	}
	prefix, rrtype := internal+"/32", "A"
	if isIPv6(internal) {
		prefix = internal + "/128"
	}
	if isIPv6(cv.Global.PublicIP) {
		rrtype = "AAAA"
	}
	provider := providerLabel(cv.Agent.Identity)
	ports := cv.Ports.withDefaults()
	signer53 := ""
	if ports.SignerPort53 {
		signer53 = hpAny(signerDns53Port)
	}
	var secondaries []signerSecondary
	var secondaryPrefixes []string
	for _, a := range cv.Signer.Secondaries {
		pfx := hostOnly(a) + "/32"
		if isIPv6(hostOnly(a)) {
			pfx = hostOnly(a) + "/128"
		}
		secondaries = append(secondaries, signerSecondary{Addr: a, Prefix: pfx})
		if pfx != prefix && !slices.Contains(secondaryPrefixes, pfx) {
			secondaryPrefixes = append(secondaryPrefixes, pfx)
		}
	}
	paths := makeRolePaths(cv.Global.KeysDir, cv.Global.CertsDir)
	paths.ExampleZoneFile = l.exampleZoneFile()
	clientCert, clientKey := clientCertPaths(cv.Global.CertsDir)
	// baseurl: is where the API listens, so that tdns-mpcli as root on
	// this host takes the local admin socket for it (tdns does not for an
	// entry whose baseurl: is an address of another host, as a NAT'd
	// public IP is), and --tcp reaches it. The public IP is in a comment
	// beside it.
	baseURL := func(port int) string {
		return apiBaseURL(internal, port)
	}
	loopback := false
	if ip := net.ParseIP(internal); ip != nil && ip.IsLoopback() {
		loopback = true
	}
	publicURL := func(port int) string {
		if loopback {
			return ""
		}
		if u := apiBaseURL(cv.Global.PublicIP, port); u != baseURL(port) {
			return u
		}
		return ""
	}
	return renderCtx{
		InternalLoopback:        loopback,
		SignerBaseURL:           baseURL(ports.SignerApi),
		CombinerBaseURL:         baseURL(ports.CombinerApi),
		AgentBaseURL:            baseURL(ports.AgentApi),
		AuditorBaseURL:          baseURL(ports.AuditorApi),
		SignerPublicURL:         publicURL(ports.SignerApi),
		CombinerPublicURL:       publicURL(ports.CombinerApi),
		AgentPublicURL:          publicURL(ports.AgentApi),
		AuditorPublicURL:        publicURL(ports.AuditorApi),
		ClientCert:              clientCert,
		ClientKey:               clientKey,
		SignerZoneTemplate:      signerZoneTemplate,
		SignerSecondaries:       secondaries,
		SignerSecondaryPrefixes: secondaryPrefixes,
		Global:                  cv.Global,
		Agent:                   cv.Agent,
		Signer:                  cv.Signer,
		Combiner:                cv.Combiner,
		Auditor:                 cv.Auditor,
		Layout:                  l,
		Paths:                   paths,
		AgentDnsListen:          hpAny(ports.AgentDns),
		AgentApiListen:          hpInternal(ports.AgentApi),
		AgentDnsDial:            hpInternal(ports.AgentDns),
		SignerDnsListen:         hpAny(ports.SignerDns),
		SignerDnsListen53:       signer53,
		SignerApiListen:         hpInternal(ports.SignerApi),
		SignerDnsDial:           hpInternal(ports.SignerDns),
		CombinerDnsListen:       hpAny(ports.CombinerDns),
		CombinerApiListen:       hpInternal(ports.CombinerApi),
		CombinerDnsDial:         hpInternal(ports.CombinerDns),
		AuditorDnsListen:        hpAny(ports.AuditorDns),
		AuditorApiListen:        hpInternal(ports.AuditorApi),
		AuditorDnsDial:          hpInternal(ports.AuditorDns),
		AgentSyncApiListen:      hpInternal(ports.AgentSyncApi),
		AuditorSyncApiListen:    hpInternal(ports.AuditorSyncApi),
		AgentDnsPort:            ports.AgentDns,
		AuditorDnsPort:          ports.AuditorDns,
		AgentSyncApiPort:        ports.AgentSyncApi,
		AuditorSyncApiPort:      ports.AuditorSyncApi,
		InternalPrefix:          prefix,
		ExampleZone:             exampleZone,
		ProviderLabel:           provider,
		AuditorLabel:            auditorLabel(provider),
		PublicIPRRType:          rrtype,
	}
}

// apiBaseURL is the URL of a management API at ip, port: https, the IP
// in brackets when it is IPv6, and tdns's /api/v1. A wildcard is reached
// at the loopback address of its family, as tdns names a wildcard
// listener in an entry.
func apiBaseURL(ip string, port int) string {
	return "https://" + net.JoinHostPort(apiHost(ip), strconv.Itoa(port)) + "/api/v1"
}

// apiHost is the host a CLI entry names for an API that listens on ip: ip,
// or for a wildcard the loopback address of its family.
func apiHost(ip string) string {
	if parsed := net.ParseIP(ip); parsed != nil && parsed.IsUnspecified() {
		if parsed.To4() == nil {
			return "::1"
		}
		return "127.0.0.1"
	}
	return ip
}

// withPins fills in ctx's pins of the daemons' API certificates: for the
// final rendering each must be there; for the preview, one configure makes
// on apply shows as a stand-in (pinFor). The auditor's only with an auditor.
func (ctx *renderCtx) withPins(final bool) error {
	pins := []struct {
		dst  *string
		cert string
	}{
		{&ctx.SignerPin, ctx.Paths.SignerCert},
		{&ctx.CombinerPin, ctx.Paths.CombinerCert},
		{&ctx.AgentPin, ctx.Paths.AgentCert},
	}
	if ctx.Auditor.Identity != "" {
		pins = append(pins, struct {
			dst  *string
			cert string
		}{&ctx.AuditorPin, ctx.Paths.AuditorCert})
	}
	for _, p := range pins {
		pin, err := pinFor(p.cert, final)
		if err != nil {
			return err
		}
		*p.dst = pin
	}
	return nil
}

// renderAllIn produces the rendered YAML for each config file of
// layout l, keyed by its filesystem path, for the preview: the pin of a
// certificate configure has not made yet is a stand-in.
func renderAllIn(cv CoordinatedValues, l fsLayout) (map[string]string, error) {
	return renderAll(cv, l, false)
}

// renderFinalIn is renderAllIn with every pin from its certificate, which
// must be there: what configure writes.
func renderFinalIn(cv CoordinatedValues, l fsLayout) (map[string]string, error) {
	return renderAll(cv, l, true)
}

func renderAll(cv CoordinatedValues, l fsLayout, final bool) (map[string]string, error) {
	// The example zone is written only when absent, with the label the agent
	// identity gives. Refuse a label tdns would refuse here, before the
	// preview and before any key or certificate is made.
	existing, err := ReadFileIfExists(l.exampleZoneFile())
	if err != nil {
		return nil, err
	}
	if existing == "" {
		if err := checkProviderLabel(cv.Agent.Identity); err != nil {
			return nil, err
		}
	}
	// The interview refuses a layout with a port used twice; so does
	// this, for a caller that did not interview.
	if err := cv.Ports.withDefaults().check(cv.Auditor.Identity != ""); err != nil {
		return nil, err
	}
	if err := secondariesError(cv); err != nil {
		return nil, err
	}
	ctx := makeRenderCtx(cv, l)
	if err := ctx.withPins(final); err != nil {
		return nil, err
	}

	pairs := []struct {
		path string
		tmpl string
	}{
		{l.mpagent(), "templates/mpagent.yaml.tmpl"},
		{l.mpsigner(), "templates/mpsigner.yaml.tmpl"},
		{l.mpcombiner(), "templates/mpcombiner.yaml.tmpl"},
		{l.mpcli(), "templates/mpcli.yaml.tmpl"},
	}
	// Auditor is optional. Add its template only when the operator
	// opted in via the interview (signalled by a non-empty
	// Auditor.Identity).
	if cv.Auditor.Identity != "" {
		pairs = append(pairs, struct {
			path string
			tmpl string
		}{l.mpauditor(), "templates/mpauditor.yaml.tmpl"})
	}

	out := make(map[string]string, len(pairs))
	for _, p := range pairs {
		body, err := renderTemplate(p.tmpl, ctx)
		if err != nil {
			return nil, err
		}
		out[p.path] = body
	}

	// Each daemon's access file, with the operator's client (the client
	// certificate's pin) commented out. A client pair configure can neither
	// use nor make is refused here, before the preview.
	if _, err := clientPairState(ctx.ClientCert, ctx.ClientKey); err != nil {
		return nil, fmt.Errorf("client certificate: %w", err)
	}
	clientPin, err := pinFor(ctx.ClientCert, final)
	if err != nil {
		return nil, err
	}
	daemons := []struct{ cfg, name string }{
		{l.mpagent(), "agent"}, {l.mpsigner(), "signer"}, {l.mpcombiner(), "combiner"},
	}
	if cv.Auditor.Identity != "" {
		daemons = append(daemons, struct{ cfg, name string }{l.mpauditor(), "auditor"})
	}
	for _, d := range daemons {
		out[l.accessFile(d.cfg)] = renderAccessFile(d.cfg, d.name, clientPin)
	}
	return out, nil
}

// renderExampleZone renders the example zone's zone file.
func renderExampleZone(cv CoordinatedValues, l fsLayout) (string, error) {
	if err := checkProviderLabel(cv.Agent.Identity); err != nil {
		return "", err
	}
	return renderTemplate("templates/mptest.example.zone.tmpl", makeRenderCtx(cv, l))
}

func renderTemplate(name string, ctx renderCtx) (string, error) {
	raw, err := templateFS.ReadFile(name)
	if err != nil {
		return "", fmt.Errorf("read embedded %s: %w", name, err)
	}
	t, err := template.New(name).Option("missingkey=error").Parse(string(raw))
	if err != nil {
		return "", fmt.Errorf("parse %s: %w", name, err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, ctx); err != nil {
		return "", fmt.Errorf("render %s: %w", name, err)
	}
	return buf.String(), nil
}
