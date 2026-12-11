/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * mpcli configure subpackage: targeted YAML parsers.
 *
 * On re-run, we parse each existing config file into a tiny
 * typed shape that captures only the coordinated knobs. Unknown
 * keys in the YAML are silently ignored — this is by design,
 * the configurator does not claim authority over the full config
 * surface.
 *
 * Directories for keys/certs and the public and internal IPs are
 * back-derived from the agent's existing paths/addresses if present.
 * The port layout is read from each role's listeners, apiserver and
 * sync API addresses; a port not found stays zero and takes its
 * built-in default in the interview.
 */
package configure

import (
	"fmt"
	"net"
	"path/filepath"
	"strconv"

	"gopkg.in/yaml.v3"
)

// --- YAML shapes matching the coordinated subset ---

type mpagentYAML struct {
	MultiProvider struct {
		Identity            string `yaml:"identity"`
		LongTermJosePrivKey string `yaml:"long_term_jose_priv_key"`
		Dns                 struct {
			Addresses struct {
				Publish []string `yaml:"publish"`
			} `yaml:"addresses"`
		} `yaml:"dns"`
		Local struct {
			Nameservers []string `yaml:"nameservers"`
			Notify      []string `yaml:"notify"`
		} `yaml:"local"`
		SyncAPI syncAPIYAML `yaml:"api"`
	} `yaml:"multi-provider"`
	Listeners listenersYAML `yaml:"listeners"`
	APIServer struct {
		Addresses []string `yaml:"addresses"`
		CertFile  string   `yaml:"certfile"`
	} `yaml:"apiserver"`
}

// listenersYAML is a daemon's listeners: block, where its DNS service
// listens.
type listenersYAML struct {
	Addresses []string `yaml:"addresses"`
}

// syncAPIYAML is the agent's and the auditor's multi-provider.api block,
// where their sync API listens.
type syncAPIYAML struct {
	Addresses struct {
		Listen []string `yaml:"listen"`
	} `yaml:"addresses"`
	Port     int    `yaml:"port"`
	CertFile string `yaml:"certfile"`
}

type mpsignerYAML struct {
	MultiProvider struct {
		Identity            string `yaml:"identity"`
		LongTermJosePrivKey string `yaml:"long_term_jose_priv_key"`
	} `yaml:"multi-provider"`
	Listeners listenersYAML `yaml:"listeners"`
	APIServer struct {
		Addresses []string `yaml:"addresses"`
	} `yaml:"apiserver"`
}

type mpcombinerYAML struct {
	MultiProvider struct {
		Identity            string `yaml:"identity"`
		LongTermJosePrivKey string `yaml:"long_term_jose_priv_key"`
	} `yaml:"multi-provider"`
	Listeners listenersYAML `yaml:"listeners"`
	APIServer struct {
		Addresses []string `yaml:"addresses"`
	} `yaml:"apiserver"`
}

type mpauditorYAML struct {
	MultiProvider struct {
		Identity            string      `yaml:"identity"`
		LongTermJosePrivKey string      `yaml:"long_term_jose_priv_key"`
		SyncAPI             syncAPIYAML `yaml:"api"`
	} `yaml:"multi-provider"`
	Listeners listenersYAML `yaml:"listeners"`
	APIServer struct {
		Addresses []string `yaml:"addresses"`
	} `yaml:"apiserver"`
}

// agentSeeds are the global values back-derived from the agent config.
type agentSeeds struct {
	josePriv string
	certFile string
	apiAddr  string
	publicIP string
}

// readExistingCoordinated populates CoordinatedValues from any
// existing YAML files of layout l on disk. Missing files contribute
// zero values. Returns an error only for I/O problems or malformed
// YAML — not for missing files.
func readExistingCoordinated(l fsLayout) (CoordinatedValues, error) {
	var cv CoordinatedValues

	var seeds agentSeeds
	if err := parseAgentFile(l.mpagent(), &cv.Agent, &cv.Ports, &seeds); err != nil {
		return cv, err
	}
	if err := parseSignerFile(l.mpsigner(), &cv.Signer, &cv.Ports); err != nil {
		return cv, err
	}
	if err := parseCombinerFile(l.mpcombiner(), &cv.Combiner, &cv.Ports); err != nil {
		return cv, err
	}
	if err := parseAuditorFile(l.mpauditor(), &cv.Auditor, &cv.Ports); err != nil {
		return cv, err
	}

	if seeds.josePriv != "" {
		cv.Global.KeysDir = filepath.Dir(seeds.josePriv)
	}
	if seeds.certFile != "" {
		cv.Global.CertsDir = filepath.Dir(seeds.certFile)
	}
	if seeds.apiAddr != "" {
		// The agent's apiserver address is a bind target → InternalIP.
		cv.Global.InternalIP = hostOnly(seeds.apiAddr)
	}
	if net.ParseIP(seeds.publicIP) != nil {
		// The address the agent publishes to peers → PublicIP.
		cv.Global.PublicIP = seeds.publicIP
	}
	return cv, nil
}

// hostOnly returns just the host portion of a host:port string.
// Uses net.SplitHostPort so bracketed IPv6 ("[::1]:8053") is
// handled correctly and yields the unbracketed host literal
// ("::1"). Bare hosts with no port are returned as-is.
func hostOnly(hostPort string) string {
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		return h
	}
	return hostPort
}

func parseAgentFile(path string, out *AgentValues, ports *PortLayout, seeds *agentSeeds) error {
	content, err := ReadFileIfExists(path)
	if err != nil {
		return err
	}
	if content == "" {
		return nil
	}
	var y mpagentYAML
	if err := yaml.Unmarshal([]byte(content), &y); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	out.Identity = y.MultiProvider.Identity
	out.LocalNameservers = y.MultiProvider.Local.Nameservers
	out.LocalNotify = y.MultiProvider.Local.Notify
	seeds.josePriv = y.MultiProvider.LongTermJosePrivKey
	seeds.certFile = y.APIServer.CertFile
	if seeds.certFile == "" {
		seeds.certFile = y.MultiProvider.SyncAPI.CertFile
	}
	if len(y.APIServer.Addresses) > 0 {
		seeds.apiAddr = y.APIServer.Addresses[0]
	}
	if len(y.MultiProvider.Dns.Addresses.Publish) > 0 {
		seeds.publicIP = y.MultiProvider.Dns.Addresses.Publish[0]
	}
	ports.AgentDns = firstPort(y.Listeners.Addresses)
	ports.AgentApi = firstPort(y.APIServer.Addresses)
	ports.AgentSyncApi = y.MultiProvider.SyncAPI.port()
	return nil
}

func parseSignerFile(path string, out *SignerValues, ports *PortLayout) error {
	content, err := ReadFileIfExists(path)
	if err != nil {
		return err
	}
	if content == "" {
		return nil
	}
	var y mpsignerYAML
	if err := yaml.Unmarshal([]byte(content), &y); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	out.Identity = y.MultiProvider.Identity
	ports.SignerDns, ports.SignerPort53 = signerDnsPorts(y.Listeners.Addresses)
	ports.SignerApi = firstPort(y.APIServer.Addresses)
	return nil
}

func parseCombinerFile(path string, out *CombinerValues, ports *PortLayout) error {
	content, err := ReadFileIfExists(path)
	if err != nil {
		return err
	}
	if content == "" {
		return nil
	}
	var y mpcombinerYAML
	if err := yaml.Unmarshal([]byte(content), &y); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	out.Identity = y.MultiProvider.Identity
	ports.CombinerDns = firstPort(y.Listeners.Addresses)
	ports.CombinerApi = firstPort(y.APIServer.Addresses)
	return nil
}

func parseAuditorFile(path string, out *AuditorValues, ports *PortLayout) error {
	content, err := ReadFileIfExists(path)
	if err != nil {
		return err
	}
	if content == "" {
		return nil
	}
	var y mpauditorYAML
	if err := yaml.Unmarshal([]byte(content), &y); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	out.Identity = y.MultiProvider.Identity
	ports.AuditorDns = firstPort(y.Listeners.Addresses)
	ports.AuditorApi = firstPort(y.APIServer.Addresses)
	ports.AuditorSyncApi = y.MultiProvider.SyncAPI.port()
	return nil
}

// portOf returns the port of a host:port address, 0 when it has none
// that is a port number.
func portOf(addr string) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

// firstPort returns the port of the first address that has one, 0 when
// none does.
func firstPort(addrs []string) int {
	for _, a := range addrs {
		if n := portOf(a); n != 0 {
			return n
		}
	}
	return 0
}

// port returns where the sync API listens: the port of its listen
// address, else its port: key.
func (a syncAPIYAML) port() int {
	if n := firstPort(a.Addresses.Listen); n != 0 {
		return n
	}
	if a.Port >= 1 && a.Port <= 65535 {
		return a.Port
	}
	return 0
}

// signerDnsPorts reads the signer's listeners: its DNS port, and whether
// it also serves port 53. A signer with a listener on 53 and one on
// another port serves 53 besides its DNS port; one that listens on 53
// only has 53 as its DNS port.
func signerDnsPorts(addrs []string) (dnsPort int, port53 bool) {
	for _, a := range addrs {
		switch n := portOf(a); {
		case n == 0:
		case n == signerDns53Port:
			port53 = true
		case dnsPort == 0:
			dnsPort = n
		}
	}
	if dnsPort == 0 && port53 {
		return signerDns53Port, false
	}
	return dnsPort, port53
}
