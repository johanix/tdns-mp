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
 */
package configure

import (
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strconv"

	"gopkg.in/yaml.v3"
)

// --- YAML shapes matching the coordinated subset ---

type mpagentYAML struct {
	Service struct {
		Binary string `yaml:"binary"`
	} `yaml:"service"`
	MultiProvider struct {
		Identity            string `yaml:"identity"`
		LongTermJosePrivKey string `yaml:"long_term_jose_priv_key"`
		API                 struct {
			CertFile string `yaml:"certfile"`
		} `yaml:"api"`
		Dns struct {
			Addresses struct {
				Publish []string `yaml:"publish"`
			} `yaml:"addresses"`
		} `yaml:"dns"`
		Local struct {
			Nameservers []string `yaml:"nameservers"`
			Notify      []string `yaml:"notify"`
		} `yaml:"local"`
	} `yaml:"multi-provider"`
	APIServer struct {
		Addresses []string `yaml:"addresses"`
		CertFile  string   `yaml:"certfile"`
	} `yaml:"apiserver"`
}

type mpsignerYAML struct {
	Service struct {
		Binary string `yaml:"binary"`
	} `yaml:"service"`
	Listeners struct {
		Addresses []string `yaml:"addresses"`
	} `yaml:"listeners"`
	MultiProvider struct {
		Identity            string `yaml:"identity"`
		LongTermJosePrivKey string `yaml:"long_term_jose_priv_key"`
	} `yaml:"multi-provider"`
	APIServer struct {
		Addresses []string `yaml:"addresses"`
	} `yaml:"apiserver"`
}

type mpcombinerYAML struct {
	Service struct {
		Binary string `yaml:"binary"`
	} `yaml:"service"`
	MultiProvider struct {
		Identity            string `yaml:"identity"`
		LongTermJosePrivKey string `yaml:"long_term_jose_priv_key"`
	} `yaml:"multi-provider"`
	APIServer struct {
		Addresses []string `yaml:"addresses"`
	} `yaml:"apiserver"`
}

type mpauditorYAML struct {
	Service struct {
		Binary string `yaml:"binary"`
	} `yaml:"service"`
	MultiProvider struct {
		Identity            string `yaml:"identity"`
		LongTermJosePrivKey string `yaml:"long_term_jose_priv_key"`
	} `yaml:"multi-provider"`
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
// existing YAML files on disk. Missing files contribute zero
// values. Returns an error only for I/O problems or malformed
// YAML — not for missing files.
func readExistingCoordinated() (CoordinatedValues, error) {
	var cv CoordinatedValues

	var seeds agentSeeds
	var bins [4]string // signer, combiner, agent, auditor
	if err := parseAgentFile(pathMpagent, &cv.Agent, &seeds, &bins[2]); err != nil {
		return cv, err
	}
	if err := parseSignerFile(pathMpsigner, &cv.Signer, &bins[0]); err != nil {
		return cv, err
	}
	if err := parseCombinerFile(pathMpcombiner, &cv.Combiner, &bins[1]); err != nil {
		return cv, err
	}
	if err := parseAuditorFile(pathMpauditor, &cv.Auditor, &bins[3]); err != nil {
		return cv, err
	}
	cv.Global.BinDir, cv.Global.binDirs = binDirOf(bins[:])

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

// binDirOf is the directory the existing configs' service.binary values
// (bins, the signer's first) name, offered as the binaries' directory:
// the first one's, with every directory they name. A value that is not an
// absolute path names none.
func binDirOf(bins []string) (string, []string) {
	var dirs []string
	for _, b := range bins {
		if !filepath.IsAbs(b) {
			continue
		}
		if d := filepath.Dir(b); !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	if len(dirs) == 0 {
		return "", nil
	}
	return dirs[0], dirs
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

func parseAgentFile(path string, out *AgentValues, seeds *agentSeeds, bin *string) error {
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
	*bin = y.Service.Binary
	out.LocalNameservers = y.MultiProvider.Local.Nameservers
	out.LocalNotify = y.MultiProvider.Local.Notify
	seeds.josePriv = y.MultiProvider.LongTermJosePrivKey
	seeds.certFile = y.APIServer.CertFile
	if seeds.certFile == "" {
		seeds.certFile = y.MultiProvider.API.CertFile
	}
	if len(y.APIServer.Addresses) > 0 {
		seeds.apiAddr = y.APIServer.Addresses[0]
	}
	if len(y.MultiProvider.Dns.Addresses.Publish) > 0 {
		seeds.publicIP = y.MultiProvider.Dns.Addresses.Publish[0]
	}
	return nil
}

func parseSignerFile(path string, out *SignerValues, bin *string) error {
	content, err := ReadFileIfExists(path)
	if err != nil {
		return err
	}
	if content == "" {
		// No signer yet: the interview offers port 53, as it always did.
		out.Port53 = true
		return nil
	}
	var y mpsignerYAML
	if err := yaml.Unmarshal([]byte(content), &y); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	out.Identity = y.MultiProvider.Identity
	*bin = y.Service.Binary
	for _, a := range y.Listeners.Addresses {
		if _, port, err := net.SplitHostPort(a); err == nil && port == strconv.Itoa(signerDns53Port) {
			out.Port53 = true
		}
	}
	return nil
}

func parseCombinerFile(path string, out *CombinerValues, bin *string) error {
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
	*bin = y.Service.Binary
	return nil
}

func parseAuditorFile(path string, out *AuditorValues, bin *string) error {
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
	*bin = y.Service.Binary
	return nil
}
