/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * mpcli configure subpackage: the port layout.
 *
 * The built-in layout puts all four roles on one host. A first run
 * starts from it; a re-run starts from the ports the configs on disk
 * name (parse.go). The operator sees the layout as a table and may
 * change any port, and whether tdns-mpsigner also serves DNS on port 53.
 */
package configure

import (
	"fmt"
	"io"
	"strconv"
)

// The built-in port layout (same box, all four roles): the first-run
// defaults of PortLayout.
const (
	defaultSignerDnsPort = 8053
	defaultSignerApiPort = 7053

	defaultCombinerDnsPort = 8055
	defaultCombinerApiPort = 7055

	defaultAgentDnsPort     = 8054
	defaultAgentApiPort     = 7054
	defaultAgentSyncApiPort = 9054

	defaultAuditorDnsPort     = 8056
	defaultAuditorApiPort     = 7056
	defaultAuditorSyncApiPort = 9056
)

// signerDns53Port is the port tdns-mpsigner serves DNS on to the public,
// when the operator says it does (PortLayout.SignerPort53).
const signerDns53Port = 53

// withDefaults returns pl with each port that is not known (zero) set to
// its built-in default. SignerPort53 is left as it is: no unless said.
func (pl PortLayout) withDefaults() PortLayout {
	set := func(p *int, dflt int) {
		if *p == 0 {
			*p = dflt
		}
	}
	set(&pl.SignerDns, defaultSignerDnsPort)
	set(&pl.SignerApi, defaultSignerApiPort)
	set(&pl.CombinerDns, defaultCombinerDnsPort)
	set(&pl.CombinerApi, defaultCombinerApiPort)
	set(&pl.AgentDns, defaultAgentDnsPort)
	set(&pl.AgentApi, defaultAgentApiPort)
	set(&pl.AgentSyncApi, defaultAgentSyncApiPort)
	set(&pl.AuditorDns, defaultAuditorDnsPort)
	set(&pl.AuditorApi, defaultAuditorApiPort)
	set(&pl.AuditorSyncApi, defaultAuditorSyncApiPort)
	return pl
}

// portUse is one port of the layout and what uses it.
type portUse struct {
	what string
	port int
}

// uses lists the ports of the layout in table order; the auditor's only
// when there is an auditor, and 53 only when the signer serves it.
func (pl PortLayout) uses(withAuditor bool) []portUse {
	u := []portUse{
		{"tdns-mpsigner DNS", pl.SignerDns},
	}
	if pl.SignerPort53 {
		u = append(u, portUse{"tdns-mpsigner DNS (port 53)", signerDns53Port})
	}
	u = append(u,
		portUse{"tdns-mpsigner management API", pl.SignerApi},
		portUse{"tdns-mpcombiner DNS", pl.CombinerDns},
		portUse{"tdns-mpcombiner management API", pl.CombinerApi},
		portUse{"tdns-mpagent DNS", pl.AgentDns},
		portUse{"tdns-mpagent management API", pl.AgentApi},
		portUse{"tdns-mpagent sync API", pl.AgentSyncApi},
	)
	if withAuditor {
		u = append(u,
			portUse{"tdns-mpauditor DNS", pl.AuditorDns},
			portUse{"tdns-mpauditor management API", pl.AuditorApi},
			portUse{"tdns-mpauditor sync API", pl.AuditorSyncApi},
		)
	}
	return u
}

// check refuses a layout with a port outside 1-65535 or a port used
// twice: every role binds the same host, so two listeners on one port
// would leave one role without it.
func (pl PortLayout) check(withAuditor bool) error {
	if pl.SignerDns == signerDns53Port {
		return fmt.Errorf("tdns-mpsigner DNS port %d: port 53 is the port-53 question's; give the signer a port of its own", signerDns53Port)
	}
	seen := map[int]string{}
	for _, u := range pl.uses(withAuditor) {
		if u.port < 1 || u.port > 65535 {
			return fmt.Errorf("%s port %d is not in 1-65535", u.what, u.port)
		}
		if first, dup := seen[u.port]; dup {
			return fmt.Errorf("port %d is used twice: %s and %s", u.port, first, u.what)
		}
		seen[u.port] = u.what
	}
	return nil
}

// portNumber accepts a port number, 1-65535.
func portNumber(s string) error {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("%q is not a port number (1-65535)", s)
	}
	return nil
}

// signerDnsPort accepts a port number other than 53: whether the signer
// serves port 53 is the port-53 question's, asked after the ports.
func signerDnsPort(s string) error {
	if err := portNumber(s); err != nil {
		return err
	}
	if n, _ := strconv.Atoi(s); n == signerDns53Port {
		return fmt.Errorf("port 53 is the port-53 question's, asked after the ports (should tdns-mpsigner also serve DNS on port 53?); give the signer a port of its own here")
	}
	return nil
}

// askPort asks one port, with cur as the default. Closed input keeps cur.
func askPort(p *Prompter, label string, cur int) int {
	return askPortWith(p, label, cur, portNumber)
}

// askPortWith is askPort with validator v.
func askPortWith(p *Prompter, label string, cur int, v func(string) error) int {
	ans := p.Ask(label, strconv.Itoa(cur), v)
	n, err := strconv.Atoi(ans)
	if err != nil {
		return cur
	}
	return n
}

// askSignerPort53 asks whether tdns-mpsigner also serves DNS on port 53,
// with cur as the default: no on a first run, and on a re-run whether the
// signer's config has a port 53 listener.
func askSignerPort53(p *Prompter, cur bool) bool {
	fmt.Fprintln(p.Out, "\n=== tdns-mpsigner and port 53 ===")
	fmt.Fprintln(p.Out, "Only a signer that itself serves the zones to the public needs port 53.")
	fmt.Fprintln(p.Out, "A signer that ships the signed zones to downstream secondaries does not.")
	return p.AskYesNo("Should tdns-mpsigner also serve DNS on port 53?", cur)
}

// askPorts asks every port of the layout, each with its current value as
// the default, and whether the signer serves port 53.
func askPorts(p *Prompter, cur PortLayout, withAuditor bool) PortLayout {
	out := cur
	fmt.Fprintln(p.Out, "\n=== Ports ===")
	out.SignerDns = askPortWith(p, "tdns-mpsigner DNS port", cur.SignerDns, signerDnsPort)
	out.SignerApi = askPort(p, "tdns-mpsigner management API port", cur.SignerApi)
	out.CombinerDns = askPort(p, "tdns-mpcombiner DNS port", cur.CombinerDns)
	out.CombinerApi = askPort(p, "tdns-mpcombiner management API port", cur.CombinerApi)
	out.AgentDns = askPort(p, "tdns-mpagent DNS port", cur.AgentDns)
	out.AgentApi = askPort(p, "tdns-mpagent management API port", cur.AgentApi)
	out.AgentSyncApi = askPort(p, "tdns-mpagent sync API port", cur.AgentSyncApi)
	if withAuditor {
		out.AuditorDns = askPort(p, "tdns-mpauditor DNS port", cur.AuditorDns)
		out.AuditorApi = askPort(p, "tdns-mpauditor management API port", cur.AuditorApi)
		out.AuditorSyncApi = askPort(p, "tdns-mpauditor sync API port", cur.AuditorSyncApi)
	}
	out.SignerPort53 = askSignerPort53(p, cur.SignerPort53)
	return out
}

// showPortTable prints the port layout about to be written. The auditor
// row is included only when the auditor role was opted into, and 53 for
// the signer only when it serves port 53.
func showPortTable(w io.Writer, pl PortLayout, withAuditor bool) {
	signerDns := strconv.Itoa(pl.SignerDns)
	if pl.SignerPort53 {
		signerDns += ", " + strconv.Itoa(signerDns53Port)
	}
	fmt.Fprintln(w, "\nPort layout:")
	fmt.Fprintf(w, "   %-17s %-12s %-10s %s\n", "role", "DNS", "mgmt API", "sync API")
	fmt.Fprintf(w, "   %-17s %-12s %-10d %s\n", "tdns-mpsigner", signerDns, pl.SignerApi, "-")
	fmt.Fprintf(w, "   %-17s %-12d %-10d %s\n", "tdns-mpcombiner", pl.CombinerDns, pl.CombinerApi, "-")
	fmt.Fprintf(w, "   %-17s %-12d %-10d %d\n", "tdns-mpagent", pl.AgentDns, pl.AgentApi, pl.AgentSyncApi)
	if withAuditor {
		fmt.Fprintf(w, "   %-17s %-12d %-10d %d\n", "tdns-mpauditor", pl.AuditorDns, pl.AuditorApi, pl.AuditorSyncApi)
	}
}
