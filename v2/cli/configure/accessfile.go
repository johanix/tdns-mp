/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * mpcli configure subpackage: the daemons' access files.
 *
 * One per daemon, at tdns's default path beside its config, written only
 * when it does not exist, with the operator's client commented out: the
 * daemon takes no TLS client until the operator uncomments it.
 */
package configure

import (
	"errors"
	"fmt"
	"os"
	"strings"

	tdns "github.com/johanix/tdns/v2"
)

// accessFilePath is the access file of the daemon whose config is daemonCfg:
// tdns's default, <config dir>/<config name>-access.yaml, the file the
// daemon reads when its config names none.
func accessFilePath(daemonCfg string) string {
	return tdns.ApiAccessFilePath("", daemonCfg)
}

// renderAccessFile is the access file of the daemon whose config is
// daemonCfg, reached by tdns-mpcli as name: the operator's client, with pin,
// commented out, and above it how to switch network access on.
func renderAccessFile(daemonCfg, name, pin string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `# Access file of the daemon that runs
#    %s
# Who may use its management API over TCP, by client certificate pin, and
# with which role.
# Written by tdns-mpcli configure only when it does not exist; the daemon
# refuses it when group or others may write it (keep it mode 0600).
#
# Network access is switched off: the client below is commented out. To
# switch it on, uncomment its three lines (remove the "#" and nothing
# else), then run
#    tdns-mpcli %s config reload     (or restart the daemon)
#    tdns-mpcli --tcp %s ping
clients:
#   - name: %s
#     pin: %s
#     role: %s
`, daemonCfg, name, name, accessClientName, pin, accessClientRole)
	return b.String()
}

// accessState is how an access file stands with the operator's client.
type accessState int

const (
	accessAbsent     accessState = iota // no file
	accessOn                            // a client with the pin, not disabled
	accessCommented                     // the pin only in a comment (as written)
	accessLacking                       // the file does not have the pin
	accessDisabled                      // a client with the pin, disabled
	accessUnreadable                    // a file that does not load
)

// readAccessState reads the access file at path and says how it stands with
// the client whose pin is pin. err is set for a file that does not load.
func readAccessState(path, pin string) (accessState, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return accessAbsent, nil
	}
	if err != nil {
		return accessUnreadable, err
	}
	af, err := tdns.ParseAccessFile(data)
	if err == nil {
		err = tdns.ValidateAccessFile(af)
	}
	if err != nil {
		return accessUnreadable, err
	}
	for _, c := range af.Clients {
		if c.Pin == pin {
			if c.Disabled {
				return accessDisabled, nil
			}
			return accessOn, nil
		}
	}
	if strings.Contains(string(data), pin) {
		return accessCommented, nil
	}
	return accessLacking, nil
}
