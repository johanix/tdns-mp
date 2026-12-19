# Initial Provider Configuration (Manual)

This document is the long-form manual configuration guide
for the per-provider services (agent, combiner, signer).
**For most setups you do not need it** — run
`tdns-mpcli config mwe` instead, which interviews you for
a handful of values and generates configs of the same
shape, plus keys, certificates, access files, an example
zone and the CLI entries, automatically. See
[Quickstart](quickstart.md).

Read this guide when `config mwe` is not
appropriate: e.g. you are integrating tdns-mp into
existing configuration management, you need a
non-standard port layout, or you are debugging a
generated config and want to understand each field.

Everything below assumes a single-host deployment where
all three services run on the same machine, distinguished
by port. A multi-host deployment uses the same
configuration shape with different addresses. The
annotated sample configs in the source tree
(`cmd/*/tdns-mp*.sample.yaml`) document further optional
keys.

## 1. Overview

| Service    | Binary            | Role     | DNS port | Mgmt API port |
|------------|-------------------|----------|----------|---------------|
| Agent      | tdns-mpagent      | agent    | 8054     | 7054          |
| Combiner   | tdns-mpcombiner   | combiner | 8055     | 7055          |
| Signer     | tdns-mpsigner     | signer   | 8053, 53 | 7053          |
| Auditor    | tdns-mpauditor    | auditor  | 8056     | 7056          |
| CLI        | tdns-mpcli        | tool     | --       | --            |

The agent also starts its agent-to-agent sync API on port
9054 (the auditor on 9056). The auditor is optional; see
[The Auditor](auditor.md). `dog`, the query tool used
below, comes with tdns.

The signer should also listen on port 53 so it can interact
with other authoritative nameservers for zone transfers etc.

```
  External            NOTIFY + XFR
  Auth Server  --------------------->  Combiner (:8055)
  (ZONESERVER,                              |
   customer zone)                           | NOTIFY + XFR
                                            v
                                          Signer (:8053, :53)
                                            |
                                            | NOTIFY + XFR, KEYSTATE
                                            v
                                          Agent (:8054)
                                            |
                                            | BEAT/SYNC (DNS CHUNK)
                                            v
                                        Remote Agents
                                       (other providers)
```

The external auth server publishes the customer zone and sends
it to all providers' combiners. Each combiner merges it with
contributions from all providers. The signer signs it. The
agent coordinates with peer agents at other providers.

## 2. Prerequisites

There are three primary prerequisites:

1. A zone from which the agent identity may be delegated.
2. A "customer zone" to test with.
3. A public IP address (referred to as `PUBADDRESS`
   throughout this guide) from which to provide service
   on various ports.

### 2.1 The Agent's Parent Zone

Each provider's agent has a DNS identity (published in the
customer zone's HSYNC3 record). Remote agents discover each
other by looking up DNS records under this identity name:

- A **URI** record describing where the agent listens.
- An **SVCB** record with additional agent details.
- A **JWK** record containing the agent's public
  encryption key.

The agent generates, publishes, and DNSSEC-signs all of
these records automatically into its own zone. However,
for remote agents to look up this information (a process
called "agent discovery"), the agent's zone must be
delegated in the public DNS namespace.

Assume that the "test provider" controls the domain name
"alpha.example." and that it is possible to delegate the
zone "agent.alpha.example." to the multi-provider agent
(and/or its secondaries).

The zone "agent.alpha.example." should be delegated to the
intended auth servers for this zone. The secondaries (if
any) should be configured to listen to NOTIFYs from and
request zone transfers from PUBADDRESS:8054 (or whatever
port is configured for the agent).

### 2.2 HSYNC3 and HSYNCPARAM Records

Agent discovery is initiated when a local agent and a
remote agent are both present in the same HSYNC3 RRset
for a customer zone. The HSYNC3 record defines the
*identity* of an entity (typically a DNS provider). It
does not say anything about what *role* that entity has
been assigned by the customer.

The HSYNCPARAM record defines the roles for each entity
listed in the HSYNC3 records. There must be exactly one
HSYNCPARAM record per zone; multiple HSYNCPARAM records
in the same zone is not allowed. The roles that may be
specified in the HSYNCPARAM are:

- **servers** -- providers that serve the zone via
  authoritative nameservers
- **signers** -- providers that sign the zone
- **auditors** -- entities that observe the zone
- **nsmgmt** -- who is responsible for managing the NS
  RRset for the zone
- **parentsync** -- who is responsible for synchronizing
  delegation information with the parent zone

### 2.3 The Customer Zone

You need a zone published on the Internet from a separate host.
This is the zone that TDNS will manage across multiple
providers.

Publish this zone from any authoritative DNS server you
control, on a host reachable from the Internet. The server
must:

1. Allow outbound zone transfers (AXFR/IXFR) to your
   combiner's public address (port 8055 by default).
2. Send NOTIFY to your combiner's public address.
3. Send NOTIFY to the combiner of any other provider
   participating in the same zone.

The address of this server is referred to as `ZONESERVER`
below -- it must be a different host from where TDNS runs
(otherwise the zone can only be served to one provider).
For a single-provider test without such a server, the
combiner can load the zone from a zone file instead, as
the example zone `config mwe` generates does.

Example zone file for `customer.zone.`:

```
$ORIGIN customer.zone.
$TTL 3600

customer.zone.   SOA  ns1.customer.zone. hostmaster.customer.zone. (
                      2026031901  ; serial
                      3600        ; refresh
                      900         ; retry
                      604800      ; expire
                      300         ; minimum
                      )

; Nameservers -- one per provider
customer.zone.        NS   ns1.customer.zone.
customer.zone.        NS   ns2.bravo.example.

; Glue for our own NS
ns1.customer.zone.    A    PUBADDRESS

; Multi-provider coordination records
; HSYNC3: one record per provider
;   Format: owner HSYNC3 state label identity upstream
customer.zone.        HSYNC3  ON  alpha  agent.alpha.example.  .
customer.zone.        HSYNC3  ON  bravo  agent.bravo.example.  .

; HSYNCPARAM: zone-wide multi-provider policy
customer.zone.        HSYNCPARAM  servers="alpha,bravo" nsmgmt="agent" signers="alpha,bravo"

; Example content
www.customer.zone.    A    PUBADDRESS
mail.customer.zone.   A    PUBADDRESS
customer.zone.        MX   10 mail.customer.zone.
```

Configure your authoritative server to allow zone transfers
to your combiner's public address and send NOTIFY to it on
port 8055.

### 2.4 Placeholders

The configuration files below use these placeholders:

- `PUBADDRESS` -- the host's public IP address
- `PUBSECONDARY` -- IP address of the secondary for the
  agent zone
- `ZONESERVER` -- IP address of the external auth server
  hosting the customer zone

Replace them after installing the configs:

```sh
sed -i 's/PUBADDRESS/198.51.100.1/g' /etc/tdns/*.yaml
sed -i 's/PUBSECONDARY/192.0.2.10/g' /etc/tdns/*.yaml
sed -i 's/ZONESERVER/203.0.113.10/g' /etc/tdns/*.yaml
```

## 3. Building and Installation

tdns-mp needs Go 1.25 or later. tdns and tdns-transport
are Go module dependencies, fetched at the versions
tdns-mp pins.

```sh
git clone https://github.com/johanix/tdns-mp.git

cd tdns-mp/cmd
make

# Install (as root)
sudo make install
# Installs:
#   /usr/local/bin/tdns-mpcli
#   /usr/local/libexec/tdns-mpagent
#   /usr/local/libexec/tdns-mpcombiner
#   /usr/local/libexec/tdns-mpsigner
#   /usr/local/libexec/tdns-mpauditor
```

tdns-mpsigner's algorithm registrations are generated
from `cmd/mpsigner/algs.list` by tdns-genalgs (built from
tdns's `cmdv2/genalgs`, found on the PATH or in a sibling
tdns checkout) against a dnssec-algorithms checkout. The
first build prints the command to run once when the
generated files are missing.

Create the directory structure:

```sh
sudo mkdir -p /etc/tdns/certs /etc/tdns/zones /etc/tdns/keys
sudo mkdir -p /var/lib/tdns
sudo mkdir -p /var/log/tdns
```

## 4. Configuration

### 4.1 Generating Certificates and Keys

TLS certificates (for the management API and the agent's
sync API), one per service:

```sh
for role in agent combiner signer; do
   sudo openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
      -subj "/CN=$role.alpha.example" \
      -addext "subjectAltName=DNS:$role.alpha.example,DNS:localhost,IP:127.0.0.1,IP:PUBADDRESS" \
      -keyout /etc/tdns/certs/$role.key -out /etc/tdns/certs/$role.crt
done
```

Multi-provider synchronization requires both private
(encrypted) and authenticated (signed) communication
between agents. While DNSSEC provides authentication,
it does not provide encryption. For this reason DNS
multi-provider uses JSON Web Keys (JWKs, RFC 7517)
which support both operations. The experimental JWK
DNS record type is a direct representation of the
standard JWK format as defined in RFC 7517.

Communication between roles (agent to agent, agent to
combiner, etc.) uses another experimental DNS record
type, CHUNK. A CHUNK record carries a JWS(JWE(JWT))
in JOSE terms: a signed (JWS, RFC 7515) and encrypted
(JWE, RFC 7516) payload in JOSE standard format (JWT,
RFC 7519). See also RFC 7518 (JWA) for the underlying
algorithm definitions.

JOSE keypairs (for securing CHUNK transport between services):

```sh
for role in agent combiner signer; do
   sudo tdns-mpcli signer keys generate --jose \
      --jose-outfile /etc/tdns/keys/$role.jose.priv.json \
      --jose-pubfile /etc/tdns/keys/$role.jose.pub.json
done
```

### 4.2 Combiner Configuration

`/etc/tdns/tdns-mpcombiner.yaml`:

```yaml
multi-provider:
   role:         combiner
   identity:     combiner.alpha.example.
   long_term_jose_priv_key: /etc/tdns/keys/combiner.jose.priv.json
   agents:
      - identity: agent.alpha.example.
        address:  '127.0.0.1:8054'
        long_term_jose_pub_key: /etc/tdns/keys/agent.jose.pub.json

service:
   name:       TDNS-MPCOMBINER
   binary:     /usr/local/libexec/tdns-mpcombiner   # what "daemon start" runs

listeners:
   addresses:  [ 'PUBADDRESS:8055', '127.0.0.1:8055' ]
   transports: [ do53 ]

authengine:
   outbound-soa-serial: persist

apiserver:
   addresses:   [ '127.0.0.1:7055' ]
   certfile:    /etc/tdns/certs/combiner.crt
   keyfile:     /etc/tdns/certs/combiner.key

db:
   file: /var/lib/tdns/tdns-mpcombiner.db

log:
   file:  /var/log/tdns/tdns-mpcombiner.log
   level: info

templates:
   - name:        mpzone
     store:       map
     options:     [ multi-provider ]
     notify:      [ { addr: '127.0.0.1:8053', key: NOKEY } ]
     downstreams: [ { prefix: '127.0.0.1/32', key: NOKEY } ]

zones:
   - name:        customer.zone.
     template:    mpzone
     type:        secondary
     primaries:   [ { addr: 'ZONESERVER:53', key: NOKEY } ]
```

`notify` and `primaries` entries name a TSIG key in `key:`
where transfers are authenticated; `downstreams` lists who
may transfer the zone from this server.

`agents:` lists exactly one agent, the provider's own. The
combiner acts by the zone's instructions as that agent hands
them to it, not by its own copy of the zone, and it refuses
to start with more than one agent ("a multi-provider combiner
has more than one agent").

### 4.3 Signer Configuration

`/etc/tdns/tdns-mpsigner.yaml`:

```yaml
multi-provider:
   role:         signer
   active:       true
   identity:     signer.alpha.example.
   long_term_jose_priv_key: /etc/tdns/keys/signer.jose.priv.json
   agents:
      - identity: agent.alpha.example.
        address:  '127.0.0.1:8054'
        long_term_jose_pub_key: /etc/tdns/keys/agent.jose.pub.json

service:
   name:       TDNS-MPSIGNER
   binary:     /usr/local/libexec/tdns-mpsigner   # what "daemon start" runs

listeners:
   addresses:  [ 'PUBADDRESS:53', 'PUBADDRESS:8053', '127.0.0.1:8053' ]
   transports: [ do53 ]

authengine:
   outbound-soa-serial: persist

apiserver:
   addresses:  [ '127.0.0.1:7053' ]
   certfile:   /etc/tdns/certs/signer.crt
   keyfile:    /etc/tdns/certs/signer.key

dnssec:
   kasp:
      propagation-delay: 5m
      check-interval:    1m
      standby-zsk-count: 1
      standby-ksk-count: 0
   policies:
      default:
         algorithm: ED25519
         ksk:
            lifetime: forever
         zsk:
            lifetime: forever
         csk:
            lifetime: none
         sigvalidity:
            default:  6h
            dnskey:   6h
            ds:       6h

db:
   file: /var/lib/tdns/tdns-mpsigner.db

log:
   file:  /var/log/tdns/tdns-mpsigner.log
   level: info

templates:
   - name:         mpzone
     type:         secondary
     store:        map
     primaries:    [ { addr: '127.0.0.1:8055', key: NOKEY } ]
     options:      [ multi-provider ]
     dnssecpolicy: default
     notify:       [ { addr: '127.0.0.1:8054', key: NOKEY } ]
     downstreams:  [ { prefix: '127.0.0.1/32', key: NOKEY } ]

zones:
   - name:      customer.zone.
     template:  mpzone
```

The `sigvalidity` values are for a testbed. `dnskey` is
the validity of the signatures over the DNSKEY RRset, `ds`
over DS RRsets, `default` over everything else. tdns
refuses a validity at or below 2 × (largest served TTL +
`kasp.propagation-delay`) and warns below 4 ×; in
production use days rather than hours, with a propagation
delay that matches your secondaries.

`agents:` lists exactly one agent, the provider's own, as for
the combiner. The signer signs by the zone's instructions as
that agent hands them to it, not by its own copy of the zone,
and it refuses to start with more than one agent ("a
multi-provider signer has more than one agent").

### 4.4 Agent Configuration

`/etc/tdns/tdns-mpagent.yaml`:

```yaml
multi-provider:
   role:         agent
   identity:     agent.alpha.example.
   supported_mechanisms: [ dns ]
   long_term_jose_priv_key: /etc/tdns/keys/agent.jose.priv.json
   combiner:
      identity:  combiner.alpha.example.
      address:   '127.0.0.1:8055'
      long_term_jose_pub_key: /etc/tdns/keys/combiner.jose.pub.json
   signer:
      identity:  signer.alpha.example.
      address:   '127.0.0.1:8053'
      long_term_jose_pub_key: /etc/tdns/keys/signer.jose.pub.json
   local:
      nameservers: [ ns1.alpha.example. ]
      notify:      [ 'PUBSECONDARY:53' ]
   api:
      addresses:
         publish:  []
         listen:   [ '127.0.0.1:9054' ]
      baseurl:     https://api.{TARGET}:{PORT}/api/v1
      port:        9054
      certfile:    /etc/tdns/certs/agent.crt
      keyfile:     /etc/tdns/certs/agent.key
   dns:
      addresses:
         publish:  [ PUBADDRESS ]
         listen:   [ 'PUBADDRESS:8054' ]
      baseurl:     dns://dns.{TARGET}:{PORT}/
      port:        8054
   syncengine:
      intervals:
         beatinterval: 30

service:
   name:       TDNS-MPAGENT
   binary:     /usr/local/libexec/tdns-mpagent   # what "daemon start" runs

listeners:
   addresses:  [ 'PUBADDRESS:8054', '127.0.0.1:8054' ]
   transports: [ do53 ]

apiserver:
   addresses:  [ '127.0.0.1:7054' ]
   certfile:   /etc/tdns/certs/agent.crt
   keyfile:    /etc/tdns/certs/agent.key

parentsync:
   schemes:    [ notify, update ]
   update:
      keygen:
         algorithm: ED25519

imrengine:
   active:     true
   require-dnssec-validation: true

dnssec:
   kasp:
      propagation-delay: 5m
   policies:
      default:
         algorithm: ED25519
         ksk:
            lifetime: forever
         zsk:
            lifetime: forever
         csk:
            lifetime: none
         sigvalidity:
            default:  6h
            dnskey:   6h
            ds:       6h

db:
   file: /var/lib/tdns/tdns-mpagent.db

log:
   file:  /var/log/tdns/tdns-mpagent.log
   level: info

templates:
   - name:      mpzone
     type:      secondary
     store:     map
     primaries: [ { addr: '127.0.0.1:8053', key: NOKEY } ]
     options:   [ multi-provider ]

zones:
   - name:      customer.zone.
     template:  mpzone
```

The `dns` block is what peers are told about this agent;
its listen address must be one the `listeners:` block
binds. The `api` block's listener always starts; with
`publish` empty and no `api` in `supported_mechanisms` it
is not advertised. The `dnssec:` policy signs the agent's
identity zone.

With the `parentsync:` block (and `imrengine` active) the
agent also publishes the CDS of the identity zone it
builds and sends its DS to the parent; the auditor does
the same. An identity zone listed under `zones:` is
synced in the same way when its own config gives it the
`parentsync` option (`options: [ parentsync ]`). Without
the option it gets none of that (no CDS, no DS sent, no
delegation sync), which the daemon says in a warning in
its log at start: a validating peer does not trust that
zone's TLSA without a DS, so give the zone the
`parentsync` option, leave it out of `zones:` and let
the daemon build it, or install its DS at the parent by
hand.

`kasp.propagation-delay` has a second use on the agent. It
is this provider's word on how long a change needs to
reach all of its nameservers. The agent announces it to
the other providers' agents, and the agent that leads a
zone holds a NOTIFY to the zone's parent for the largest
value among the providers that serve the zone (see
[Multi-Provider Advanced Topics §1.3](multi-provider-advanced.md#13-the-notify-scheme-child-side)).
Left unset, the value is tdns's default of one hour.

### 4.5 Access Files and CLI Configuration

A daemon takes TLS clients on its management API once its
access file is there: `<config dir>/<config name>-access.yaml`,
or `apiserver.access-file`. The daemon never creates it.
Create each, empty, before the daemon first starts:

```sh
touch /etc/tdns/tdns-mpcombiner-access.yaml
touch /etc/tdns/tdns-mpsigner-access.yaml
touch /etc/tdns/tdns-mpagent-access.yaml
```

Then add each daemon to `/etc/tdns/tdns-mpcli.yaml`, as
root on this host. `config add` writes a complete entry,
named after the role, with its `command:` from the
config's `service.binary`:

```sh
tdns-mpcli config add --name combiner /etc/tdns/tdns-mpcombiner.yaml
tdns-mpcli config add --name signer   /etc/tdns/tdns-mpsigner.yaml
tdns-mpcli config add --name agent    /etc/tdns/tdns-mpagent.yaml
```

The entries look like this, with the daemon's TCP address
and certificate pins:

```yaml
apiservers:
   - name:        combiner
     role:        combiner
     baseurl:     https://127.0.0.1:7055/api/v1
     pins:        [ "<the daemon certificate's SPKI pin>" ]
     config-file: /etc/tdns/tdns-mpcombiner.yaml
     command:     /usr/local/libexec/tdns-mpcombiner
   ...
```

An entry's name is its command word (`tdns-mpcli agent
...` uses the entry named `agent`). Run as root on this
host, tdns-mpcli reaches each daemon over the local admin
socket its config names, with no API key and no
certificate. Once a daemon runs, `tdns-mpcli config update
<entry> --cert` enrols your client certificate with it,
for the TCP API. See [tdns-mpcli](app-mpcli.md).

Check each daemon config before starting it:

```sh
tdns-mpcli agent config check --offline
tdns-mpcli combiner config check --offline
tdns-mpcli signer config check --offline
```

## 5. Running the Servers

All three services must be running before the agent will
receive the customer zone. Once the zone arrives, the
agent analyzes its HSYNC3 and HSYNCPARAM records and
initiates discovery of remote agents.

With the CLI entries in place, `tdns-mpcli <entry> daemon
start` starts each one (as root, for the signer's port
53). To watch them in the foreground instead:

```sh
# Terminal 1: Combiner
/usr/local/libexec/tdns-mpcombiner --config /etc/tdns/tdns-mpcombiner.yaml

# Terminal 2: Signer (binds port 53, so as root)
/usr/local/libexec/tdns-mpsigner --config /etc/tdns/tdns-mpsigner.yaml

# Terminal 3: Agent
/usr/local/libexec/tdns-mpagent --config /etc/tdns/tdns-mpagent.yaml
```

## 6. Testing

### 6.1 Check zone loads

```sh
# Query the combiner for the zone
dog @127.0.0.1:8055 customer.zone. SOA

# Query the signer (should have DNSSEC signatures)
dog @127.0.0.1:8053 +dnssec customer.zone. SOA

# Query the agent
dog @127.0.0.1:8054 customer.zone. SOA
```

### 6.2 Check HSYNC3 and HSYNCPARAM records

`dog` is also the right tool for the private RR types
tdns-mp uses — `dig` cannot decode the RDATA:

```sh
# HSYNC3 records (type code 65285)
dog @127.0.0.1:8055 customer.zone. HSYNC3

# HSYNCPARAM record (type code 65286)
dog @127.0.0.1:8055 customer.zone. HSYNCPARAM
```

### 6.3 Check agent status

```sh
# Zone list
tdns-mpcli agent zone list
agent.alpha.example.  primary    ready  false  false  [allow-updates automatic-zone online-signing]
customer.zone.        secondary  ready  false  false  [multi-provider on-conflict-db-wins]

# HSYNCPARAM as each role reads it
tdns-mpcli agent zone mplist

# Peer discovery status
tdns-mpcli agent peer list

# Gossip state (if multiple providers configured)
tdns-mpcli agent gossip state --zone customer.zone.
```
