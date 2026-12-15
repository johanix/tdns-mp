# Quickstart

This guide brings up a complete tdns-mp deployment for a
single provider — combiner, signer and agent on one host,
optionally with an auditor — using `tdns-mpcli configure`
to generate the configuration files. The generated stack
carries an example zone, `mptest.example.`, from the
combiner through the signer to the agent, so you can see
data move before any real customer zone exists. The
generated values (short signature lifetimes, a 5-minute
key propagation delay) suit a testbed.

If you need to write the configuration files by hand (for
example to fit existing configuration management), see
[Initial Provider Configuration](initial-provider-configuration.md)
instead.

## 1. Prerequisites

You need:

1. A host with the tdns-mp binaries installed:
   - `/usr/local/libexec/tdns-mpagent`
   - `/usr/local/libexec/tdns-mpcombiner`
   - `/usr/local/libexec/tdns-mpsigner`
   - `/usr/local/libexec/tdns-mpauditor` (optional)
   - `/usr/local/bin/tdns-mpcli`
   - `openssl` on the PATH (for the TLS certificates)
2. A public IP address from which to serve DNS and accept
   peer connections.
3. A DNS identity per role under a zone you control —
   e.g. `agent.alpha.example.`,
   `signer.alpha.example.`,
   `combiner.alpha.example.`. The agent identity is
   published in customer zones' HSYNC3 records so peers
   can find you.

For other providers (or an auditor) to discover the
agent, the agent's identity zone (`agent.alpha.example.`
in the example) must be delegated in the public DNS to
nameservers that hold the agent's auto-generated URI,
SVCB and JWK records. The agent publishes those records
itself; secondaries elsewhere pick up the zone from the
agent's DNS listener (`<public-ip>:8054`). A single stack
runs without the delegation.

Optionally:

4. An auditor identity (e.g. `auditor.alpha.example.`)
   if you want to run a tdns-mpauditor in parallel. The
   `configure` command will ask.

## 2. Generate Configuration

```sh
sudo tdns-mpcli configure
```

The interview asks for:

- **Keys directory** (default `/etc/tdns/keys`).
- **Certs directory** (default `/etc/tdns/certs`).
- **Public IP** — advertised to peers, in the TLS certs
  and in the example zone, and, with an internal IP other
  than loopback, the address a tdns-mpcli on another host
  uses (see "Network access" below). It
  must be an address others can reach: loopback
  (`127.0.0.0/8`, `::1`), unspecified, multicast,
  link-local and reserved addresses are refused; a
  private one (RFC 1918, or an IPv6 ULA such
  as `fd00::5`) is fine for a local test. There is no
  built-in default: on a re-run it is the configs'
  public IP, or else their internal IP, when that is
  acceptable.
- **Internal IP** — the bind address of the management
  APIs (the CLI entries' `baseurl:`) and the address the
  roles dial each other on.
  Use `127.0.0.1` for single-host; on AWS / multi-host
  use the local interface address. It is one address of
  this host: `0.0.0.0` and `::` are refused, and either
  one in the configs is not offered as the default.
- **Agent identity**, **signer identity**, **combiner
  identity** — the FQDNs from the prerequisites.
- **Auditor?** — yes/no; if yes, auditor identity. A
  no on a re-run leaves an existing
  `tdns-mpauditor.yaml` on disk as it is, and so its
  access file and the auditor entry in `tdns-mpcli.yaml`
  if they are there; the note says which. Remove the
  auditor config to drop the auditor for good, or the
  next run offers it again.
- **Agent identity zone NS records** and **NOTIFY
  targets** for the secondaries that will hold it. Both
  optional; Enter keeps the default shown, `-` gives
  none. The NS records name hosts: an IP address is
  refused, and one left in the config by an earlier run
  is not offered as the default.
- **Signer on port 53?** — yes/no, default no. Only a
  signer that itself serves the zones to the public needs
  port 53; one that ships the signed zones to downstream
  secondaries does not. On a re-run the default is
  whether the signer's config listens on 53.
- **Downstream secondaries of the signer** — the IP
  address (or IP:port; port 53 if none) of each
  nameserver that transfers the signed zones from the
  signer's DNS port and serves them to the public.
  configure puts each one in `notify` and `downstreams`
  of the `mpzone` template in `tdns-mpsigner.yaml`,
  besides the agent and the internal address. Optional;
  `-` gives none. A signer without port 53 reaches the
  public only through them. Refused: an address of this
  host (the internal or the public IP, or loopback) on
  the DNS port of the agent, the signer, the combiner or,
  with an auditor, the auditor, and an address of the other
  family than the internal IP's: the signer listens on
  that family's wildcard, and `::` takes IPv4 on some
  platforms only.

It then shows the port layout (the defaults below, with
53 for the signer only if you said yes):

| Role            | DNS      | Mgmt API | Sync API |
|-----------------|----------|----------|----------|
| tdns-mpsigner   | 8053     | 7053     | —        |
| tdns-mpcombiner | 8055     | 7055     | —        |
| tdns-mpagent    | 8054     | 7054     | 9054     |
| tdns-mpauditor  | 8056     | 7056     | 9056     |

If you do not accept it, configure asks each port, with
the current one as the default, and the port-53 question
again, then shows the table once more. A port must be
1-65535 and used once. On a re-run the ports in the
existing configs are the defaults.

Once you accept the layout and confirm the preview, it:

1. Generates any missing JOSE keypairs (one per role,
   used to secure the CHUNK transport).
2. Generates any missing TLS certificates (one per role,
   for the management API's TCP address and the agent's
   and auditor's sync API), and the client certificate
   tdns-mpcli presents over TCP,
   `/etc/tdns/certs/client.crt` and `client.key` (the
   pair tdns-cli and tdns-mpcli share; made as
   `tdns-mpcli client init` makes it, and reused when it
   is there).
3. Writes YAML configs under `/etc/tdns/`:
   `tdns-mpagent.yaml`, `tdns-mpcombiner.yaml`,
   `tdns-mpsigner.yaml`, `tdns-mpcli.yaml` and, with an
   auditor, `tdns-mpauditor.yaml`. `tdns-mpcli.yaml` is
   written only when it does not exist yet, mode 0600;
   after that, `tdns-mpcli config add` and `config
   update` maintain it, and configure lists what it
   would have put in it that it lacks.
   Beside each daemon config it writes the daemon's
   access file, `tdns-mpsigner-access.yaml` and so on,
   mode 0600, only when it does not exist (see "Network
   access" below).
4. Writes the example zone file
   `/etc/tdns/zones/mptest.example.zone` if it does not
   exist. Its HSYNC3 records name your agent (and
   auditor); its HSYNCPARAM makes this provider the only
   server and signer. The provider label is derived from
   the agent identity: `alpha` for
   `agent.alpha.example.`.
5. Pings any already-running daemons on their local
   admin sockets before overwriting their config, so you
   do not get blindsided by a restart-on-edit.

Re-runs are safe: existing values (the port layout and
the signer's downstream secondaries among them) become
the prompt defaults, existing key material and the
example zone file are left alone (missing ones are
made, also on a run that changes no config), and you
are asked before any live server's config is replaced.
A new client certificate has a new pin: an access file
configure left as it is then lacks it, and the run says
what to add. A re-run
renders the daemon configs anew, though: any other hand
edit of them is replaced. The preview compares the old
and the new file line by line, by position: an edited
line shows as a changed line, but an added or removed
line shifts the rest, which then shows as changed too.
Read it with that in mind; answer no there and redo the
edit afterwards, or keep it out of configure's way.

### Network access

configure sets up what tdns-mpcli needs to reach the
daemons' management APIs over TCP, and leaves it
switched off. On another host, that takes an internal IP
other than loopback: with the default `127.0.0.1`, only
tdns-mpcli on this host reaches the APIs.

Each entry in `tdns-mpcli.yaml` names its role, its
daemon's config and its API over TCP:

```yaml
apiservers:
   - name:         signer
     role:         signer
     config-file:  /etc/tdns/tdns-mpsigner.yaml
     command:      /usr/local/libexec/tdns-mpsigner
     baseurl:      https://127.0.0.1:7053/api/v1
     pins:         [ '<SPKI SHA-256 pin of /etc/tdns/certs/signer.crt>' ]
   ...
client:
   cert:   /etc/tdns/certs/client.crt
   key:    /etc/tdns/certs/client.key
```

`baseurl:` is the address the daemon's management API
listens on: the internal IP (an IPv6 address in
brackets) on its API port. `pins:` is the pin of the
certificate the daemon serves there; tdns-mpcli trusts
the daemon by it, and presents the `client:`
certificate. Run as root on the daemon's host,
tdns-mpcli uses the daemon's local admin socket (it does
not for an entry whose `baseurl:` is an address of
another host), and goes over TCP with `--tcp`, or where
the socket cannot be used. The tdns-mp commands are
served over TCP too, to the role the daemon's access
file gives the client; admin commands only on the
socket.

With the default internal IP `127.0.0.1`, as above, the
APIs listen on loopback only: no other host reaches
them, not even through a forward of the public IP, and
the generated file says so. For tdns-mpcli on another
host, re-run configure with an internal IP the public IP
reaches. With such an internal IP, a comment beside each
`baseurl:` gives the same API at the public IP, what a
copy of the file on another host uses:

```yaml
     baseurl:      https://192.0.2.5:7053/api/v1
     # from another host: baseurl: https://203.0.113.5:7053/api/v1
```

The APIs listen on the internal IP only, so the public
IP must reach it first: in a NAT setup, forward each API
port of the public IP to the internal IP. On a host that
has the public IP itself, re-run configure with it as
the internal IP: configure renders the daemons' configs
anew on every run, so an address added to
`apiserver.addresses` by hand is gone after the next
run. The comment is left out where the public IP is the
internal IP.

Each access file has the client commented out, so the
daemon takes no client over TCP:

```yaml
clients:
#   - name: operator
#     pin: <the pin of /etc/tdns/certs/client.crt>
#     role: read-write
```

An existing access file is left as it is; when it does
not have the client's pin, configure says what to add.
To switch network access on, for each daemon:

1. uncomment the three lines of the client in its access
   file;
2. `tdns-mpcli <name> config reload` (or restart the
   daemon);
3. check: `tdns-mpcli --tcp <name> ping`:

```
# tdns-mpcli --tcp signer ping
pong (TLS, read-write, certificate operator) from tdns-mpsigner @ <hostname>: pings: 1, pongs: 2, ...
```

configure prints these steps at the end of every run
where an access file still has the client commented
out. With the client still commented out, the same ping
is refused with 403: the pin is not an enabled client.

## 3. Start the Daemons

```sh
sudo /usr/local/libexec/tdns-mpcombiner --config /etc/tdns/tdns-mpcombiner.yaml &
sudo /usr/local/libexec/tdns-mpsigner   --config /etc/tdns/tdns-mpsigner.yaml &
sudo /usr/local/libexec/tdns-mpagent    --config /etc/tdns/tdns-mpagent.yaml &
sudo /usr/local/libexec/tdns-mpauditor  --config /etc/tdns/tdns-mpauditor.yaml &   # if configured
```

They run as root: the local admin sockets tdns-mpcli
uses are root's, and a signer configured for port 53
binds it. In production these would be unit files or
rc.d scripts.
Order does not matter: each service retries until its
peers are reachable.

## 4. Verify

tdns-mpcli reaches each daemon over the local admin
socket its config names (by default
`/var/run/tdns/<config path>.sock`), with no API key and
no certificate. The socket is root's: run tdns-mpcli as
root on this host, as the `#` prompts below do. Over
TCP, see "Network access" above.

The management APIs respond:

```
# tdns-mpcli combiner ping
pong (/var/run/tdns/etc_tdns_tdns-mpcombiner.yaml.sock) from tdns-mpcombiner @ <hostname>: pings: 1, pongs: 1, uptime: 0m16s, ...
```

and the same for `signer`, `agent` and `auditor`.

Every role has loaded the example zone and read its
HSYNCPARAM:

```
# tdns-mpcli agent zone mplist
Zone             Serial  Digest            Servers  Signers  Auditors  NoRole  This           NSmgmt  ParentSync  Suffix  Options
mptest.example.  1       01aa51665cd725b5  alpha    alpha    auditor   (none)  signer,server  owner   owner               [multi-provider on-conflict-db-wins]
```

`tdns-mpcli signer zone mplist` additionally shows
`inline-signing`. The agent serves the zone as the signer
signed it (the combiner holds serial 1; the signer
publishes a higher serial of its own, 2 or more):

```
$ dig @127.0.0.1 -p 8054 +dnssec +norec mptest.example. SOA
mptest.example.  300  IN  SOA    ns1.mptest.example. hostmaster.mptest.example. 2 3600 600 604800 300
mptest.example.  300  IN  RRSIG  SOA 15 2 300 ...
```

The agent talks to its combiner and signer over the DNS
transport:

```
# tdns-mpcli agent peer list
Found 3 peer(s) with working keys
Identity                 Type      Transport  Address                Crypto  State
combiner.alpha.example.  combiner  DNS        dns://127.0.0.1:8055/  JOSE    OPERATIONAL
signer.alpha.example.    signer    DNS        dns://127.0.0.1:8053/  JOSE    OPERATIONAL
auditor.alpha.example.   agent     DNS        -                      JOSE    NEEDED
```

The auditor stays NEEDED until the agent and auditor can
look up each other's identity zones through the public
DNS (see the prerequisites).

At this point you have a working provider stack carrying
one zone. To change the example zone, edit the zone file,
bump its SOA serial and run
`tdns-mpcli combiner zone reload -z mptest.example.`.

## 5. What Next

- **Onboard a zone.** Once the other providers in your
  group have their stacks running, the zone owner adds
  the customer zone with HSYNC3 + HSYNCPARAM records and
  starts sending NOTIFY to the combiners. See
  [Customer Zone Setup](customer-zone-setup.md), and
  [Bringup §2](bringup.md#phase-2--add-a-customer-zone)
  for the zone entries on this provider's side — the
  generated configs already contain the template they
  use.
- **Watch it run.** Once a zone is loaded, the agents
  discover each other, run gossip and elect a leader.
  See [Operation and Debugging](operation-and-debugging.md).
- **Make changes.** Adding/removing records, key
  rollovers and inspecting state across the network is
  covered in [Making Data Changes](data-changes.md).
- **Add an auditor.** See [The Auditor](auditor.md).

## See Also

- [Architecture](multi-provider-architecture.md) — read
  this if you have not yet, before going much further.
- [Synchronization Model](synchronization-model.md) —
  how data actually moves through the system.
- [Initial Provider Configuration](initial-provider-configuration.md)
  — when you need to write configs by hand instead of
  using `configure`.
