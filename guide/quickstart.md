# Quickstart

This guide brings up a complete tdns-mp deployment for a
single provider — combiner, signer and agent on one host —
using `tdns-mpcli config mwe` to generate the
configuration files. The generated stack carries an
example zone, `mptest.example.`, from the combiner through
the signer to the agent, so you can see data move before
any real customer zone exists. The generated values (short
signature lifetimes, a 5-minute key propagation delay)
suit a testbed.

**Read this guide before you run `config mwe`.** It is a
prerequisite: `config mwe` points here and takes it as
read. The guide describes what `config mwe` does now, and
is changed with it.

If you need to write the configuration files by hand (for
example to fit existing configuration management, or to
use a non-standard port layout), see
[Initial Provider Configuration](initial-provider-configuration.md)
instead.

## 1. Prerequisites

Have all of this in place, or decided on, before you run
`config mwe`. The examples use the provider zone
`alpha.example.`.

1. **A host with the tdns-mp binaries.** The daemons go
   in one directory of your choice, for example
   `/usr/local/libexec`; `config mwe` asks for it:
   - `tdns-mpagent`
   - `tdns-mpcombiner`
   - `tdns-mpsigner`
   - `tdns-mpauditor` (only for an auditor)

   and `tdns-mpcli` on the PATH, for example
   `/usr/local/bin/tdns-mpcli`, and `openssl` (for the
   TLS certificates).
2. **A public IPv4 address that the host listens on,
   with an available port for the agent** (default:
   port 8054). You give the address as the public IP.
   Other providers' agents reach yours at that address
   and port, UDP and TCP: the port must be open to them.
3. **A provider zone.** An existing zone that you control,
   delegated in the public DNS and signed, for example
   `alpha.example.`. You will add a signed delegation to
   it (section 4).
4. **An identity for each role, under the provider
   zone.** Use these names:
   - `agent.alpha.example.`
   - `combiner.alpha.example.`
   - `signer.alpha.example.`

   The agent identity is also a zone, the agent zone. The
   agent serves and signs it; customer zones name it in
   their HSYNC3 records, and other providers' agents look
   it up to find yours and to check what it signs. The
   combiner and signer identities need no records in the
   DNS: the agent reaches them at the addresses in its
   config. The provider's label comes from the agent
   identity: `alpha` for `agent.alpha.example.`.
5. **One or more public secondaries for the agent zone.**
   Nameservers that you control, each with a public IPv4
   address, that will serve `agent.alpha.example.` as a
   secondary. `config mwe` asks for their names and
   addresses; section 4 sets them up.

**No auditor.** An auditor is not needed, and a first
installation should leave it out. If you add one later,
see [The Auditor](auditor.md), and name it
`auditor.alpha.example.`. Its identity is a zone too, and
needs the same publication as the agent zone (section 4).
`config mwe` does not ask for that zone's secondaries:
set `multi-provider.local` in `tdns-mpauditor.yaml` by
hand.

## 2. Generate Configuration

```sh
sudo tdns-mpcli config mwe
```

It runs as root: it writes under `/etc/tdns`. First it
points to this guide and asks whether to go on; only yes
goes on. It reads any existing configuration, then asks
its questions. A first run, with this guide's example
values (the defaults in brackets are `config mwe`'s own,
or the existing configuration's on a re-run):

```
=== Global ===
keys directory [/etc/tdns/keys]:
certs directory [/etc/tdns/certs]:
directory of the daemon binaries (tdns-mpsigner, tdns-mpcombiner, tdns-mpagent): /usr/local/libexec
public IP (advertised to peers, in TLS certs and in the example zone) [127.0.0.1]: 192.0.2.10
internal IP (bind address + inter-role dial target; 127.0.0.1 for single-host) [127.0.0.1]:

=== Identities ===
agent identity: agent.alpha.example.
signer identity: signer.alpha.example.
combiner identity: combiner.alpha.example.

signer also serves DNS on port 53? (no: a hidden master, on port 8053 only) [Y/n]:

Also generate a tdns-mpauditor config? [y/N]:

=== Agent auto-zone ===
nameservers for agent zone (FQDNs published as NS records; whitespace-separated, blank ok): ns1.alpha.example. ns2.alpha.example.
notify addresses for agent zone (IP:port of each secondary, the only addresses allowed to transfer it; whitespace-separated, blank ok): 192.0.2.53:53 198.51.100.53:53

Port layout (same-box defaults):
   role              DNS          mgmt API   sync API
   tdns-mpsigner     8053, 53     7053       -
   tdns-mpcombiner   8055         7055       -
   tdns-mpagent      8054         7054       9054

Example zone: mptest.example., this provider's label "alpha"
  (zone file /etc/tdns/zones/mptest.example.zone, written only if absent)

Accept these defaults? [Y/n]:
```

The answers:

- **Keys and certs directories:** where the JOSE
  keypairs and the TLS certificates go.
- **Directory of the daemon binaries:** no default the
  first time. It must hold `tdns-mpsigner`,
  `tdns-mpcombiner` and `tdns-mpagent` as executable
  files, and `tdns-mpauditor` for an auditor. Each daemon
  config names its binary there (`service.binary`).
- The three directories may hold only letters, digits
  and `_ . / + -`: the configs name them unquoted, so any
  other character is refused.
- **Public IP:** the host's public IPv4 address
  (prerequisite 2). The default, `127.0.0.1`, only suits
  a stack that no other provider reaches.
- **Internal IP:** the bind address of the management
  APIs and the address the roles dial each other on.
  `127.0.0.1` on one host; on AWS / multi-host, the local
  interface address.
- **Agent, signer and combiner identity:** the names
  from prerequisite 4. A name without the final dot is
  taken as absolute.
- **Port 53:** yes, unless another nameserver on this
  host has port 53. Then answer no: the signer is a
  hidden master on port 8053 only, where the agent
  transfers the signed zones from it, and the port
  layout shows `8053` alone.
- **Auditor:** no (see the prerequisites). With yes, it
  asks for the `auditor identity`, and the auditor gets
  ports 8056, 7056 and 9056.
- **Nameservers for the agent zone:** the names of its
  secondaries (prerequisite 5). They are the zone's NS
  records, and the names the delegation gives
  (section 4).
- **Notify addresses for the agent zone:** each
  secondary's IP address and port, normally 53. The agent
  sends them NOTIFY when the zone changes, and lets only
  them transfer it. A hostname is refused: the transfer
  ACL takes addresses.
- **Accept these defaults?** The port layout and the
  example zone are fixed: either answer goes on with
  them. To change them, edit the generated configs
  afterwards.

Once you confirm, it:

1. Generates any missing JOSE keypairs (one per role,
   used to secure the CHUNK transport).
2. Generates any missing TLS certs and keys (one per
   role, used by the management API).
3. Writes YAML configs under `/etc/tdns/`:
   `tdns-mpagent.yaml`, `tdns-mpcombiner.yaml`,
   `tdns-mpsigner.yaml` and, with an auditor,
   `tdns-mpauditor.yaml`. It shows each change and asks
   before it writes.
4. Writes the example zone file
   `/etc/tdns/zones/mptest.example.zone` if it does not
   exist. Its HSYNC3 records name your agent (and
   auditor); its HSYNCPARAM makes this provider the only
   server and signer, under the provider's label.
5. Pings any already-running daemons before overwriting
   their config, so you do not get blindsided by a
   restart-on-edit.
6. Writes each daemon's access file
   (`/etc/tdns/tdns-mpsigner-access.yaml` and so on) if
   it has none. It lists no client yet: as root on this
   host, `tdns-mpcli` reaches each daemon over its local
   admin socket, which needs no entry there.
7. Adds an entry for each daemon to the CLI config,
   `/etc/tdns/tdns-mpcli.yaml`, with `tdns-mpcli config
   add`: named after its role (`signer`, `combiner`,
   `agent`, `auditor`), with its `command:` (what
   `daemon start` runs) taken from `service.binary`. An
   entry that is already there is left as it is, also
   when it has another name, and the commands printed use
   its name; if `config check` finds a problem with it,
   `config mwe` says so, with the fix.

It ends with a verdict per daemon, then the commands to
run next: `daemon start` for each daemon that is not
running, and `config update <entry> --cert` for each
daemon that has no client enrolled yet, on a re-run too.

Re-runs are safe: existing values become the prompt
defaults, existing key material, access files, entries
and the example zone file are left alone, and you are
asked before any live server's config is replaced.

## 3. Start the Daemons

```sh
sudo tdns-mpcli combiner daemon start
sudo tdns-mpcli signer daemon start
sudo tdns-mpcli agent daemon start
```

`daemon start` runs the entry's `command:` with its
config. In production these would be unit files or rc.d
scripts. Order does not matter: each service retries
until its peers are reachable.

To reach a daemon over TCP as well (from another host,
or with `--tcp`), enrol your client certificate with it
once it runs; it is made if you have none:

```sh
sudo tdns-mpcli config update combiner --cert
```

and the same for `signer` and `agent`.

## 4. Publish the Agent Zone

The agent serves its zone, `agent.alpha.example.`, on its
DNS port (default 8054; `192.0.2.10:8054` here), and signs
it with keys of its own. The zone holds the URI, SVCB and JWK records that
other providers' agents (and an auditor) look up to find
this agent and to check what it signs. They take only
data that validates. So the agent zone must be reachable
through the public DNS with an unbroken chain of trust:
served by public secondaries, and delegated from
`alpha.example.` with a DS record. Until it is, no other
provider's agent can work with yours; your own stack runs
without it.

1. **Set up the secondaries.** On each, serve
   `agent.alpha.example.` as a secondary zone with
   `192.0.2.10:8054` as its primary, without TSIG. The
   agent sends NOTIFY to the notify addresses you gave
   `config mwe`, and lets only those addresses transfer
   the zone (`multi-provider.local.notify` in
   `/etc/tdns/tdns-mpagent.yaml`).
2. **Delegate the zone.** In `alpha.example.`, add NS
   records for `agent.alpha.example.` with the
   secondaries' names: the names you gave as the agent
   zone's nameservers. A nameserver whose name is inside
   `agent.alpha.example.` also needs glue.
3. **Sign the delegation.** The agent publishes its
   zone's DS data as a CDS record:

   ```
   $ dig @192.0.2.10 -p 8054 +short agent.alpha.example. CDS
   12345 15 2 3F1C...
   ```

   Add a DS record with the same data to `alpha.example.`
   and sign the zone:

   ```
   agent.alpha.example.  3600  IN  DS  12345 15 2 3F1C...
   ```

   If the servers of `alpha.example.` offer delegation
   sync (a DSYNC record with the NOTIFY or UPDATE
   scheme), the agent hands the DS over itself. When they
   offer none, the agent's log says "the parent offers no
   scheme this zone can use", and the DS is yours to add.
   The generated keys do not expire (`lifetime: forever`),
   so the DS stays right until you change the keys.

Then the agent's records validate through any validating
resolver: the answer has the `ad` flag.

```
$ dig +dnssec _dns._tcp.agent.alpha.example. URI
;; flags: qr rd ra ad; ...
_dns._tcp.agent.alpha.example. 7200 IN URI 1 1 "dns://dns.agent.alpha.example.:8054/"
```

## 5. Verify

The CLI config is ok, and the management APIs respond,
over the local admin socket as root:

```
$ sudo tdns-mpcli config list
$ sudo tdns-mpcli combiner ping
pong (<its local admin socket>) from tdns-mpcombiner @ <hostname>: pings: 1, pongs: 1, uptime: 0m16s, ...
```

and the same for `signer` and `agent`. With `--tcp`, once
your certificate is enrolled, the pong says `TLS,
read-write, certificate <your name>`.

Every role has loaded the example zone and read its
HSYNCPARAM:

```
$ tdns-mpcli agent zone mplist
Zone             Serial  Digest            Servers  Signers  Auditors  NoRole  This           NSmgmt  ParentSync  Suffix  Options
mptest.example.  1       3f9a0c1d2b4e5f60  alpha    alpha    (none)    (none)  signer,server  owner   owner               [multi-provider on-conflict-db-wins]
```

`tdns-mpcli signer zone mplist` additionally shows
`inline-signing`. The agent serves the zone as the signer
signed it (the combiner holds serial 1, the signer
publishes serial 2):

```
$ dig @127.0.0.1 -p 8054 +dnssec +norec mptest.example. SOA
mptest.example.  300  IN  SOA    ns1.mptest.example. hostmaster.mptest.example. 2 3600 600 604800 300
mptest.example.  300  IN  RRSIG  SOA 15 2 300 ...
```

The agent talks to its combiner and signer over the DNS
transport:

```
$ tdns-mpcli agent peer list
Found 2 peer(s) with working keys
Identity                 Type      Transport  Address                Crypto  State
combiner.alpha.example.  combiner  DNS        dns://127.0.0.1:8055/  JOSE    OPERATIONAL
signer.alpha.example.    signer    DNS        dns://127.0.0.1:8053/  JOSE    OPERATIONAL
```

An auditor, if you have one, is listed as `auditor`. It
stays NEEDED until both its zone and the agent zone are
published (section 4).

At this point you have a working provider stack carrying
one zone. To change the example zone, edit the zone file,
bump its SOA serial and run
`tdns-mpcli combiner zone reload -z mptest.example.`.

## 6. What Next

- **Onboard a zone.** Once the other providers in your
  group have their stacks running, the zone owner adds
  the customer zone with HSYNC3 + HSYNCPARAM records and
  starts sending NOTIFY to the combiners. See
  [Customer Zone Setup](customer-zone-setup.md), and
  [Bringup §2](bringup.md#phase-2--add-a-customer-zone)
  for the zone entries on this provider's side — the
  generated configs already contain the template they
  use.
- **Watch it run.** Once a zone is loaded and the agent
  zones are published, the agents discover each other,
  run gossip and elect a leader. See
  [Operation and Debugging](operation-and-debugging.md).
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
  using `config mwe`.
