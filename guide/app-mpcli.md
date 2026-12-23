# tdns-mpcli

**tdns-mpcli** is the management CLI for tdns-mp. It is a
superset of the upstream
[tdns-cli](../../tdns/guide/): all the standard
sub-commands (zone, ddns, update, keystore, truststore,
notify, dsync) work the same way. tdns-mpcli adds the
multi-provider sub-commands documented across this
guide.

This page is the per-binary reference. For *what to do
with* the CLI, see the topical guides.

## Configuration

mpcli is configured with a single YAML file that lists
every MP daemon it can talk to:

```yaml
apiservers:
   - name:        agent                 # the "agent" command word
     role:        agent                 # the daemon's type
     config-file: /etc/tdns/tdns-mpagent.yaml    # the daemon's config
     command:     /usr/local/libexec/tdns-mpagent # for "agent daemon start"
   - name:        combiner
     role:        combiner
     config-file: /etc/tdns/tdns-mpcombiner.yaml
     ...
   - name:        signer
     config-file: /etc/tdns/tdns-mpsigner.yaml
     ...
   - name:        auditor               # if present
     config-file: /etc/tdns/tdns-mpauditor.yaml
     ...
```

The `name` of each entry is its command word: `tdns-mpcli
signer ...` uses the entry named `signer`. The old names
(`tdns-mpsigner` and so on) are refused, with the rename to
make.

`command:` is the program `daemon start` runs, and nothing
else: no directory is searched. It is the daemon config's
`service.binary`, which `config add` copies:

```yaml
service:
   name:    TDNS-MPAGENT
   binary:  /usr/local/libexec/tdns-mpagent
```

An entry is complete with its `config-file:` and its
`command:`; `config check` reports one without them, with
the fix. For a daemon with a TCP address, `config add`
also writes its `baseurl:` and `pins:`.

mpcli reaches each daemon, as root on the daemon's host,
over the local admin socket the entry's `config-file:`
names (by default `/var/run/tdns/<config path>.sock`),
with no API key and no certificate. `config-file:` is
also what `<daemon> config check` reads and what `daemon
start`, `stop` and `restart` act on. With no entry for a
role, only `<daemon> config check` goes on: it reads the
daemon's default config (`/etc/tdns/tdns-mpsigner.yaml`
and so on), never a tdns daemon's. Every command that
talks to that daemon is refused, with the `config add`
that makes the entry, before it asks the daemon
anything: `daemon start`, `stop` and `restart` and the
`client` commands too. The `client` commands and
`config reload` also take `--daemon-config <file>`,
which names the daemon outright.

The file is maintained with tdns's commands, the same as
tdns-cli's:

```
tdns-mpcli config add /etc/tdns/tdns-mpsigner.yaml   # adds "signer"
tdns-mpcli config list [--check]
tdns-mpcli config check
tdns-mpcli config update <entry> --cert|--repin|--rename <name>
```

`config add` reads the daemon config, tells the daemon
type from its `service.name` (`TDNS-MPSIGNER` and so on)
or its file name, and adds a complete entry. Without
`--name` it asks for the entry's name, offering the role
(`signer`) when no entry has it; it asks only at a
terminal, and elsewhere prints the command with `--name`.
It takes `command:` from the config's `service.binary`; a
config without one needs `--command <binary>`, and
`config add` then prints the lines to add to the config.
Either way the program must be an executable file, or
nothing is written. It refuses the config of a tdns
daemon (tdns-auth, tdns-agent, tdns-imr), which
tdns-mpcli does not drive. For a running daemon with a TCP address it
also enrols your client certificate (`client init` makes
one) in the daemon's access file and writes the address
and the daemon's certificate pins. `<daemon> client
add|disable|enable|set-role|list` manages that access
file on the daemon's host. Over TCP (`--tcp`, or a
non-root user) a daemon answers the multi-provider
commands only for the routes it gives a role.

`tdns-mpcli config mwe` makes a whole provider on this
host: the daemon configs, their keys, certificates and
access files, the example zone, and an entry for each
daemon, made by `config add` and named after its role.
See [Quickstart](quickstart.md). It takes no `--role`: a
tdns-mp daemon does not run alone. An entry that is there
already is left as it is, and `config check` runs on it.

The file is found via `--config`, else the environment
variable `TDNS_MPCLI_CONFIG`, else
`/etc/tdns/tdns-mpcli.yaml`. A session working against a
non-default config (a test rig, a second fleet) sets the
variable once instead of repeating `--config`.

### Several instances of one daemon

A host, or a test rig, can run more than one agent,
combiner, signer or auditor. Each extra instance is one
more `apiservers` entry carrying a `role:`; the entry's
`name` becomes a top-level command word offering the
same command set as the built-in word for that role:

```yaml
apiservers:
   - name:        agent             # the built-in "agent" word
     config-file: /etc/tdns/tdns-mpagent.yaml
     ...
   - name:        p2-agent          # "tdns-mpcli p2-agent ..."
     role:        agent
     config-file: /etc/tdns/p2/tdns-mpagent.yaml   # its daemon's config
     command:     /usr/local/libexec/tdns-mpagent  # for "daemon start"
   - name:        p2-signer
     role:        signer
     ...
```

```
tdns-mpcli agent    zone mplist          # the built-in agent
tdns-mpcli p2-agent zone mplist          # the p2 instance
tdns-mpcli p2-signer keystore dnssec list -z example.com.
```

Rules: `role:` is one of `agent`, `combiner`, `signer`,
`auditor`; the name must not be one of those four, nor
`version`, `config`, `client`, `show-cmds`, `help` or
`completion`, nor an earlier entry's name — a
collision is reported on stderr and that entry is ignored,
nothing else changes. An instance of tdns's `auth` or
`imr` is ignored too; `config list` says so.

Every command under an instance word targets that
instance: the target is read off the command tree, never
from a fixed name, so `p2-agent zone edits list` cannot
quietly drive the built-in agent. The instance tree is
built by the same code as the built-in tree, so the two
cannot offer different commands. Three commands exist on
the built-in `signer` word only, because they are not
API clients of an mp daemon: `signer report`, `signer
keys`, `signer jwt`. There is no `signer auth`: what the
mp signer serves of tdns-auth's commands is `signer
ping`, `daemon` and `zone`.

## Command Tree

Top-level structure: one sub-command per role, plus a
small set of role-agnostic commands.

```
tdns-mpcli
├── config                  -- add, list, check, update the CLI config;
│                              mwe: a whole provider (see Quickstart)
├── client init             -- your client certificate and its pin
├── show-cmds               -- list every command below, one per line
├── version
├── agent     {...}         -- agent-targeted commands
├── signer    {...}         -- signer-targeted commands
├── combiner  {...}         -- combiner-targeted commands
└── auditor   {...}         -- auditor-targeted commands (if running)
```

`show-cmds` lists the whole subtree below the command it
hangs off, one full invocation path per line, so the
output is greppable and each line can be run as-is. It
exists on every command with subcommands — `tdns-mpcli
agent show-cmds`, `tdns-mpcli signer keystore show-cmds`
— and is shown in `-h` at the top and under each role
word. `--desc` adds each command's short description,
`--depth N` stops N levels down, and `--all` includes
hidden and deprecated commands. It needs no config file.

The four role sub-trees share several common shapes:

- **`{role} ping`** — health/liveness against this
  daemon's API.
- **`{role} client add / disable / enable / set-role /
  list`** — the daemon's access file: who may use its
  API over TCP, by certificate pin. As root on the
  daemon's host.
- **`{role} peer ping / apiping / reset`** — exercise
  per-peer transports. `reset` is only meaningful on
  agent/auditor.
- **`{role} gossip state --zone <zone>`** — gossip
  matrix; only meaningful on agent/auditor.
- **`{role} zone list / mplist`** — what zones the
  daemon is handling.

Role-specific commands include:

- **`agent local zonedata add-rr / remove-rr`** —
  contribute DNS records into a zone.
- **`agent zone edits list`** — inspect the SDE.
- **`agent peer resync`** — push/pull resync against
  peers and combiner.
- **`agent parentsync status / election / inquire /
  bootstrap / go-on`** — a zone's delegation sync towards
  the parent, as this agent sees it: show the leader and the
  SIG(0) key, start a leader election, ask the parent for
  the state of the key, bootstrap the key with the parent
  (leader only), go on with a provider's removal past a
  parent that does not move (leader only; see
  [Changing the Set of Providers](provider-changes.md),
  4.7). `election`, `bootstrap` and `go-on` change state;
  `-h` on each says what it refuses.
- **`combiner zone edits list / approve / reject /
  clear / reapply / purge`** — combiner contribution
  inspection and lifecycle.
- **`combiner transaction errors / details`** —
  NOTIFY/SYNC failure inspection.
- **`signer keystore dnssec generate / rollover / list`** —
  DNSSEC key lifecycle. (`keystore dnssec policy`,
  `ds-push`, `query-parent` and `auto-rollover` are
  tdns-auth's KSK-rollover automation; the mp signer does
  not serve those endpoints, so tdns-mpcli does not offer
  them.)
- **`signer zone bump`** / **`combiner zone bump`** —
  force a SOA bump and re-NOTIFY at each layer.
- **`auditor zones / eventlog / observations`** —
  auditor-specific introspection.

For per-command syntax, flags and example output, see
the topical guides:

- [Operation and Debugging](operation-and-debugging.md)
  — peer, gossip, zone, distrib, transaction commands.
- [Synchronization Model](synchronization-model.md) —
  agent/combiner edits commands.
- [Making Data Changes](data-changes.md) — add-rr,
  remove-rr, keystore rollover, bump, resync.
- [The Auditor](auditor.md) — all auditor sub-commands.

Or use `-h` at any level to see what is currently
registered.

## See Also

- [Quickstart](quickstart.md) — a whole provider, the
  mpcli config included, with `config mwe`.
- [tdns-cli](../../tdns/guide/) — the upstream CLI;
  mpcli inherits its sub-command set.
