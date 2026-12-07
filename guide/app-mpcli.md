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
     config-file: /etc/tdns/tdns-mpagent.yaml    # the daemon's config
     command:     /usr/local/libexec/tdns-mpagent # for "agent daemon start"
   - name:        combiner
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

mpcli reaches each daemon, as root on the daemon's host,
over the local admin socket the entry's `config-file:`
names (by default `/var/run/tdns/<config path>.sock`),
with no API key and no certificate. That is the only way
in for now: the multi-provider commands are served to the
socket only, so an entry has no `baseurl:`.
`config-file:` is also what `config check` reads and what
`daemon start`, `stop` and `restart` act on; they refuse
an entry without one.

`tdns-mpcli configure` generates this automatically; see
[Quickstart](quickstart.md).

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
`version`, `configure`, `show-cmds`, `help` or `completion`, nor an
earlier entry's name — a collision is reported on stderr
and that entry is ignored, nothing else changes.

Every command under an instance word targets that
instance: the target is read off the command tree, never
from a fixed name, so `p2-agent zone edits list` cannot
quietly drive the built-in agent. The instance tree is
built by the same code as the built-in tree, so the two
cannot offer different commands. Four commands exist on
the built-in `signer` word only, because they are not
API clients of an mp daemon: `signer auth`, `signer
report`, `signer keys`, `signer jwt`.

## Command Tree

Top-level structure: one sub-command per role, plus a
small set of role-agnostic commands.

```
tdns-mpcli
├── configure               -- interactive bootstrap (see Quickstart)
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
  bootstrap`** — a zone's delegation sync towards the
  parent, as this agent sees it: show the leader and the
  SIG(0) key, start a leader election, ask the parent for
  the state of the key, bootstrap the key with the parent
  (leader only). `election` and `bootstrap` change state;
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
- **`signer zone bump`** / **`combiner zone bump`** /
  **`auth zone bump`** — force a SOA bump and
  re-NOTIFY at each layer.
- **`auditor zones / eventlog / observations /
  confirmations`** — auditor-specific introspection.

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

- [Quickstart](quickstart.md) — generate the mpcli
  config automatically via `configure`.
- [tdns-cli](../../tdns/guide/) — the upstream CLI;
  mpcli inherits its sub-command set.
