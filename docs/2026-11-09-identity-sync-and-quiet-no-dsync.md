# Identity-zone parent sync back; a parent with no usable DSYNC is quiet

2026-11-09. Refs #391 #392.

## The ruling

Johan, 2026-11-09, replacing his ruling of 11-08:

- Parent sync is wanted wherever the parent announces, through DSYNC, a
  scheme the child can use. It stays on, identity zones included, whether
  or not the DNSSEC set-up needs it.
- A parent that publishes no usable DSYNC is the overwhelmingly common
  case. The child logs a warning and moves on: no ERROR, no flood.
- A test rig whose DNSSEC set-up depends on parent sync may complain
  loudly. That is the rig's check, not the daemon's.

## What #392 took out, and what comes back

#392 removed the identity zone's delegation sync in three commits. All
three are reverted here. Each was about identity-zone sync only, so
nothing in them is kept.

- **4338e22f.** The daemon-built identity zone is a parentsync child again
  when the `parentsync:` block names schemes and the imrengine is on.
  - Back with it: `startIdentityParentSync`, `publishIdentityCds` (the
    auditor's CDS), `AgentSig0KeyPrep`, `syncIdentityDelegation` with its
    pace, the start-up warnings, and their tests.
  - Why it matters: the identity zone's DS at its parent is what lets a peer
    validate the zone's TLSA, which the HTTPS transport's mTLS gate relies
    on. The rig's DNSSEC-chain suites (dnssec, dnssec-ctl, tlsa,
    dns-carrier) depend on it.
- **47286cf0.** The election and the syncher no longer pass a config-listed
  identity zone by.
- **558f2bdd.** `SetupAgent` no longer drops a config-listed identity zone's
  parentsync option, and no longer warns about it.
- **CodeRabbit's Minor on #398** (`agent_setup.go:458`) concerned that drop,
  so it is moot.

## A config-listed identity zone with the option keeps it

The start-up warning `configIdentityZoneNotSynced` came back with the
revert. It says that "parentsync does not apply" to a config-listed
identity zone. That is true only for a zone whose config does not give it
the parentsync option.

A zone with the option is synced, so the warning is now given only when the
option is absent. tdns doesn't start that sync: `SetupZoneSync` queues the
setup and the load-time compare only for an authoritative server's zone, or
for a multi-provider agent's multi-provider zone. The identity zone is
neither. So tdns-mp starts it:

- **On the agent**, the zone's first load elects (`electAtFirstLoad`). The
  elected leader sets up the SIG(0) key and asks for the sync
  (`onLeaderElected`).
- **On the auditor**, there is no election. The zone's first load starts the
  path the daemon-built zone takes (`startIdentityParentSync`): its CDS, then
  `syncIdentityDelegation`, which asks the parent only once it offers a
  usable scheme. `configIdentityZoneSyncedHere` decides this. It does not
  start the path where an election runs, since that would race the leader's
  SIG(0) key setup.

Tests:

- `TestAConfigListedIdentityZoneIsWarnedAbout` gains a case: no warning, and
  the option is still set after the set-up.
- `TestAConfigListedIdentityZoneWithTheOptionIsSynced`: the auditor's zone
  with the option asks for its sync after the first load. Without the option,
  or with an election, the first load starts nothing.

Rev. 2026-11-10: the first version of this note said tdns queues the setup
for such a zone. CodeRabbit's Major on #409 found that it does not, and the
auditor's first-load start was added.

## No usable DSYNC: one warning per zone (`parent_offer.go`)

Before anything is sent, the agent looks at what the parent offers
(`parentOfferOf`):

- **The plan.** It builds the sync plan tdns builds: `BuildParentSyncPlan`
  in the child role, which is one DSYNC discovery with the scheme gates.
- **The bootstrap target.** It checks whether the parent advertises the
  UPDATE target the SIG(0) bootstrap goes to. This uses the test
  `LookupDSYNCTarget` applies, whatever the configured schemes.
- **The cost.** The resolver answers the second discovery from its cache.

"Unusable" means the plan has no candidate after a discovery that
succeeded. That covers three cases:

- the parent publishes no DSYNC;
- it publishes none for a configured scheme;
- every advertised scheme fails its gate (an unsigned zone for NOTIFY, no
  credential for API, a target with no address).

A failed discovery (no resolver, a lookup error) is not this case. The sync
then goes on and meets the failure itself, as before.

### The notices (`parentNotices`)

The notices are kept per zone name, so a reload does not warn again.

| What | Level |
|---|---|
| The first time a zone's parent offers no usable scheme, or a new parent | WARN, naming the parent and what was found (the plan's summary) |
| Every later look that finds the same | DEBUG |
| A usable scheme after the warning | INFO, once; the note is cleared |
| The SIG(0) bootstrap, for a parent with no UPDATE target | its own note: WARN once, DEBUG after, INFO when it appears |

### Where the look is made

- **`syncDelegation`, both paths, just before `SyncZoneDelegation`.**
  - It returns `errNoUsableScheme`, and nothing is sent.
  - The SYNC-DELEGATION arm logs DEBUG and books no failure: no
    `leaderSyncFailed`, so no retry chain.
  - The EXPLICIT arm answers with `Msg` set and no error.
  - On the multi-provider path the leader's CSYNC is still made first: it
    is in the zone for a parent that scans for it, whether or not that
    parent publishes DSYNC.
- **The DELEGATION-SYNC-SETUP arm.** A parent with no UPDATE target gets the
  bootstrap's warning, and the setup ends there. Without this, tdns's
  `DelegationSyncSetup` logged ERROR twice per attempt (the sweep's class
  K3).
- **`syncIdentityDelegation`, before each ask.**
  - A parent that offers nothing is not asked anything. It is looked at
    again once per `identitySync.recheck` (an hour), at DEBUG.
  - The SIG(0) setup is queued only when the parent advertises the UPDATE
    target, or when nothing is known of the parent. A parent with other
    schemes and no UPDATE gets one warning, and the sync goes on through
    those schemes.
  - The fast attempts and the back-off still count only real asks.
- **`recheckParentOffers`, started with the syncher.**
  - Once an hour it looks at the zones the syncher noted.
  - Nothing new: DEBUG, and nothing is queued. A usable scheme: INFO, and
    the explicit sync (or setup) is queued.
  - A zone gone, or a multi-provider zone this agent no longer leads, is
    forgotten.
  - The identity zone's own loop does not put its zone on this list.
  - An hour is longer than the negative TTL of most DSYNC answers, so each
    look asks the parent anew. A parent change shows as a new parent at the
    next look; a reload brings a new ZoneData, which is looked at on its
    first sync.

### What stays an ERROR

A failure where a usable scheme exists stays an ERROR, as before: the
parent refuses the UPDATE, the API call fails, or the attempt times out.
These are logged as "error from SyncZoneDelegation", and the leader's
retry chain follows them.

### The race, and why it is left

The identity loop's look and the syncher's look are a moment apart. If a
parent drops its last scheme between the two, the syncher answers "nothing
sent" with no error. The loop logs that once as "delegation sent", and
finds the truth at its next look.

Rev. 2026-12-08: no longer left; see "CodeRabbit's round at b9394790" below.

## tdns

The auditor's syncher is tdns's own. Before the re-pin, the auditor is
quiet anyway: its identity loop does not ask a parent that offers nothing,
and queues no setup without an UPDATE target.

The tdns PR makes the same case one WARN inside tdns:

- in `SyncZoneDelegation`;
- in the SIG(0) bootstrap behind `DelegationSyncSetup`;
- in the syncher's arms.

That covers tdns-auth children too. tdns-mp is re-pinned to it on top of
#351.

## Tests

| Test | What it shows |
|---|---|
| `TestIdentityZoneParentSync`, `TestTheIdentityZonesParentSyncStartsAfterItsCommit` (restored) | An identity zone with a `parentsync:` block gets the sync |
| `TestAConfigListedIdentityZoneIsWarnedAbout` (new case) | A config-listed identity zone keeps its option, with no warning |
| `TestAConfigListedIdentityZoneWithTheOptionIsSynced` | On the auditor, such a zone's first load asks for its sync; without the option, or where an election runs, nothing more is started |
| `TestAParentWithNoDsyncIsWarnedAboutOnce` | The real syncher, tdns's analysis and a resolver whose cache answers the DSYNC queries with no data. Five syncs of a multi-provider leader give one WARN naming the parent and what was found, four DEBUG lines, no ERROR, no failure chain, and nothing sent |
| `TestAUsableSchemeThatAppearsLaterIsPickedUp` | The same parent publishes NOTIFY targets. The next quiet look logs INFO, and the sync goes out as NOTIFY(CDS) |
| `TestARealFailureOnAUsableSchemeIsStillAnError` | A parent that offers UPDATE and fails it gives "error from SyncZoneDelegation" at ERROR, and no "offers nothing" notice |
| `TestASetupForAParentWithNoUpdateSchemeIsWarnedAboutOnce` | Three setups give one WARN, no ERROR, no bootstrap UPDATE and no SIG(0) key |
| `TestTheIdentitySyncWaitsQuietlyForAParentScheme` | No ask while the parent offers nothing: one WARN, DEBUG per look, INFO when a scheme appears, then the ask |
| `TestTheIdentitySetupWaitsForTheParentsUpdateScheme` | The setup is queued once with an UPDATE target and not at all without one (one WARN) |

The first and fourth syncher tests fail without the `delegation_sync.go`
change.

## CodeRabbit's round at b9394790 (rev. 2026-12-08)

After the merge of main (with #379's per-parent queues) into this PR.

Fixed:

- **The SIG(0) key waits for the UPDATE target.** `syncIdentityDelegation`
  prepared the key, and published its KEY, before its first look at the
  parent. It now prepares it right before it queues the setup: once the
  parent advertises the UPDATE target, or when nothing is known of it.
- **A failed CDS publish is tried again.** Where no DS engine runs (the
  auditor), `startIdentityParentSync` is the only writer of the identity
  zone's CDS. A publish that fails there is now owed, and each round of
  `syncIdentityDelegation` tries it again before anything else. The sync is
  not held up for it.
- **The race above.** The agent's EXPLICIT arm marks "nothing sent" as
  `NothingSent`, as tdns's syncher does. The identity loop logs such an
  answer at DEBUG, not as "delegation sent".
- **tdns's own empty plan.** A parent that drops its last scheme between
  `noUsableScheme`'s look and tdns's plan made tdns return
  `ErrNoUsableDsync`, which the agent's syncher logged at ERROR and, for a
  leader, retried. `syncDelegation` now takes that answer
  (`planOffersNothing`: the sentinel wrapped directly, not inside the
  walk's error) for `errNoUsableScheme`, puts the zone on the hourly look,
  and adds no warning to tdns's.
- **One warning when the setup finds no scheme at all.** A setup for a
  parent that offers neither UPDATE nor any other usable scheme records the
  no-scheme notice and ends. It no longer adds the no-UPDATE warning beside
  the sync's.
- **The config identity zone's first-load callbacks** are added under the
  zone's lock, as tdns drains them.
- **The warning and the guide.** `configIdentityZoneNotSynced` and
  guide/initial-provider-configuration.md say that the parentsync option is
  what a config-listed identity zone lacks.

Left for a decision:

- A config identity zone whose first load is over before `SetupAgent` runs
  never runs the callbacks added there (the transport records, the hello
  gate and the auditor's sync). This was so before this PR, for the first
  two.
- On the auditor, a parent that offers only NOTIFY, with a DS set that
  differs, makes tdns's NOTIFY sender ask a DS engine the auditor does not
  run. The candidate fails at once ("the DS engine is not running"), and
  so does every later attempt.
- A setup that fails on the agent is not asked for again. tdns's
  re-bootstrap after a BADKEY covers a parent that never got the key; a key
  that could not be made, or a failed validation, is not covered.

New tests:

| Test | What it shows |
|---|---|
| `TestTheIdentityKeyWaitsForTheParentsUpdateScheme` | No SIG(0) key while the parent offers nothing or only API; the key is there when the setup is queued |
| `TestAFailedIdentityCDSPublishIsTriedAgain` | A CDS publish that failed on the held zone is made at the sync's next round |
| `TestSyncIdentityDelegationDoesNotTellNothingSentAsSent` | A `NothingSent` answer is logged at DEBUG, not as sent |
| `TestAnExplicitSyncThatSendsNothingSaysSo` | The agent's EXPLICIT answer for a parent with no scheme carries `NothingSent` |
| `TestAParentThatDropsItsLastSchemeAfterTheLookIsAQuietSkip` | tdns's empty plan: no ERROR, no chain, `NothingSent`, the zone on the hourly look, on both paths |
| `TestOnlyAnEmptyPlanIsTakenForNoUsableScheme` | The sentinel inside a scheme's failure stays a failure |
| `TestASetupForAParentWithNoSchemeAtAllAddsNoWarning` | A setup and a sync for a parent with no DSYNC give one warning |
| `TestTheConfigIdentityZonesCallbacksAreAddedUnderTheLock` | No callback is lost to a drain that runs throughout (race-free under `-race`) |

Each fails without its fix (the lock test only under `-race`), except
`TestOnlyAnEmptyPlanIsTakenForNoUsableScheme`, which guards the other side
of `planOffersNothing`.

### Follow-up after CodeRabbit's replies (rev. 2026-12-08)

- **A CDS still owed when the parent is in sync.** The retry above ran
  only while the loop did: a parent that answered "in sync" while the
  publish still failed ended the loop with the CDS never published.
  `syncIdentityDelegation` now ends, in that case, with
  `publishOwedIdentityCds`: no more asks, and the publish tried again alone
  in the same goroutine, at the loop's interval doubled up to the cap,
  until the zone serves the CDS or the context ends. Test:
  `TestAnOwedIdentityCDSIsTriedAgainAfterTheParentIsInSync`.
- **The hourly setup for a parent with no scheme at all.** The fix for the
  two warnings took such a zone off the bootstrap's hourly look, so a
  parent that later offered UPDATE got the sync but never the setup. The
  setup arm now also puts the zone on that look, unlogged, and the look
  queues the setups before the syncs, so the sync the hourly look queues
  itself finds the key bootstrapped. The agent identity zone's own loop
  runs on its own timer and can send before the look queues the setup;
  the setup from the next look, or tdns's re-bootstrap on BADKEY, then
  recovers it, with one extra "not accepted yet" WARN.
  `TestASetupForAParentWithNoSchemeAtAllAddsNoWarning` checks both.

The three decisions above are still open.
