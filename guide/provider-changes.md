# Changing the Set of Providers

This document covers the three changes a zone owner makes
to the providers of a running multi-provider zone: adding
a provider, removing one, and changing a provider's role.
It builds on:

- [Customer Zone Setup](customer-zone-setup.md) — the
  HSYNC3 and HSYNCPARAM records the owner edits.
- [Making Data Changes](data-changes.md) — the `addrr` /
  `delrr` and resync commands used here.
- [Multi-Provider Advanced Topics](multi-provider-advanced.md)
  — leader election and parent delegation sync.

Running example: `example.com.` with alpha (signer +
server) and bravo (server only). Charlie is the provider
that is added, removed or changed.

**This page describes the required order.** tdns-mp does
not take every step by itself yet. Where it does not, the
step says what an operator does by hand today, and names
the issue that tracks it.

One rule stands above the rest: an operation may stall,
but the zone must never go bogus or lame.

Every edit of HSYNC3 or HSYNCPARAM raises HSYNCPARAM's
`serial=`, and every agent judges it before it acts on it:
see section 6 for the owner's rules and what is refused.

## 1. The Ordering Rule

**Adds start at the edge and end at the parent. Deletes
start at the parent and end at the edge.**

The edge is the provider's own servers. The parent is the
delegation: the NS RRset that sends resolvers to a
provider, and the DS RRset that makes them trust its keys.

- A provider that is added must serve the zone correctly
  before anything points at it. Its keys must be
  published by every signer before its signatures are
  served. Its NS record and its DS reach the parent last.
- A provider that is removed loses what points at it
  first. It keeps answering correctly until nothing in
  any cache can still send a resolver to it.

**One provider at a time.** Change the set of providers
one provider at a time, and let each edit settle before
the next. At every step at least one provider that serves
or signs the zone before the edit must still do so after
it.

Do not exchange the whole set in one edit: the only
provider replaced by another, or two providers replaced by
a third. The providers agree on a change through the ones
that are part of the zone both before and after it. An
edit that leaves none gives them nobody to agree through,
and for a while the old providers and the new ones can
both update the parent.

**Today:** tdns-mp does not yet hold a change until the
providers agree on it. For a while after an edit that gives
a provider a role or takes one away, two leaders can update
the parent. Before the next edit, have each provider's
operator check that its agent shows the zone's new roles:

```sh
tdns-mpcli agent zone mplist
```

## 2. Who Is a Member

- Every provider with an HSYNC3 record is a member of the
  zone's group: discovery and comms run with it.
- A member with no role in HSYNCPARAM is in transition,
  on its way in or on its way out. It does not vote in
  the leader election and cannot be leader.

Both changes below pass through that state: an HSYNC3
record and no role.

**Today:** the group is built from the roles, so a
provider with no role is left out of it
([issue 158](https://github.com/johanix/tdns-mp/issues/158)).

## 3. Adding a Provider

### 3.1 The owner adds the HSYNC3 record

```
example.com.   HSYNC3   ON  charlie  agent.charlie.example.  alpha
```

HSYNCPARAM is left as it is. Charlie has no role yet. The
last field names charlie's upstream, for a provider that
will not sign.

### 3.2 Discovery, comms and catching up

The other agents discover charlie's agent and comms
start. Charlie's agent asks the others for the current
state of the zone: what each has contributed, and the
DNSKEYs with their key states.

**Today:** charlie's agent does not ask while charlie has
no role: the others would refuse the request
([issue 158](https://github.com/johanix/tdns-mp/issues/158)).
It asks by itself once charlie has its role (step 3.4),
and each answer carries the DNSKEYs with their key states.
To ask again by hand:

```sh
tdns-mpcli agent peer resync -z example.com. --pull
```

`tdns-mpcli agent parentsync status` shows, per voting
member, whether its answer is complete.

### 3.3 Charlie serves the zone correctly

Before the owner lists it, charlie answers for the zone
with correct data: not at all until it has the zone, and
signed if the zone is signed. Answering before it is
listed is not an error. It is the gate for adding any
nameserver.

Check it from outside, at charlie's public nameserver:

```sh
dog @ns.charlie.example. example.com. SOA +dnssec
```

**Today:** a provider that is about to sign can answer
with an unsigned copy of a signed zone before it is listed
([issue 137](https://github.com/johanix/tdns-mp/issues/137)).
Do not go on until its copy validates.

### 3.4 The owner gives charlie its role

As a server:

```
example.com.   HSYNCPARAM   servers="alpha,bravo,charlie" signers="alpha" ...
```

As a signer and server, in this order:

1. `signers="alpha,charlie"` first, or `signers=` and
   `servers=` in one edit. Never `servers=` first: that
   lists a provider that cannot yet sign what it serves.
2. Charlie makes its keys, active at once, and signs: no NS
   record names it yet, so no validator sees its signatures.
   Every signer publishes its keys. The leader waits until
   every nameserver of the zone serves them, and then for
   the propagation delay and the TTL of the DNSKEY RRset.
3. The leader adds charlie's DS at the parent, and waits for
   the caches: the TTL of the DS RRset.
4. `servers="alpha,bravo,charlie"`. In one edit with
   `signers=` the agents hold this part back until the
   caches' time has passed. As an edit of its own it waits
   until the first is done.

The leader carries this out, each step confirmed by every
provider; `tdns-mpcli agent parentsync status` says which
step the zone is at (`adding signer agent.charlie.example.:
step 2 (its DS at the parent)`). Charlie's signer starts
signing with no restart.

A nameserver that answers without charlie's keys holds that
step until it serves them, and the status names it. One that
does not answer holds nothing: the leader says so in its log,
and waits at least the TTL in its own copy.

Until it serves, charlie's signer asks the zone's nameservers
what TTL they serve the DNSKEY RRset with, and its later keys
wait the largest: that is what caches hold.

Once the server part starts, its status tells its operator
what to point where: its servers at its own signer. The zone
is done once they serve the zone from it.

**Its NS records come last.** With `nsmgmt="agent"` an
operator's NS records are kept until the transition is done.
With `nsmgmt="owner"` the owner adds them to its NS RRset
only after "done": nothing holds them back but the owner.

A signer that has been handed nothing by its agent takes no
role from its own copy: at its first load the zone is withheld,
and answers nobody, until its agent hands it what it acts by.

### 3.5 Charlie's NS records

Which NS records a provider adds is its operator's
decision. With `nsmgmt="agent"` charlie's operator adds
them through the agent:

```sh
tdns-mpcli agent zone addrr --zone example.com. \
    --rr "example.com. 3600 IN NS ns.charlie.example."
```

No NS record of a provider goes into the NS RRset until
the provider serves a correctly signed zone. With
`parentsync="agent"` the leader then carries the new NS
RRset to the parent: the add ends there.

## 4. Removing a Provider

A planned removal, with the leaving provider's
cooperation.

### 4.1 The owner takes charlie's roles away

Charlie leaves `servers=` and `signers=`. Its HSYNC3
record stays.

### 4.2 Charlie's NS records leave the zone

The edit of 4.1 withdraws nothing by itself. It starts
the removal, which the leader of the zone's group runs.
Charlie is never that leader, and the leader needs
nothing from charlie to do it. With `parentsync="agent"`
and a parent that takes UPDATE, the removal's first step
is a roll of the zone's SIG(0) key, since charlie holds
its private key. With `nsmgmt="agent"` the leader removes
the NS records charlie contributed as a step of the
removal, not when charlie's HSYNC3 record goes: by then
it is too late. With the NS RRset managed by the owner,
the owner removes them. Whether the zone's NS RRset or
the parent's delegation changes first is open
(section 6).

**Today:** nothing rolls the zone's SIG(0) key for a
multi-provider zone. The agent's
`zone dsync roll-sig0-key` runs the single-provider roll:
it hands the new key to no other member, and it has not
been tried on a multi-provider zone. So a provider that
leaves and holds the zone's private key keeps it, and
with it a key the parent may still trust. Today that is
a provider that led the zone when the key was made, or a
later leader that was handed it: a new leader asks the
other providers in `servers=` and `signers=`, and any of
them that holds the key hands it over. With
[PR 217](https://github.com/johanix/tdns-mp/pull/217)
it also asks every provider the zone lists without a
role, which charlie is while its HSYNC3 record stays. A
newly elected leader that no provider hands the key
makes one of its own, and a parent that takes UPDATE may
refuse it. So when charlie led the group and the parent
takes UPDATE, keep charlie's agent running after 4.1
until the new leader logs `imported SIG(0) key from peer`
or `leader has local SIG(0) key, proceeding to publish`.
Once every provider in `servers=` and `signers=` holds
the key (step 7b of
`docs/2026-10-12-membership-and-catch-up-plan.md`), the
wait is not needed when, before charlie's agent stops,
`tdns-mpcli agent parentsync status` at each remaining
provider in `servers=` and `signers=` shows the zone's
key id. No leader then makes a new key while the zone
publishes one. From then on every provider that leaves
keeps the key until the key is rolled.
Contributed NS
records stay until an operator purges them at every
remaining provider
([issue 159](https://github.com/johanix/tdns-mp/issues/159)):

```sh
tdns-mpcli combiner zone edits purge --zone example.com. \
    --origin agent.charlie.example.
```

### 4.3 Charlie keeps answering

Charlie answers correctly for the NS RRset's TTL plus a
safety period of its own, and notes any query that still
arrives. A signer goes on signing until the leader
removes its DNSKEYs (4.4, 4.5).

**Today:** an edit that takes a role away is refused
until the removal's steps are built
([issue 211](https://github.com/johanix/tdns-mp/pull/211)).
The agents hold the new serial, say why they refuse it
(`takes a role from agent.charlie.example.: not built yet`, in
`tdns-mpcli agent parentsync status`), and act by the
serial before it: charlie keeps every role it had. Revert
the edit, or keep it until the removal is built.

### 4.4 For a signer: NS first, DS second

1. The NS wait of 4.3 passes.
2. The leader removes charlie's DS at the parent. It
   needs nothing from charlie for that: when it is safe
   is a matter of time and TTL only.
3. The DS RRset's TTL passes.
4. The leader removes charlie's DNSKEYs. Until then
   every other signer keeps them in its key set.

Charlie's DS has to outlive its NS because every signer
signs its DNSKEY RRset with its own KSK.

**Today:** the steps above, each at its own time, are not
built yet
([issue 138](https://github.com/johanix/tdns-mp/issues/138),
[issue 211](https://github.com/johanix/tdns-mp/pull/211)).
Once they are, a leaving signer stays in each of the
zone's sets until its step for that set: its DS in the DS
set until the DS step, its DNSKEYs at the other signers
until the DNSKEY step.

### 4.5 "Safe to remove"

When the waits are over, charlie's `zone mplist` shows
the zone as safe to remove. For a signer, the leader's
removal of its DNSKEYs (4.4) is where charlie stops
signing and serving the zone. For a server only, charlie's
operator, not the software, then takes the zone out of
service.

**Today:** nothing says so
([issue 137](https://github.com/johanix/tdns-mp/issues/137)).
Count the waits by hand.

### 4.6 The owner removes the HSYNC3 record

Last, after every cache has expired.

**Today** no removal is carried out: an edit that takes
charlie's roles away is refused (4.3), and so is one that
removes the HSYNC3 record of a provider with a role.

## 5. Changing a Provider's Role

The role is the zone owner's decision, made in
`signers=`.

### 5.1 A server becomes a signer too: not for now

A provider in `servers=` may not move into `signers=`. Its
servers serve another signer's copy, at a serial its own
signer has no part in, and they would take nothing below it.

If the owner makes that edit, every agent refuses it
(`server-to-signer`, section 6) and shows it. A provider with
no role yet may enter `signers=` (section 3). So once a build
carries out removals, the owner's way there is to remove the
provider completely (section 4) and add it back as a signer.

### 5.2 A signer becomes a server only: not allowed

A provider that has signed a zone has a serial of its
own, and it can be above the serial of its new upstream.
It would then never take the upstream's copy.

If the owner makes that edit, the provider keeps signing
and its operator is told. To get there, the owner removes
the provider completely (section 4) and adds it back as a
server (section 3).

**Today:** every agent refuses the edit
(`signer-to-server`, section 6) and shows it, but does
not enforce the refusal yet. The provider keeps signing
for as long as its HSYNC3 record stays, as a leaving
signer does (4.3,
[issue 147](https://github.com/johanix/tdns-mp/issues/147)).

### 5.3 A provider becomes an auditor: not allowed

A provider in `servers=` or `signers=` is not moved to
`auditors=`. It holds contributions to the zone, and it
may hold the zone's SIG(0) key; nothing hands those over
when it becomes an auditor. To get there, the owner
removes the provider completely (section 4) and adds it
back as an auditor.

Nothing looks for that edit. An owner who makes it
anyway gets what the code does with it, which nothing
tests.

## 6. The Owner's Edits

Every agent of the zone keeps the owner's instructions by
their serial, and judges each edit against the serial it
acts by. The owner:

- **Raises `serial=` at every edit** of HSYNC3 or
  HSYNCPARAM, never by 2^31 or more at once. An edit at
  the same serial is an owner error: the agents hold the
  zone until a copy with a higher serial arrives, and
  putting the old contents back at the same serial does
  not end it. A zone without `serial=` is at serial 0,
  and its first change is an owner error.
- **Keeps the order** of records and roles: the HSYNC3
  record first and a role later, each its own edit; the
  roles away first and the record later.
- **Waits for "done"** before the next edit. An edit made
  earlier waits at the agents.
- **Does not revoke a leaving provider's access** to the
  zone before "done".
- **Upgrades every agent of the zone** before an edit. A
  mix of versions only stalls.

Every agent refuses, with the same reason:

| The edit                                                                 | Refused as                |
|--------------------------------------------------------------------------|---------------------------|
| Removes, or turns OFF, the HSYNC3 record of a provider with a role       | `record-with-role-removed`|
| Gives a role to a label with no HSYNC3 record, or removes its record      | `role-without-record`     |
| Changes the identity under a label with a role                           | `identity-changed`        |
| Moves a signer to `servers=` only (5.2)                                  | `signer-to-server`        |
| Moves a server into `signers=` (5.1)                                     | `server-to-signer`        |
| Empties `signers=`                                                       | `signers-emptied`         |
| Leaves an upstream that is not in `signers=`, or has no HSYNC3 record    | `upstream-dangling`       |
| Takes out of `signers=` the upstream of a server that stays: move the server's upstream first, as its own edit | `upstream-signer-removed` |

On this build the agents also refuse every edit whose
steps tdns-mp does not carry out yet (`step-missing`,
`not-built`): a role taken away (section 4), and a change of
an upstream, of `parentsync`, `pubkey` or `pubcds`. So:

- a removal is refused. The owner keeps the provider's NS
  records in its own NS RRset and at the parent;
- a change of `parentsync` is refused. The owner does not
  write to the parent.

A change of `auditors=` or `suffix`, and an HSYNC3 record
added or removed for a provider with no role, are agreed.

A change of `nsmgmt` is agreed too, and takes effect at the
leader's step for it, not when the owner's edit arrives:

- To the owner: every combiner stops applying the agents' NS
  records and serves the owner's NS RRset, every agent drops
  the NS records from its data, and the combiners drop what
  they stored. Have the NS RRset the zone is to have in place
  before the edit.
- To the agents: nothing that was stored comes back. Each
  provider's operator adds its NS records again (3.5).

Under `nsmgmt="owner"` the owner's NS RRset may name a
provider's nameservers only once that provider's role is
done. Every agent warns about one that does, by the names
each provider sets in `multi-provider.local.nameservers`: in
`tdns-mpcli agent parentsync status`, and once an hour in its
log. A provider with no names configured is not checked.

The refusal shows in `tdns-mpcli agent parentsync status`
(`instructions: 42 refused: ...`), in `zone mplist` and in
the auditor's configuration errors, and once in each
agent's log.

**Today:** the refusal is shown, not enforced. Until the
agents agree on a serial before they act on it, they act
by the zone's own copy, refused or not
([issue 211](https://github.com/johanix/tdns-mp/issues/211)).

## 7. Open Points

- Whether `servers=` before `signers=` is refused for a
  provider that is to sign. The owner's later intent
  cannot be known from the first edit.
- Whether the zone's NS RRset or the parent's delegation
  changes first when a provider leaves.

## 8. See Also

- [Customer Zone Setup](customer-zone-setup.md) — the
  records, and how the owner's edits reach the combiners.
- [Making Data Changes](data-changes.md) — NS edits, key
  rollover, resync and purge.
- [The Auditor](auditor.md) — watching a change from the
  zone owner's side.
