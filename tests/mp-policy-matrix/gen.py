#!/usr/bin/env python3
"""
Generate every config and zone of the mp-policy-matrix rig from cells.tsv.

Called by setup.sh; not meant to be run by hand. Everything the rig needs is
derived from the cell table and the port plan below, so that adding a cell
is one line in cells.tsv and the transfer topology (which signer a
non-signing provider pulls from) can never disagree with the HSYNC3 upstream
the zone declares -- both come from the same row.

Usage: gen.py RIG CELLS_TSV OUTDIR [cell ...]
  RIG       absolute work root the configs will name (/var/tmp/mp-policy-matrix)
  OUTDIR    where to write (setup.sh passes RIG itself)
  cell ...  optional subset of zone names; default all rows

Key and certificate paths are absolute under RIG; setup.sh mints the files.
The management API has no API keys: tdns-mpcli reaches each daemon on its
local admin socket, which the daemon serves in RIG/sock (apiserver.socket),
so nothing needs root. Its entries are socket entries: name, role,
config-file, command.
"""
import os
import sys

RIG = sys.argv[1]
CELLS_TSV = sys.argv[2]
OUT = sys.argv[3]
ONLY = set(sys.argv[4:])

PARENT = "rig.test."
WORLD = "world." + PARENT
WORLD_DNS = 5300
WORLD_API = 5301
AUDITOR_ID = "auditor." + PARENT
AUD = {"dns": 8456, "api": 7456, "imr": 5456, "syncapi": 9456}
# The daemons' local admin sockets. The daemon creates the directory, mode
# 0700 (it refuses one that group or others can enter), and serves the
# socket mode 0600: whoever can open it is admin.
SOCK = f"{RIG}/sock"
PROVIDERS = ["p1", "p2", "p3"]


def ports(p):
    n = int(p[1])
    return {
        "combiner_dns": 8000 + n * 100 + 55, "combiner_api": 7000 + n * 100 + 55,
        "signer_dns": 8000 + n * 100 + 53, "signer_api": 7000 + n * 100 + 53,
        "agent_dns": 8000 + n * 100 + 54, "agent_api": 7000 + n * 100 + 54,
        "agent_imr": 5000 + n * 100 + 54,
        "agent_syncapi": 9000 + n * 100 + 54,
    }


def ident(kind, p):
    return f"{kind}.{p}.{PARENT}"


def ns_name(p, i=1):
    return f"ns{i}.{p}.{PARENT}"


# tdns config forms at the current pin. Transfer peers and ACLs are
# {addr|prefix, key} maps -- a bare-string list quarantines the zone -- and an
# empty downstreams: list DENIES every transfer. Every daemon here is on
# loopback, so loopback is the whole trust boundary of the rig.
LOOPBACK_ACL = '[ { prefix: "127.0.0.0/8", key: NOKEY } ]'


def peers(addrs):
    return "[ " + ", ".join(f"{{ addr: {a}, key: NOKEY }}" for a in addrs) + " ]"


# ---------------------------------------------------------------- cells
cells = []
for line in open(CELLS_TSV):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    zone, P, S, nsmgmt, providers, signers, upstreams = line.split("\t")
    if ONLY and zone not in ONLY:
        continue
    providers = providers.split(",")
    signers = [] if signers == "-" else signers.split(",")
    ups = {}
    if upstreams != "-":
        for pair in upstreams.split(","):
            d, u = pair.split(":")
            ups[d] = u
    # In a signed cell every non-signer pulls the signed zone from a signer.
    # In an unsigned cell (S=0) every provider serves its own combiner's
    # output; there is nothing to pull.
    if signers:
        for p in providers:
            if p not in signers and p not in ups:
                raise SystemExit(f"{zone}: non-signer {p} has no upstream")
    cells.append(dict(zone=zone, P=int(P), S=int(S), nsmgmt=nsmgmt,
                      providers=providers, signers=signers, upstreams=ups))
if not cells:
    raise SystemExit("no cells selected")

active_providers = sorted({p for c in cells for p in c["providers"]}, key=lambda p: PROVIDERS.index(p))


def w(path, text):
    full = os.path.join(OUT, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as f:
        f.write(text)


# ---------------------------------------------------------------- zones
def cell_zone(c):
    z = c["zone"]
    lines = [f"$TTL 300",
             f"{z} 300 IN SOA {ns_name(c['providers'][0])} hostmaster.{z} 2026091101 30 15 604800 300",
             ""]
    for p in c["providers"]:
        lines.append(f"{z} 300 IN NS {ns_name(p)}")
    lines.append("")
    lines.append("; multi-provider coordination")
    for p in c["providers"]:
        up = c["upstreams"].get(p, ".")
        lines.append(f"{z} 300 IN HSYNC3 ON {p} {ident('agent', p)} {up}")
    lines.append(f"{z} 300 IN HSYNC3 ON aud {AUDITOR_ID} .")
    params = ['serial="1"', f'servers="{",".join(c["providers"])}"']
    if c["signers"]:
        params.append(f'signers="{",".join(c["signers"])}"')
    params += [f'nsmgmt="{c["nsmgmt"]}"', 'parentsync="owner"', 'auditors="aud"']
    lines.append(f"{z} 300 IN HSYNCPARAM {' '.join(params)}")
    lines.append("")
    lines.append("; ordinary content, must pass through every provider unchanged")
    lines.append(f"www.{z} 300 IN A 192.0.2.10")
    lines.append(f"www.{z} 300 IN AAAA 2001:db8::10")
    lines.append(f"{z} 300 IN TXT \"cell {z} P={c['P']} S={c['S']} nsmgmt={c['nsmgmt']}\"")
    lines.append("")
    return "\n".join(lines)


def parent_zone():
    lines = ["$TTL 300",
             f"{PARENT} 300 IN SOA {WORLD} hostmaster.{PARENT} 2026091101 30 15 604800 300",
             f"{PARENT} 300 IN NS {WORLD}",
             f"{WORLD} 300 IN A 127.0.0.1",
             ""]
    lines.append("; provider nameserver names (the 'own suffix' of each provider)")
    for p in active_providers:
        for i in (1, 2, 3):
            lines.append(f"{ns_name(p, i)} 300 IN A 127.0.0.1")
    lines.append("")
    lines.append("; identity zones, served by the agents and slaved by the world server")
    for p in active_providers:
        lines.append(f"{ident('agent', p)} 300 IN NS {WORLD}")
    lines.append(f"{AUDITOR_ID} 300 IN NS {WORLD}")
    lines.append("")
    lines.append("; the customer zones")
    for c in cells:
        for p in c["providers"]:
            lines.append(f"{c['zone']} 300 IN NS {ns_name(p)}")
    lines.append("")
    return "\n".join(lines)


w(f"zones/{PARENT}zone", parent_zone())
for c in cells:
    w(f"zones/{c['zone']}zone", cell_zone(c))

# ---------------------------------------------------------------- world
def world_conf():
    combiners = [f"127.0.0.1:{ports(p)['combiner_dns']}" for p in active_providers]
    aud = f"127.0.0.1:{AUD['dns']}"
    out = f"""# The zone owner's server for every cell, and the stand-in for the public
# DNS: primary for {PARENT}, secondary for the agents' identity zones.
# Generated by gen.py from cells.tsv -- do not edit.
service:
   name:       TDNS-AUTH
   identities: [ {WORLD} ]
   verbose:    true
   debug:      false
   refresh:    true
   maxrefresh: 30

listeners:
   addresses:  [ 127.0.0.1:{WORLD_DNS} ]
   transports: [ do53 ]

apiserver:
   addresses:  [ 127.0.0.1:{WORLD_API} ]
   socket:     {SOCK}/world.sock
   certfile:   {RIG}/world/certs/world.crt
   keyfile:    {RIG}/world/certs/world.key

imrengine:
   active:     false

db:
   file:  {RIG}/world/tdns-auth.db

log:
   file:   {RIG}/world/tdns-auth.log
   level:  info

templates:
   - name:      owner
     type:      primary
     store:     map
     notify:       {peers(combiners + [aud])}
     downstreams:  {LOOPBACK_ACL}

   - name:      identity
     type:      secondary
     store:     map

zones:
   - name:      {PARENT}
     template:  owner
     zonefile:  {RIG}/zones/{PARENT}zone
"""
    for c in cells:
        out += f"""
   - name:      {c['zone']}
     template:  owner
     zonefile:  {RIG}/zones/{c['zone']}zone
"""
    for p in active_providers:
        out += f"""
   - name:      {ident('agent', p)}
     template:  identity
     primaries: {peers(['127.0.0.1:' + str(ports(p)['agent_dns'])])}
"""
    out += f"""
   - name:      {AUDITOR_ID}
     template:  identity
     primaries: {peers(['127.0.0.1:' + str(AUD['dns'])])}
"""
    return out


w("world/tdns-auth.yaml", world_conf())

# ---------------------------------------------------------------- shared blocks
STUBS = f"""   stubs:
      - zone:    {PARENT}
        servers:
           - name:  {WORLD}
             addrs: [ 127.0.0.1 ]
"""

INTERVALS = """   syncengine:
      intervals:
         beatinterval:        10
         helloretry:          5
         discoveryretry:      5
         hello_fast_attempts: 3
         hello_fast_interval: 2
"""

# The shape the pinned tdns parses: sigvalidity is a policy-level block
# (default/dnskey/ds). The per-key sigvalidity of older configs makes the
# whole policy "invalid, ignored", after which key generation fails with
# "unknown algorithm: 0".
#
# The daemon refuses a policy whose validity is not above
# 2 x (served TTL + propagation delay), and a policy below the floor makes
# it SERVFAIL the zone rather than serve it. The signer publishes DNSKEYs
# with a 1 h TTL and the agents' and auditor's auto-created identity zones
# carry a 1 h TTL (tdns CreateAutoZone; it was 24 h before the mp-pin
# branch's fix, which is why tdns-mp pins that branch), so 6 h clears
# every floor with margin and 2 h does not.
# dnssecpolicies: and kasp: both moved under dnssec: (tdns restructure
# 2026-06-16), and the kasp keys are hyphenated now. The signer needs both in
# ONE dnssec: block, so the policies body is shared.
POLICIES_BODY = """   policies:
      default:
         algorithm:   ED25519
         sigvalidity:
            default:   6h
            dnskey:    12h
            ds:        12h
         ksk:
            lifetime:  forever
         zsk:
            lifetime:  forever
"""
POLICY = "dnssec:\n" + POLICIES_BODY
SIGNER_DNSSEC = ("dnssec:\n"
                 "   kasp:\n"
                 "      propagation-delay:  60s\n"
                 "      check-interval:     10s\n"
                 "      standby-zsk-count:  1\n"
                 "      standby-ksk-count:  0\n" + POLICIES_BODY)


def zones_for(p):
    return [c for c in cells if p in c["providers"]]


# ---------------------------------------------------------------- agent
def agent_conf(p):
    P = ports(p)
    d = f"{RIG}/{p}"
    out = f"""# Provider {p}: tdns-mpagent. Generated by gen.py -- do not edit.
multi-provider:
   role:           agent
   identity:       {ident('agent', p)}
   supported_mechanisms: [ dns ]
   long_term_jose_priv_key: {d}/keys/agent.jose.priv.json
   combiner:
      identity:                {ident('combiner', p)}
      address:                 127.0.0.1:{P['combiner_dns']}
      long_term_jose_pub_key:  {d}/keys/combiner.jose.pub.json
   signer:
      identity:                {ident('signer', p)}
      address:                 127.0.0.1:{P['signer_dns']}
      long_term_jose_pub_key:  {d}/keys/signer.jose.pub.json
   local:
      # NS of the auto-created identity zone; the world server slaves it
      nameservers:   [ {WORLD} ]
      notify:        [ 127.0.0.1:{WORLD_DNS} ]
   xfr:
      outgoing:
         addresses:  [ 127.0.0.1:{P['signer_dns']} ]
         auth:       []
      incoming:
         addresses:  [ 127.0.0.1:{P['signer_dns']} ]
         auth:       []
   # The API mechanism is not used (supported_mechanisms is dns only) and
   # nothing is published for it, but the daemon wants a listener.
   api:
      addresses:
         publish:    []
         listen:     [ 127.0.0.1:{P['agent_syncapi']} ]
      baseurl:       https://api.{{TARGET}}:{{PORT}}/api/v1
      port:          {P['agent_syncapi']}
      certfile:      {d}/certs/agent.crt
      keyfile:       {d}/certs/agent.key
   dns:
      addresses:
         publish:    [ 127.0.0.1 ]
         listen:     [ 127.0.0.1:{P['agent_dns']} ]
      baseurl:       dns://dns.{{TARGET}}:{{PORT}}/
      port:          {P['agent_dns']}
{INTERVALS}
service:
   name:           TDNS-MPAGENT
   verbose:        true
   debug:          false
   refresh:        true
   maxrefresh:     30

listeners:
   addresses:      [ 127.0.0.1:{P['agent_dns']} ]
   transports:     [ do53 ]
   imr-debug-address: 127.0.0.1:{P['agent_imr']}

apiserver:
   addresses:      [ 127.0.0.1:{P['agent_api']} ]
   socket:         {SOCK}/{p}-agent.sock
   certfile:       {d}/certs/agent.crt
   keyfile:        {d}/certs/agent.key

delegationsync:
   leader-election-ttl: 60m
   child:
      schemes:     [ notify, update ]
      update:
         keygen:
            mode:       internal
            algorithm:  ED25519

imrengine:
   active:         true
{STUBS}
{POLICY}
db:
   file:  {d}/agent.db

log:
   file:   {d}/agent.log
   level:  debug

templates:
   - name:           mpzone
     type:           secondary
     store:          map
     options:        [ multi-provider ]
     primaries:      {peers(['127.0.0.1:' + str(P['signer_dns'])])}
     downstreams:    {LOOPBACK_ACL}

zones:
"""
    for c in zones_for(p):
        out += f"   - name:      {c['zone']}\n     template:  mpzone\n\n"
    return out


# ---------------------------------------------------------------- combiner
def combiner_conf(p):
    P = ports(p)
    d = f"{RIG}/{p}"
    out = f"""# Provider {p}: tdns-mpcombiner. Generated by gen.py -- do not edit.
multi-provider:
   role:      combiner
   identity:  {ident('combiner', p)}
   long_term_jose_priv_key:  {d}/keys/combiner.jose.priv.json
   agents:
      - identity:               {ident('agent', p)}
        address:                127.0.0.1:{P['agent_dns']}
        long_term_jose_pub_key: {d}/keys/agent.jose.pub.json

service:
   name:           TDNS-MPCOMBINER
   verbose:        true
   debug:          false
   refresh:        true
   maxrefresh:     30

listeners:
   addresses:      [ 127.0.0.1:{P['combiner_dns']} ]
   transports:     [ do53 ]

authengine:
   outbound-soa-serial: persist

apiserver:
   addresses:      [ 127.0.0.1:{P['combiner_api']} ]
   socket:         {SOCK}/{p}-combiner.sock
   certfile:       {d}/certs/combiner.crt
   keyfile:        {d}/certs/combiner.key

db:
   file:  {d}/combiner.db

log:
   file:   {d}/combiner.log
   level:  debug

templates:
   - name:           mpzone
     type:           secondary
     store:          map
     options:        [ multi-provider ]
     primaries:      {peers(['127.0.0.1:' + str(WORLD_DNS)])}
     notify:         {peers(['127.0.0.1:' + str(P['signer_dns'])])}
     downstreams:    {LOOPBACK_ACL}

zones:
"""
    for c in zones_for(p):
        out += f"   - name:      {c['zone']}\n     template:  mpzone\n\n"
    return out


# ---------------------------------------------------------------- signer
def signer_conf(p):
    P = ports(p)
    d = f"{RIG}/{p}"
    # Every multi-provider zone this provider signs goes into
    # key-lifecycle-zones: tdns-mp's own key machine runs them all, and the
    # signer refuses to start over one left off the list (design S4a). A
    # zone this provider is downstream in has no keys here and is not listed.
    lifecycle = ", ".join(c["zone"] for c in zones_for(p) if not c["upstreams"].get(p))
    out = f"""# Provider {p}: tdns-mpsigner. Also this provider's public nameserver
# (port {P['signer_dns']}): what {p} serves is what answers here.
# Generated by gen.py -- do not edit.
#
# Zones are written out in full rather than through templates: in the
# pinned tdns a template's primary and notify lists override the zone's
# own, and both differ per zone here (a zone this provider signs is pulled
# from its combiner and NOTIFYs the agent and every downstream signer; a
# zone it is downstream in is pulled from the upstream provider's signer).
multi-provider:
   role:      signer
   active:    true
   identity:  {ident('signer', p)}
   long_term_jose_priv_key:  {d}/keys/signer.jose.priv.json
   agents:
      - identity:               {ident('agent', p)}
        address:                127.0.0.1:{P['agent_dns']}
        long_term_jose_pub_key: {d}/keys/agent.jose.pub.json
   key-lifecycle-zones: [ {lifecycle} ]

service:
   name:           TDNS-MPSIGNER
   verbose:        true
   debug:          false
   refresh:        true
   maxrefresh:     30
   resign:         true

listeners:
   addresses:      [ 127.0.0.1:{P['signer_dns']} ]
   transports:     [ do53 ]

authengine:
   outbound-soa-serial: persist

apiserver:
   addresses:      [ 127.0.0.1:{P['signer_api']} ]
   socket:         {SOCK}/{p}-signer.sock
   certfile:       {d}/certs/signer.crt
   keyfile:        {d}/certs/signer.key

resignerengine:
   interval:       60
   keygen:
      mode:        internal
      algorithm:   ED25519

{SIGNER_DNSSEC}
db:
   file:  {d}/signer.db

log:
   file:   {d}/signer.log
   level:  debug

zones:
"""
    for c in zones_for(p):
        up = c["upstreams"].get(p)
        if up:
            out += (f"   # downstream of {up} in this cell: the signed zone comes from {up}'s signer\n"
                    f"   - name:          {c['zone']}\n"
                    f"     type:          secondary\n"
                    f"     store:         map\n"
                    f"     options:       [ multi-provider ]\n"
                    f"     primaries:     {peers(['127.0.0.1:' + str(ports(up)['signer_dns'])])}\n"
                    f"     notify:        {peers(['127.0.0.1:' + str(P['agent_dns'])])}\n"
                    f"     downstreams:   {LOOPBACK_ACL}\n\n")
        else:
            downstream = [q for q, u in c["upstreams"].items() if u == p]
            notify = [f"127.0.0.1:{P['agent_dns']}"] + [f"127.0.0.1:{ports(q)['signer_dns']}" for q in downstream]
            comment = f"   # {p} signs this cell" + (f"; {', '.join(downstream)} pull the signed zone from here" if downstream else "") + "\n"
            out += (comment +
                    f"   - name:          {c['zone']}\n"
                    f"     type:          secondary\n"
                    f"     store:         map\n"
                    f"     options:       [ multi-provider ]\n"
                    f"     primaries:     {peers(['127.0.0.1:' + str(P['combiner_dns'])])}\n"
                    f"     dnssecpolicy:  default\n"
                    f"     notify:        {peers(notify)}\n"
                    f"     downstreams:   {LOOPBACK_ACL}\n\n")
    return out


for p in active_providers:
    w(f"{p}/tdns-mpagent.yaml", agent_conf(p))
    w(f"{p}/tdns-mpcombiner.yaml", combiner_conf(p))
    w(f"{p}/tdns-mpsigner.yaml", signer_conf(p))

# ---------------------------------------------------------------- auditor
def auditor_conf():
    d = f"{RIG}/auditor"
    out = f"""# The auditor: observer of every cell. Generated by gen.py -- do not edit.
multi-provider:
   role:           auditor
   identity:       {AUDITOR_ID}
   supported_mechanisms: [ dns ]
   long_term_jose_priv_key: {d}/keys/auditor.jose.priv.json
   local:
      nameservers:   [ {WORLD} ]
      notify:        [ 127.0.0.1:{WORLD_DNS} ]
   xfr:
      outgoing:
         addresses:  []
         auth:       []
      incoming:
         addresses:  []
         auth:       []
   api:
      addresses:
         publish:    []
         listen:     [ 127.0.0.1:{AUD['syncapi']} ]
      baseurl:       https://api.{{TARGET}}:{{PORT}}/api/v1
      port:          {AUD['syncapi']}
      certfile:      {d}/certs/auditor.crt
      keyfile:       {d}/certs/auditor.key
   dns:
      addresses:
         publish:    [ 127.0.0.1 ]
         listen:     [ 127.0.0.1:{AUD['dns']} ]
      baseurl:       dns://dns.{{TARGET}}:{{PORT}}/
      port:          {AUD['dns']}
{INTERVALS}
service:
   name:           TDNS-MPAUDITOR
   verbose:        true
   debug:          false
   refresh:        true
   maxrefresh:     30

listeners:
   addresses:      [ 127.0.0.1:{AUD['dns']} ]
   transports:     [ do53 ]
   imr-debug-address: 127.0.0.1:{AUD['imr']}

apiserver:
   addresses:      [ 127.0.0.1:{AUD['api']} ]
   socket:         {SOCK}/auditor.sock
   certfile:       {d}/certs/auditor.crt
   keyfile:        {d}/certs/auditor.key

imrengine:
   active:         true
{STUBS}
{POLICY}
db:
   file:  {d}/auditor.db

log:
   file:   {d}/auditor.log
   level:  debug

audit:
   silence_threshold:   30s
   detector_interval:   10s
   web:
      enabled:          false

templates:
   - name:           mpzone
     type:           secondary
     store:           map
     options:        [ multi-provider ]
     primaries:      {peers(['127.0.0.1:' + str(WORLD_DNS)])}
     downstreams:    {LOOPBACK_ACL}

zones:
"""
    for c in cells:
        out += f"   - name:      {c['zone']}\n     template:  mpzone\n\n"
    return out


w("auditor/tdns-mpauditor.yaml", auditor_conf())

# ---------------------------------------------------------------- mpcli
def mpcli_conf():
    # A socket entry: the daemon's config names its socket, and every request
    # on it names that config. A built-in word's entry is named after it.
    def entry(name, role, cfg, cmd, canonical=False):
        role_line = "" if canonical else f"     role:         {role}\n"
        return (f"   - name:         {name}\n{role_line}"
                f"     config-file:  {cfg}\n"
                f"     command:      {cmd}\n\n")
    out = ("# tdns-mpcli config for the rig: the built-in words address provider p1\n"
           "# and the auditor; every daemon is also an instance word (p1-agent ...\n"
           "# p3-signer, aud). Generated by gen.py -- do not edit.\n"
           "apiservers:\n")
    p = active_providers[0]
    for kind in ("agent", "combiner", "signer"):
        out += entry(kind, kind, f"{RIG}/{p}/tdns-mp{kind}.yaml", f"{RIG}/bin/tdns-mp{kind}", canonical=True)
    out += entry("auditor", "auditor", f"{RIG}/auditor/tdns-mpauditor.yaml", f"{RIG}/bin/tdns-mpauditor", canonical=True)
    for p in active_providers:
        for kind in ("agent", "combiner", "signer"):
            out += entry(f"{p}-{kind}", kind, f"{RIG}/{p}/tdns-mp{kind}.yaml", f"{RIG}/bin/tdns-mp{kind}")
    out += entry("aud", "auditor", f"{RIG}/auditor/tdns-mpauditor.yaml", f"{RIG}/bin/tdns-mpauditor")
    out += f"log:\n   file:   {RIG}/tdns-mpcli.log\n   level:  info\n"
    return out


w("tdns-mpcli.yaml", mpcli_conf())

# ---------------------------------------------------------------- the plan, for lib.sh
plan = ["# zone\tP\tS\tnsmgmt\tproviders\tsigners\tupstreams"]
for c in cells:
    ups = ",".join(f"{d}:{u}" for d, u in c["upstreams"].items()) or "-"
    plan.append("\t".join([c["zone"], str(c["P"]), str(c["S"]), c["nsmgmt"], ",".join(c["providers"]), ",".join(c["signers"]) or "-", ups]))
w("cells.tsv", "\n".join(plan) + "\n")
ports_out = [f"world_dns={WORLD_DNS}", f"world_api={WORLD_API}", f"auditor_dns={AUD['dns']}", f"auditor_api={AUD['api']}",
             f"providers=\"{' '.join(active_providers)}\""]
for p in active_providers:
    for k, v in ports(p).items():
        ports_out.append(f"{p}_{k}={v}")
w("ports.env", "\n".join(ports_out) + "\n")
print(f"generated: {len(cells)} cells, providers {' '.join(active_providers)}, auditor, world, mpcli")
