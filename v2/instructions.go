/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * The zone owner's instructions: one canonical reading of a zone's HSYNC3 and
 * HSYNCPARAM records, its digest, and the order of two serials (design rules
 * 1 and 2, docs/2026-10-18-owner-instruction-transitions-design.md). Nothing
 * decides from the reading yet: mplist and the auditor's config errors show
 * it (plan S1).
 */
package tdnsmp

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// The owner errors of a single copy (design rule 2): the draft allows one
// HSYNCPARAM record per zone and one HSYNC3 record per label; one identity
// is under one label (#306); and an HSYNCPARAM carries the owner's serial=
// (#308). HSYNC3 with no HSYNCPARAM is no error (the project owner,
// 2026-11-06): the providers named find each other before any role is given.
var (
	errTwoHsyncparams    = errors.New("two HSYNCPARAM records")
	errDuplicateLabel    = errors.New("two HSYNC3 records with the label")
	errIdentityTwoLabels = errors.New("one identity under two HSYNC3 labels")
	errNoSerial          = errors.New("HSYNCPARAM without serial=")
)

// noSerialError is errNoSerial, with whether the copy gives roles: one that
// gives none is a benign owner error, reported and holding nothing (the
// project owner, 2026-11-06).
type noSerialError struct{ roles bool }

func (e noSerialError) Error() string { return errNoSerial.Error() }
func (e noSerialError) Unwrap() error { return errNoSerial }

// Instructions is the canonical reading of a zone's HSYNC3 and HSYNCPARAM
// records (design rule 2): what the code acts on, and nothing else. Unknown
// and private-use keys, TTLs and signatures are not in it.
type Instructions struct {
	Serial uint32 // the owner's serial= (every reading with HSYNCPARAM has one); not in the digest
	// HasParam: the reading has an HSYNCPARAM. Without one it is HSYNC3
	// records alone: a group with no roles and no serial, the owner's intent
	// not expressed yet (the project owner, 2026-11-06). The digest writes it.
	HasParam bool
	Records  []InstrRecord // ON records, sorted by label
	Off      []string      // labels of OFF records, sorted

	// Sorted sets of Labels (P1), compared octet by octet.
	Servers, Signers, Auditors []string

	NSmgmt, ParentSync uint8 // absent reads as the default
	Suffix             string
	Pubkey, Pubcds     bool
}

// InstrRecord is one ON HSYNC3 record as the reading has it: the label and
// the upstream as written, without a trailing dot ("" for no upstream), and
// the identity as a case-folded FQDN.
type InstrRecord struct{ Label, Identity, Upstream string }

// ReadInstructions reads the instructions from a zone's apex. It returns nil
// and no error when the apex holds neither HSYNC3 nor HSYNCPARAM, the records
// with no parameters (HasParam false, no serial, no role) for HSYNC3 without
// HSYNCPARAM, and an owner error when it holds two HSYNCPARAM records, two
// HSYNC3 records with one label (in any state), two ON records with one
// identity, or HSYNCPARAM without serial=.
func ReadInstructions(apex *tdns.OwnerData) (*Instructions, error) {
	if apex == nil || apex.RRtypes == nil {
		return nil, nil
	}
	h3s := apex.RRtypes.GetOnlyRRSet(core.TypeHSYNC3).RRs
	hps := apex.RRtypes.GetOnlyRRSet(core.TypeHSYNCPARAM).RRs
	if len(h3s) == 0 && len(hps) == 0 {
		return nil, nil
	}
	if len(hps) > 1 {
		return nil, errTwoHsyncparams
	}

	// Empty lists are nil, with HSYNCPARAM and without, as sortedUnique
	// leaves them.
	in := &Instructions{
		NSmgmt:     core.HsyncNSmgmtOWNER,
		ParentSync: core.HsyncParentSyncOwner,
	}
	seen := make(map[string]bool, len(h3s))
	for _, rr := range h3s {
		prr, ok := rr.(*dns.PrivateRR)
		if !ok {
			return nil, fmt.Errorf("HSYNC3 record of type %T", rr)
		}
		h3, ok := prr.Data.(*core.HSYNC3)
		if !ok {
			return nil, fmt.Errorf("HSYNC3 record with data of type %T", prr.Data)
		}
		// tdns refuses a label with a trailing dot (tdns#929); a record built
		// by a test that bypasses the parser may still carry one.
		label := strings.TrimSuffix(h3.Label, ".")
		if seen[label] {
			return nil, fmt.Errorf("%w %s", errDuplicateLabel, label)
		}
		seen[label] = true
		// Only OFF is no member (design 7); any other state reads as ON, as
		// zoneParticipants has it.
		if h3.State == core.HsyncStateOFF {
			in.Off = append(in.Off, label)
			continue
		}
		in.Records = append(in.Records, InstrRecord{
			Label:    label,
			Identity: core.CanonicalizeName(dns.Fqdn(h3.Identity)),
			// tdns writes "no upstream" as "."; the trim makes it "".
			Upstream: strings.TrimSuffix(h3.Upstream, "."),
		})
	}
	slices.SortFunc(in.Records, func(a, b InstrRecord) int { return strings.Compare(a.Label, b.Label) })
	slices.Sort(in.Off)
	// The converse of two records with one label: the identity names the
	// provider, and a provider has one label. An OFF record names no one.
	labelOf := make(map[string]string, len(in.Records))
	for _, r := range in.Records {
		if first, dup := labelOf[r.Identity]; dup {
			return nil, fmt.Errorf("%w: %s under %s and %s", errIdentityTwoLabels, r.Identity, first, r.Label)
		}
		labelOf[r.Identity] = r.Label
	}
	if len(hps) == 0 {
		return in, nil
	}

	prr, ok := hps[0].(*dns.PrivateRR)
	if !ok {
		return nil, fmt.Errorf("HSYNCPARAM record of type %T", hps[0])
	}
	hp, ok := prr.Data.(*core.HSYNCPARAM)
	if !ok {
		return nil, fmt.Errorf("HSYNCPARAM record with data of type %T", prr.Data)
	}
	in.HasParam = true
	in.Servers = sortedUnique(hp.GetServers())
	in.Signers = sortedUnique(hp.GetSigners())
	in.Auditors = sortedUnique(hp.GetAuditors())
	var hasSerial bool
	if in.Serial, hasSerial = hp.GetSerial(); !hasSerial {
		return nil, noSerialError{roles: givesRoles(in)}
	}
	in.NSmgmt = hp.GetNSmgmt()
	in.ParentSync = hp.GetParentSync()
	in.Suffix = hp.GetSuffix()
	in.Pubkey = hp.HasPubkey()
	in.Pubcds = hp.HasPubcds()
	return in, nil
}

// instrDigestVersion is the version of the digest's encoding. A change of the
// encoding changes every digest, so every agent of a zone must run the same
// one (no mixed versions).
const instrDigestVersion = 1

// Digest is the reading's check (design rule 2): SHA-256 over a versioned,
// length-prefixed encoding of the reading without the serial, the first 8
// octets as 16 hex digits, the form of ComputeGroupHash. Every field is
// written in a fixed order under a tag of its own, and every string and list
// with its length, so no two readings write the same bytes.
func (in *Instructions) Digest() string {
	h := sha256.New()
	h.Write([]byte{instrDigestVersion})
	writeBool(h, 'p', in.HasParam)
	h.Write([]byte{'r'})
	binary.Write(h, binary.BigEndian, uint16(len(in.Records)))
	for _, r := range in.Records {
		writeString(h, r.Label)
		writeString(h, r.Identity)
		writeString(h, r.Upstream)
	}
	for _, l := range []struct {
		tag   byte
		items []string
	}{{'o', in.Off}, {'s', in.Servers}, {'g', in.Signers}, {'a', in.Auditors}} {
		h.Write([]byte{l.tag})
		binary.Write(h, binary.BigEndian, uint16(len(l.items)))
		for _, it := range l.items {
			writeString(h, it)
		}
	}
	h.Write([]byte{'n', in.NSmgmt, 'y', in.ParentSync})
	h.Write([]byte{'x'})
	writeString(h, in.Suffix)
	writeBool(h, 'k', in.Pubkey)
	writeBool(h, 'c', in.Pubcds)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func writeString(h hash.Hash, s string) {
	binary.Write(h, binary.BigEndian, uint16(len(s)))
	h.Write([]byte(s))
}

func writeBool(h hash.Hash, tag byte, b bool) {
	v := byte(0)
	if b {
		v = 1
	}
	h.Write([]byte{tag, v})
}

// CompareSerial compares two serials by RFC 1982 arithmetic with
// SERIAL_BITS 32: -1 when a is before b, 1 when a is after b, and 0 when they
// are equal or when RFC 1982 leaves their order undefined (they are 2^31
// apart). 0 is therefore not "equal": neither is newer.
func CompareSerial(a, b uint32) int {
	switch d := b - a; {
	case d == 0, d == 1<<31:
		return 0
	case d < 1<<31:
		return -1
	default:
		return 1
	}
}

// SerialOrder is how a copy of the instructions stands to the serial held.
type SerialOrder int

const (
	SerialSame      SerialOrder = iota // the same serial and digest
	SerialNewer                        // a higher serial
	SerialOlder                        // a lower serial
	SerialConflict                     // the same serial with another digest: an edit without a raised serial
	SerialUndefined                    // RFC 1982's undefined half, read as not newer
)

var serialOrderToString = map[SerialOrder]string{
	SerialSame:      "same",
	SerialNewer:     "newer",
	SerialOlder:     "older",
	SerialConflict:  "conflict",
	SerialUndefined: "undefined",
}

func (o SerialOrder) String() string {
	if s, ok := serialOrderToString[o]; ok {
		return s
	}
	return fmt.Sprintf("SerialOrder(%d)", int(o))
}

// SerialComparison is a copy's serial against the one held, and the ON
// records that differ between the two.
type SerialComparison struct {
	Order SerialOrder
	// Added are the copy's ON records that the held serial lacks, and Removed
	// the held serial's that the copy lacks. Records are matched by label and
	// identity together: an identity changed under a label is one record
	// removed and another added (design rule 2).
	Added, Removed []InstrRecord
}

// CompareSerials compares a copy of the instructions with the serial held
// (the (serial, digest) pair of design rule 2). A nil held is nothing held,
// so any copy is newer; a nil copy is no reading and is never newer.
func CompareSerials(held, cp *Instructions) SerialComparison {
	if cp == nil {
		return SerialComparison{Order: SerialUndefined}
	}
	if held == nil {
		return SerialComparison{Order: SerialNewer, Added: slices.Clone(cp.Records)}
	}
	var c SerialComparison
	switch {
	case cp.Serial == held.Serial && cp.Digest() == held.Digest():
		c.Order = SerialSame
	case cp.Serial == held.Serial:
		c.Order = SerialConflict
	default:
		switch CompareSerial(cp.Serial, held.Serial) {
		case 1:
			c.Order = SerialNewer
		case -1:
			c.Order = SerialOlder
		default:
			c.Order = SerialUndefined
		}
	}
	c.Added = recordsNotIn(cp.Records, held.Records)
	c.Removed = recordsNotIn(held.Records, cp.Records)
	return c
}

// recordsNotIn returns the records of a that b has no record for, by label
// and identity.
func recordsNotIn(a, b []InstrRecord) []InstrRecord {
	var out []InstrRecord
	for _, r := range a {
		if !slices.ContainsFunc(b, func(o InstrRecord) bool {
			return o.Label == r.Label && core.EqualNames(o.Identity, r.Identity)
		}) {
			out = append(out, r)
		}
	}
	return out
}

// --- The one accessor (design rule 5, plan S3) ---
//
// Nothing decides from a zone's HSYNC3 or HSYNCPARAM records but through
// these: instructionsFor for the active instructions (groups, admission,
// discovery, and what is shown), rolesForZone for the sets the parts act by,
// and readingOf for a copy being analysed before it is served.

// instrStore is the store of the zones' serials that the agent's or the
// auditor's initialisation sets (instructions_store.go); nil on the combiner
// and the signer, and in a test that sets none.
var instrStore atomic.Pointer[InstructionStore]

// instructionsFor is the zone's instructions as this daemon acts on them:
// on the agent and the auditor, the store's active reading, and while the
// store knows no active serial for the zone its newest serial, for talking
// (design 3.4, S9: the zone is frozen meanwhile); on the combiner and the
// signer, what their agent handed them. A zone the store does not have is
// read from its copy. Nil for a zone with no instructions, or not loaded
// here.
func instructionsFor(zone ZoneName) *Instructions {
	return activeOr(string(zone), zoneApex(zone))
}

// activeOr is instructionsFor for a caller that holds the served apex of
// the zone already: the store's active reading, or its newest with no
// active serial known; on the combiner and the signer, what its agent
// handed it (plan S10, S11); or the reading of apex.
func activeOr(zone string, apex *tdns.OwnerData) *Instructions {
	if in := instrStore.Load().reading(dns.Fqdn(zone)); in != nil {
		return in
	}
	if in := actingHeld.Load().reading(dns.Fqdn(zone)); in != nil {
		return in
	}
	return readingOf(apex)
}

// instructionRecords are the instructions as HSYNC3 and HSYNCPARAM records
// in presentation form, as a hand-over carries them (plan S10): every ON
// record, every OFF label (whose other fields nothing reads), and the
// HSYNCPARAM record when the reading has one. ReadInstructions of these
// records gives the same digest.
func (in *Instructions) instructionRecords(zone string) []string {
	if in == nil {
		return nil
	}
	zone = dns.Fqdn(zone)
	out := in.hsync3Strings(zone)
	if !in.HasParam {
		return out
	}
	var keys []string
	for _, l := range []struct {
		key   string
		items []string
	}{{"servers", in.Servers}, {"signers", in.Signers}, {"auditors", in.Auditors}} {
		if len(l.items) > 0 {
			keys = append(keys, fmt.Sprintf("%s=%q", l.key, strings.Join(l.items, ",")))
		}
	}
	// A value that is neither owner nor agent is kept as the octet it is
	// (tdns reads any octet), in the key's generic form.
	if s, ok := map[uint8]string{core.HsyncNSmgmtOWNER: "owner", core.HsyncNSmgmtAGENT: "agent"}[in.NSmgmt]; ok {
		keys = append(keys, fmt.Sprintf("nsmgmt=%q", s))
	} else {
		keys = append(keys, fmt.Sprintf(`key3="\%03d"`, in.NSmgmt))
	}
	if s, ok := core.HsyncParentSyncToString[in.ParentSync]; ok {
		keys = append(keys, fmt.Sprintf("parentsync=%q", s))
	} else {
		keys = append(keys, fmt.Sprintf(`key4="\%03d"`, in.ParentSync))
	}
	if in.Suffix != "" {
		keys = append(keys, fmt.Sprintf("suffix=%q", in.Suffix))
	}
	if in.Pubkey {
		keys = append(keys, "pubkey")
	}
	if in.Pubcds {
		keys = append(keys, "pubcds")
	}
	keys = append(keys, fmt.Sprintf(`serial="%d"`, in.Serial))
	return append(out, fmt.Sprintf("%s IN HSYNCPARAM %s", zone, strings.Join(keys, " ")))
}

// readInstructionRecords is the reading of a zone's HSYNC3 and HSYNCPARAM
// records given in presentation form (instructionRecords). A record of
// another type, or of another owner, is an error: a hand-over names nothing
// else.
func readInstructionRecords(zone string, records []string) (*Instructions, error) {
	zone = dns.Fqdn(zone)
	apex := &tdns.OwnerData{Name: zone, RRtypes: tdns.NewRRTypeStore()}
	sets := map[uint16]*core.RRset{}
	for _, s := range records {
		rr, err := dns.NewRR(s)
		if err != nil {
			return nil, fmt.Errorf("record %q: %w", s, err)
		}
		if rr == nil {
			continue
		}
		t := rr.Header().Rrtype
		if t != core.TypeHSYNC3 && t != core.TypeHSYNCPARAM {
			return nil, fmt.Errorf("record %q is neither HSYNC3 nor HSYNCPARAM", s)
		}
		if !core.EqualNames(rr.Header().Name, zone) {
			return nil, fmt.Errorf("record %q is not at the zone's apex %s", s, zone)
		}
		if sets[t] == nil {
			sets[t] = &core.RRset{Name: zone, RRtype: t, Class: dns.ClassINET}
		}
		sets[t].RRs = append(sets[t].RRs, rr)
	}
	for t, set := range sets {
		apex.RRtypes.Set(t, *set) // mp-private: a hand-over's records read, not zone data
	}
	return ReadInstructions(apex)
}

// hsync3Strings are the instructions' HSYNC3 records as text, for display:
// each ON record with its identity and upstream ("." for none), and each OFF
// label, whose other fields nothing acts on.
func (in *Instructions) hsync3Strings(zone string) []string {
	if in == nil {
		return nil
	}
	var out []string
	for _, r := range in.Records {
		up := r.Upstream
		if up == "" {
			up = "."
		}
		out = append(out, fmt.Sprintf("%s IN HSYNC3 ON %s %s %s", dns.Fqdn(zone), r.Label, r.Identity, up))
	}
	for _, l := range in.Off {
		out = append(out, fmt.Sprintf("%s IN HSYNC3 OFF %s . .", dns.Fqdn(zone), l))
	}
	return out
}

// lastGood is each zone's last copy that read; noReading the zones whose
// copy now does not, once logged.
var lastGood, noReading sync.Map

// readingOf reads the instructions of a copy's apex. A copy that has no
// reading (an owner error) keeps the zone's last good reading, with one log
// line, rather than taking its first record (plan S3).
func readingOf(apex *tdns.OwnerData) *Instructions {
	if apex == nil {
		return nil
	}
	zone := dns.Fqdn(apex.Name)
	in, err := ReadInstructions(apex)
	if err != nil {
		if _, logged := noReading.LoadOrStore(zone, true); !logged {
			lg.Warn("the zone's copy has no reading of its instructions, keeping the last", "zone", zone, "error", err)
		}
		if prev, ok := lastGood.Load(zone); ok {
			return prev.(*Instructions)
		}
		return nil
	}
	// A copy with no HSYNCPARAM expresses no intent and is no last good
	// reading. After one that lists several providers and gives roles it is
	// the owner error the agent's store makes of it ("dropped while serial N
	// lists M providers", design 7): that reading stays, as for a copy that
	// does not read, until a copy with HSYNCPARAM or the agent's hand-over,
	// so that a part with no hand-over yet keeps its roles. After any other
	// it is the end of the zone's management: the records read as they
	// stand, and a later copy that does not read keeps nothing.
	if in != nil && !in.HasParam {
		if prev, ok := lastGood.Load(zone); ok {
			if p := prev.(*Instructions); len(p.Records) > 1 && givesRoles(p) {
				if _, logged := noReading.LoadOrStore(zone, true); !logged {
					lg.Warn("the zone's copy has no HSYNCPARAM while its last reading lists several providers with roles, keeping that", "zone", zone)
				}
				return p
			}
		}
		noReading.Delete(zone)
		lastGood.Delete(zone)
		return in
	}
	noReading.Delete(zone)
	// A copy that reads, with instructions or with none (the end of
	// multi-provider service), is the zone's last good reading: a later copy
	// that does not read keeps that, never the instructions from before.
	if in != nil {
		lastGood.Store(zone, in)
	} else {
		lastGood.Delete(zone)
	}
	return in
}

// Provider is a provider as a set names it: its HSYNC3 label and its
// identity, fixed when the step that made the set was taken (design 3.3).
// Identity is "" for a label that no ON record carries.
type Provider struct {
	Label    string `json:"label"`
	Identity string `json:"identity,omitempty"`
}

// Roles is what the parts act by for a zone: a set of providers per purpose
// (design 3.5), and the settings that change only at a step (design 3.3).
// An agent hands it to its combiner as it is (ActingHandover).
type Roles struct {
	Servers       []Provider `json:"servers,omitempty"`        // whose NS records are served
	KeySigners    []Provider `json:"key_signers,omitempty"`    // whose DNSKEYs are published, whose foreign rows are kept
	DSSigners     []Provider `json:"ds_signers,omitempty"`     // whose KSKs have a DS, whose CDS records are published
	KeyConfirmers []Provider `json:"key_confirmers,omitempty"` // whose confirmations a key's distribution expects
	Signing       []Provider `json:"signing,omitempty"`        // who signs

	Pubkey     bool  `json:"pubkey,omitempty"` // the zone's KEY and CDS at the providers' _signal names
	Pubcds     bool  `json:"pubcds,omitempty"`
	NSmgmt     uint8 `json:"nsmgmt"` // owner or agent
	ParentSync uint8 `json:"parentsync"`
	Hold       bool  `json:"hold,omitempty"` // nothing new starts (S6's freeze); false until then

	// CDSWithdrawn: every provider withdraws its CDS and CSYNC, while
	// parentsync stays the agents' until the last of a hand-over's steps to
	// the owner (plan S20). CDSTTL is their TTL as served when they went.
	CDSWithdrawn bool   `json:"cds_withdrawn,omitempty"`
	CDSTTL       uint32 `json:"cds_ttl,omitempty"`
}

// rolesFor is the sets of a serial's lists: from's during a transition, the
// active serial's at rest (both are then the active serial). A step's sets
// are not computed here: the leader's planner makes them, its stamp carries
// them, and every agent keeps them (reconcile.go, plan S12), so rolesFor
// gives step 0 at a thaw and the last step's sets.
func rolesFor(from, to *Instructions, step int) Roles {
	in := from
	if in == nil {
		in = to
	}
	r := Roles{NSmgmt: core.HsyncNSmgmtOWNER, ParentSync: core.HsyncParentSyncOwner}
	if in == nil {
		return r
	}
	signers := in.providers(in.Signers)
	r.Servers = in.providers(in.Servers)
	r.KeySigners, r.DSSigners, r.KeyConfirmers, r.Signing = signers, signers, signers, signers
	r.Pubkey, r.Pubcds = in.Pubkey, in.Pubcds
	r.NSmgmt, r.ParentSync = in.NSmgmt, in.ParentSync
	return r
}

// rolesForZone is the sets at the zone's current step, as the store keeps
// them; with no step's sets kept, rolesFor of the store's serials; for a
// zone the store does not have, the active reading's sets. A provider whose
// removal is under way is resolved as roles() resolves it.
func rolesForZone(zone ZoneName) Roles {
	name := dns.Fqdn(string(zone))
	var r Roles
	if sets, ok := instrStore.Load().stepSets(name); ok {
		r = sets
	} else if from, to, step := instrStore.Load().transition(name); to != nil {
		r = rolesFor(from, to, step)
	} else if handed, ok := actingHeld.Load().roles(name); ok {
		return handed
	} else {
		in := instructionsFor(zone)
		r = rolesFor(in, in, 0)
	}
	resolveRemovals(name, &r)
	return r
}

// resolveRemovals gives a provider the sets name with no ON record, whose
// removal is under way, the removal's stored identity (design 3.3).
func resolveRemovals(zone string, r *Roles) {
	for _, set := range [][]Provider{r.Servers, r.KeySigners, r.DSSigners, r.KeyConfirmers, r.Signing} {
		for i := range set {
			if set[i].Identity == "" {
				if rm, ok := instrStore.Load().removal(zone, set[i].Label, ""); ok {
					set[i].Identity = rm.Identity
				}
			}
		}
	}
}

// providers resolves labels through the ON records, in the order given.
func (in *Instructions) providers(labels []string) []Provider {
	out := make([]Provider, 0, len(labels))
	for _, l := range labels {
		out = append(out, Provider{Label: l, Identity: in.identityOf(l)})
	}
	return out
}

// identityOf is the identity of the ON record with the label; "" when none
// carries it. An OFF record gives no label (plan S3).
func (in *Instructions) identityOf(label string) string {
	label = strings.TrimSuffix(label, ".")
	for _, r := range in.Records {
		if r.Label == label {
			return r.Identity
		}
	}
	return ""
}

// labelOf is the label of the ON record of one of the identities, compared
// as DNS names, and whether there is one. An OFF record gives no label. One
// identity is under one label at most: under two, the copy has no reading
// (#306). Several identities can be under several labels (a combiner or a
// signer asks for every agent it serves); then a label in signers= wins,
// then one in servers=, then the first in label order: every caller that
// takes the label for a role then finds the role.
func (in *Instructions) labelOf(identities ...string) (string, bool) {
	if in == nil {
		return "", false
	}
	best, rank := "", 0
	for _, r := range in.Records {
		if !slices.ContainsFunc(identities, func(id string) bool { return core.EqualNames(dns.Fqdn(id), r.Identity) }) {
			continue
		}
		k := 1
		switch {
		case slices.Contains(in.Signers, r.Label):
			k = 3
		case slices.Contains(in.Servers, r.Label):
			k = 2
		}
		if k > rank {
			best, rank = r.Label, k
		}
	}
	return best, rank > 0
}

// has reports whether label is among the providers.
func has(set []Provider, label string) bool {
	label = strings.TrimSuffix(label, ".")
	return slices.ContainsFunc(set, func(p Provider) bool { return p.Label == label })
}

// identities are the providers' identities, those with an ON record only.
func identities(set []Provider) []string {
	var out []string
	for _, p := range set {
		if p.Identity != "" {
			out = append(out, p.Identity)
		}
	}
	return out
}

// labelsOf are the providers' labels, in the set's order.
func labelsOf(set []Provider) []string {
	var out []string
	for _, p := range set {
		out = append(out, strings.TrimSuffix(p.Label, "."))
	}
	return out
}

// setsLine is the zone's sets per purpose as this agent acts by them, for
// `agent parentsync status` (plan S13): the step's, at rest the active
// serial's lists. "" for a zone with no instructions.
func (mpzd *MPZoneData) setsLine() string {
	if mpzd == nil || mpzd.instructions() == nil {
		return ""
	}
	r := mpzd.roles()
	part := func(name string, set []Provider) string {
		if len(set) == 0 {
			return name + " none"
		}
		return name + " " + strings.Join(labelsOf(set), ",")
	}
	line := strings.Join([]string{part("servers", r.Servers), part("key signers", r.KeySigners), part("DS signers", r.DSSigners),
		part("key confirmers", r.KeyConfirmers), part("signing", r.Signing)}, "; ")
	if r.CDSWithdrawn {
		line += "; CDS and CSYNC withdrawn"
	}
	return line
}

// participantsOf is the reading's three sets, by identity (plan S15): the
// members, every ON record with a role or without; the voting members, in
// servers= or signers=; and the auditors, in auditors= and in neither of
// the others. Each is sorted and de-duplicated. A label with no ON record
// names nobody, and an OFF record is no member. A provider whose removal is
// under way is a member too, by the store (zoneParticipants).
func participantsOf(in *Instructions) (members, voting, auditors []string) {
	if in == nil {
		return nil, nil, nil
	}
	voting = sortedUnique(append(identities(in.providers(in.Servers)), identities(in.providers(in.Signers))...))
	for _, id := range sortedUnique(identities(in.providers(in.Auditors))) {
		if !slices.Contains(voting, id) {
			auditors = append(auditors, id)
		}
	}
	for _, r := range in.Records {
		members = append(members, r.Identity)
	}
	return sortedUnique(members), voting, auditors
}

// zoneParticipants is participantsOf the zone's reading in, with every
// provider whose removal is under way here among the members, under the
// removal's stored identity, whatever its record says: it stays a member,
// with no role, until its removal is done (design 3.3; plan S2, S17b).
// Until S17b no removal exists. Not to be called with the store's lock held.
func zoneParticipants(zone string, in *Instructions) (members, voting, auditors []string) {
	members, voting, auditors = participantsOf(in)
	if in == nil {
		return members, voting, auditors
	}
	if ids := instrStore.Load().removalIdentities(zone); len(ids) > 0 {
		members = sortedUnique(append(members, ids...))
	}
	return members, voting, auditors
}
