/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdnsmp

import (
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// The parent's side of a removal's waits (design 5.2 as amended 2026-11-03):
// its every server is asked, and parent-publish-delay is added to its TTLs.

const (
	parentA = "192.0.2.1:53"
	parentB = "192.0.2.2:53"
)

// parentFrom is what a look reads from these servers' answers.
func parentFrom(each ...parentSeen) parentSeen {
	var seen parentSeen
	for _, one := range each {
		seen.add(one)
	}
	return seen
}

// serverWithDS is a server's answer that holds these DS, by their tags.
func serverWithDS(server string, ns []string, ttl uint32, tags ...uint16) parentSeen {
	var dsrrs []dns.RR
	for _, tag := range tags {
		dsrrs = append(dsrrs, &dns.DS{Hdr: dns.RR_Header{Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: ttl}, KeyTag: tag, Algorithm: 15, DigestType: dns.SHA256, Digest: fmt.Sprintf("%04X", tag)})
	}
	var nsrrs []dns.RR
	for _, name := range ns {
		nsrrs = append(nsrrs, &dns.NS{Hdr: dns.RR_Header{Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 600}, Ns: name})
	}
	return serverSeen(server, nsrrs, dsrrs)
}

// zoneServesNS has the zone's own NS RRset carry ttl.
func (r *leaverRig) zoneServesNS(ttl uint32) {
	r.t.Helper()
	rr, err := dns.NewRR(fmt.Sprintf("%s %d IN NS ns1.a.example.", r.zone, ttl))
	if err != nil {
		r.t.Fatal(err)
	}
	mpzd, _ := Zones.Get(r.zone)
	mpzd.ZoneStore = tdns.MapZone
	owner := tdns.OwnerData{Name: r.zone, RRtypes: tdns.NewRRTypeStore()}
	owner.RRtypes.Set(dns.TypeNS, core.RRset{Name: r.zone, RRtype: dns.TypeNS, RRs: []dns.RR{rr}})
	mpzd.Data.Set(r.zone, owner)
	mpzd.InstallInitialSnapshot()
	if _, got := zoneNSOf(r.zone); got != ttl {
		r.t.Fatalf("the zone's NS TTL reads %d, want %d", got, ttl)
	}
}

// providersDelay has the providers' propagation delay be d.
func (r *leaverRig) providersDelay(d time.Duration) {
	r.t.Helper()
	if r.conf.InternalMp.AgentRegistry == nil {
		r.conf.InternalMp.AgentRegistry = &AgentRegistry{}
	}
	ar := r.conf.InternalMp.AgentRegistry
	if ar.GossipStateTable == nil {
		ar.GossipStateTable = NewGossipStateTable(roleA)
	}
	ar.GossipStateTable.SetPropagationDelay(d)
}

func TestParentPublishDelayHasADefaultAndRefusesANegative(t *testing.T) {
	mp := &MultiProviderConf{}
	if got := parentPublishDelayFor(mp); got != 5*time.Minute {
		t.Errorf("unset reads %s", got)
	}
	if got := parentPublishDelayFor(nil); got != 5*time.Minute {
		t.Errorf("no config reads %s", got)
	}
	mp.Transitions.ParentPublishDelay = 20
	if got := parentPublishDelayFor(mp); got != 20*time.Second {
		t.Errorf("20 reads %s", got)
	}
	if err := ValidateTransitions(mp); err != nil {
		t.Errorf("20 is refused: %v", err)
	}
	mp.Transitions.ParentPublishDelay = -1
	if err := ValidateTransitions(mp); err == nil || !strings.Contains(err.Error(), "parent-publish-delay") {
		t.Errorf("a negative: %v", err)
	}
	// one that a TTL added to would wrap negative, the wait ending at once
	// (CodeRabbit 4872521886 on #373); the largest TTL is taken
	wraps, largest := int64(9223372036), int64(math.MaxUint32)
	mp.Transitions.ParentPublishDelay = int(wraps)
	if err := ValidateTransitions(mp); err == nil || !strings.Contains(err.Error(), "parent-publish-delay") {
		t.Errorf("a delay that overflows with a TTL: %v", err)
	}
	mp.Transitions.ParentPublishDelay = int(largest)
	if err := ValidateTransitions(mp); err != nil {
		t.Errorf("the largest TTL is refused: %v", err)
	}
	if sum := time.Duration(math.MaxUint32)*time.Second + parentPublishDelayFor(mp); sum <= 0 {
		t.Errorf("the largest TTL and the largest delay wrap: %s", sum)
	}
}

// The DNSKEY TTL has no part in it: the key held here says 3600.
func TestTheDSStepWaitsItsTTLPlusTheDelay(t *testing.T) {
	logs := captureLog(t)
	r := newSweepRig(t, "dswait.remove.example.")
	r.holds(roleN, dns.TypeDNSKEY)
	r.toDSStep()
	r.newLook()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1, 2}, dsTTL: 120})
	r.next()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTTL: 120, dsTold: true})
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "step 3 (its DS), waiting for the DS TTL until ") {
		t.Errorf("the status: %q", line)
	}
	for _, term := range []string{"a removal's DS step counts its wait", "zone=dswait.remove.example.", "outcome=ds-seen ", "parent_ds_ttl=2m0s", "ttl_seen=true", "parent_publish_delay=5m0s"} {
		if !strings.Contains(logs.String(), term) {
			t.Errorf("no %s in the log", term)
		}
	}
	r.aged(6 * time.Minute) // past the DS TTL, within its sum with the delay
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Fatalf("its DNSKEY went before the DS TTL and the delay: %v", r.withdrawals)
	}
	r.aged(2 * time.Minute)
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY did not go after them: %v, steps %v", r.withdrawals, r.taken())
	}
}

func TestTheDSStepTakesTheConfiguredDelay(t *testing.T) {
	r := newSweepRig(t, "dsset.remove.example.")
	r.conf.MpConfig().Transitions.ParentPublishDelay = 20
	r.toDSStep()
	r.newLook()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1, 2}, dsTTL: 120})
	r.next()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTTL: 120})
	r.next()
	r.aged(2 * time.Minute)
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Fatalf("its DNSKEY went within the delay: %v", r.withdrawals)
	}
	r.aged(time.Minute)
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY did not go after 20 s: %v, steps %v", r.withdrawals, r.taken())
	}
}

// Its DS seen, with no TTL to read.
func TestADSTTLNeverSeenIsAnHourAndTheDelay(t *testing.T) {
	logs := captureLog(t)
	r := newSweepRig(t, "dsnever.remove.example.")
	r.toDSStep()
	r.newLook()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1, 2}})
	r.next()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTold: true})
	r.next()
	if !strings.Contains(logs.String(), "ttl_seen=false") {
		t.Errorf("the log does not say the TTL was never seen: %s", logs)
	}
	r.aged(62 * time.Minute)
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Fatalf("its DNSKEY went within the hour and the delay: %v", r.withdrawals)
	}
	r.aged(4 * time.Minute)
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY did not go after them: %v, steps %v", r.withdrawals, r.taken())
	}
}

// A DS served with TTL 0 has a TTL seen, 0, also once it is gone: the step waits
// the delay alone, not the hour that stands for a TTL never seen (CodeRabbit on
// #373).
func TestADSTTLOfZeroServedIsATTLSeen(t *testing.T) {
	seen, err := parentAtEveryServer([]string{parentA}, func(_ string, rrtype uint16) ([]dns.RR, error) {
		if rrtype == dns.TypeNS {
			return []dns.RR{&dns.NS{Hdr: dns.RR_Header{Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 600}, Ns: "ns1.a.example."}}, nil
		}
		return []dns.RR{&dns.DS{Hdr: dns.RR_Header{Rrtype: dns.TypeDS, Class: dns.ClassINET}, KeyTag: 2, Algorithm: 15, DigestType: dns.SHA256, Digest: "0002"}}, nil
	})
	if err != nil || seen.dsTTL != 0 || !seen.dsTTLKnown() {
		t.Fatalf("a DS served at TTL 0: TTL %d, known %v, err %v", seen.dsTTL, seen.dsTTLKnown(), err)
	}
	logs := captureLog(t)
	r := newSweepRig(t, "dszero.remove.example.")
	r.toDSStep()
	r.newLook()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{2}, dsServed: true})
	r.next()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, dsTold: true}) // no DS at all
	r.next()
	for _, term := range []string{"outcome=ds-seen ", "parent_ds_ttl=0s", "ttl_seen=true"} {
		if !strings.Contains(logs.String(), term) {
			t.Errorf("no %s in the log", term)
		}
	}
	r.aged(4 * time.Minute) // within the delay
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Fatalf("its DNSKEY went within the delay: %v", r.withdrawals)
	}
	r.aged(2 * time.Minute)
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY did not go after the TTL of 0 and the delay: %v, steps %v", r.withdrawals, r.taken())
	}
}

// The project owner's rule: this DS not in the parent's DS RRset, the step ends at
// once. Never seen here and every server telling so: no TTL, no delay, whatever
// other providers' DS the parent serves.
func TestALeaversDSNeverSeenEndsTheStepAtOnce(t *testing.T) {
	for _, c := range []struct {
		name string
		ds   []uint16
	}{
		{"no DS at all", nil},
		{"only other signers' DS", []uint16{1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			logs := captureLog(t)
			r := newSweepRig(t, "dsatonce.remove.example.")
			r.toDSStep()
			r.newLook()
			r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: c.ds, dsTTL: 120, dsTold: true})
			r.next()
			r.next()
			if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
				t.Errorf("the step did not end at once: %v, steps %v", r.withdrawals, r.taken())
			}
			for _, term := range []string{"a removal's DS step ends at once", "zone=dsatonce.remove.example.", "outcome=never-seen"} {
				if !strings.Contains(logs.String(), term) {
					t.Errorf("no %s in the log", term)
				}
			}
			if strings.Contains(logs.String(), "a removal's DS step counts its wait") {
				t.Errorf("a wait was counted: %s", logs)
			}
		})
	}
}

// A signer that serves nothing has no step before its DS step that reads the
// parent, and a parent can drop its DS as soon as its CDS goes. What the parent
// served before the withdrawal decides: seen, it waits, however fast the parent.
func TestAParentDroppingTheDSAtTheWithdrawalDoesNotMakeItNeverSeen(t *testing.T) {
	logs := captureLog(t)
	r := newLeaverRigAt(t, "dsfast.remove.example.", removalAt(t, 41, "agent", "a,b", "a,n"), removalAt(t, 42, "agent", "a,b", "a"),
		parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1, 2}, dsTTL: 120, dsTold: true})
	r.newLook()
	r.dsThere = func(seen parentSeen) bool { return !slices.Contains(seen.ds, 2) }
	withdraw := askWithdrawal
	askWithdrawal = func(conf *Config, zone string, w Withdraw) {
		withdraw(conf, zone, w)
		if w.RRtype == "CDS" {
			r.dsThere = nil
			r.served(parentSeen{ns: r.parent.ns, nsTTL: 60, ds: []uint16{1}, dsTTL: 120, dsTold: true})
		}
	}
	for range 4 {
		r.next()
	}
	if !slices.Contains(r.withdrawals, "n.role.example CDS") {
		t.Fatalf("its CDS did not go: %v, steps %v", r.withdrawals, r.taken())
	}
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY went with its DS in caches: %v, steps %v", r.withdrawals, r.taken())
	}
	if !strings.Contains(logs.String(), "outcome=ds-seen ") {
		t.Errorf("no ds-seen wait: %s", logs)
	}
}

// A look before the first that counts, no server telling the NS RRset, saw the
// leaver's DS served; the first that counts finds it gone. It was seen, so the
// step waits its TTL and the delay: it does not end at once (CodeRabbit
// 4872521826 on #373).
func TestADSSeenByALookBeforeTheFirstThatCountsIsNotNeverSeen(t *testing.T) {
	logs := captureLog(t)
	r := newLeaverRigAt(t, "dsunread.remove.example.", removalAt(t, 41, "agent", "a,b", "a,n"), removalAt(t, 42, "agent", "a,b", "a"),
		parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1}, dsTTL: 120, dsTold: true})
	r.newLook()
	r.parentErr = errors.New("no server gave an NS RRset")
	r.served(parentSeen{ds: []uint16{1, 2}, dsRRs: []*dns.DS{{KeyTag: 1}, {KeyTag: 2}}, dsTTL: 120, dsServed: true, noNS: true, each: []parentSeen{{noNS: true}}})
	if _, ok := r.conf.parentNow(r.zone); ok {
		t.Fatal("a look with no NS RRset told reads as the first that counts")
	}
	r.parentErr = nil
	r.served(parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1}, dsTTL: 120, dsTold: true})
	for range 4 {
		r.next()
	}
	if !slices.Contains(r.withdrawals, "n.role.example CDS") {
		t.Fatalf("its CDS did not go: %v, steps %v", r.withdrawals, r.taken())
	}
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") || strings.Contains(logs.String(), "outcome=never-seen") {
		t.Fatalf("its DNSKEY went at once, its DS seen before: %v, steps %v", r.withdrawals, r.taken())
	}
	if !strings.Contains(logs.String(), "outcome=ds-seen-unread ") {
		t.Errorf("no ds-seen-unread wait: %s", logs)
	}
	r.aged(2*time.Minute + parentPublishDelayDefault + time.Minute)
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY did not go after its TTL and the delay: %v, steps %v", r.withdrawals, r.taken())
	}
}

// The leaver's DS seen only by a look before the first that counts, a server
// silent in the looks that count: that DS shortens no wait. The hour stays when
// it is longer than the TTL that look saw, and that TTL is waited when it is
// longer (reviewer's point on the fix of CodeRabbit 4872521826 on #373).
func TestADSSeenOnlyBeforeTheFirstLookThatCountsShortensNoWait(t *testing.T) {
	for _, tc := range []struct {
		name string
		ttl  uint32        // the DS TTL the look before the first that counts saw
		wait time.Duration // the DS step's wait, the delay left out
		said string        // the status's
	}{
		{"short", 120, removalTTLUnknown, "for the hour, as a server of the parent has not told of its DS, until "},
		{"long", 7200, 2 * time.Hour, "for the DS TTL of 2h0m0s, as a server of the parent has not told of its DS, until "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLog(t)
			r := newLeaverRigAt(t, "dsunread"+tc.name+".remove.example.", removalAt(t, 41, "agent", "a,b", "a,n"), removalAt(t, 42, "agent", "a,b", "a"),
				parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1}, dsTTL: 120})
			r.newLook()
			r.parentErr = errors.New("no server gave an NS RRset")
			r.served(parentSeen{ds: []uint16{1, 2}, dsRRs: []*dns.DS{{KeyTag: 1}, {KeyTag: 2}}, dsTTL: tc.ttl, dsServed: true, noNS: true, each: []parentSeen{{noNS: true}}})
			if _, ok := r.conf.parentNow(r.zone); ok {
				t.Fatal("a look with no NS RRset told reads as the first that counts")
			}
			r.parentErr = nil
			r.served(parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1}, dsTTL: 120}) // a server has not told
			for range 4 {
				r.next()
			}
			if !slices.Contains(r.withdrawals, "n.role.example CDS") {
				t.Fatalf("its CDS did not go: %v, steps %v", r.withdrawals, r.taken())
			}
			if want := "parent_ds_ttl=" + tc.wait.String(); !strings.Contains(logs.String(), "outcome=server-silent") || !strings.Contains(logs.String(), want) {
				t.Errorf("no server-silent wait with %s: %s", want, logs)
			}
			if line := r.conf.thawLine(r.zone); !strings.Contains(line, tc.said) {
				t.Errorf("the status: %q", line)
			}
			r.aged(tc.wait + parentPublishDelayDefault - time.Minute)
			r.next()
			if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
				t.Fatalf("its DNSKEY went before %s and the delay: %v, steps %v", tc.wait, r.withdrawals, r.taken())
			}
			r.aged(2 * time.Minute)
			r.next()
			if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
				t.Errorf("its DNSKEY did not go after %s and the delay: %v, steps %v", tc.wait, r.withdrawals, r.taken())
			}
		})
	}
}

// An NS TTL a look before the first that counts saw, lowered at that first look,
// is held for from it as the DS TTL is: such a look told the NS RRset, though
// none of the DS (CodeRabbit 4929864371 on #373).
func TestAnNSTTLSeenBeforeTheFirstLookThatCountsIsHeldWhenItLowers(t *testing.T) {
	r := newLeaverRig(t, "nsheldunread.remove.example.", "agent")
	r.zoneServesNS(60)
	r.next()
	r.next()
	r.newLook()
	// every server tells the NS RRset at a TTL of 600, none its DS
	told := parentSeen{ns: r.parent.ns, nsTTL: 600, nsServer: parentA, noDS: true}
	told.each = []parentSeen{told}
	r.parentErr = errors.New(parentA + ": its DS RRset is Bogus")
	r.served(told)
	r.next()
	if _, ok := r.conf.parentNow(r.zone); ok {
		t.Fatal("a look that told no DS reads as the first that counts")
	}
	r.parentErr = nil
	r.served(parentSeen{ns: []string{"ns1.a.example.", "ns1.b.example."}, nsTTL: 60, nsServer: parentA})
	r.next()
	r.aged(7 * time.Minute) // past the lower TTL and the delay, within the longer's
	r.next()
	if len(r.taken()) != 2 {
		t.Fatalf("went on while a resolver can hold the NS from the longer TTL: %v", r.taken())
	}
	r.aged(9 * time.Minute) // past the longer TTL and the delay
	r.next()
	if !slices.Equal(r.taken(), []string{"names", "ns", "confirmers"}) {
		t.Errorf("after them: %v", r.taken())
	}
}

// A DS TTL a look before the first that counts saw, lowered at that first look,
// is held for from it as any lowered TTL, whose DS it was aside; and with the
// leaver's DS seen only by such a look, no wait is shorter than the DS TTL served
// since. None ends earlier than when that DS was read into the first look that
// counts (follow-up of CodeRabbit 4872521826 on #373).
func TestADSTTLSeenBeforeTheFirstLookThatCountsIsHeldWhenItLowers(t *testing.T) {
	kept := func(r *leaverRig, ttl uint32, tags ...uint16) {
		r.t.Helper()
		var dsrrs []*dns.DS
		for _, tag := range tags {
			dsrrs = append(dsrrs, &dns.DS{KeyTag: tag})
		}
		r.parentErr = errors.New("no server gave an NS RRset")
		r.served(parentSeen{ds: tags, dsRRs: dsrrs, dsTTL: ttl, dsServed: true, noNS: true, each: []parentSeen{{noNS: true}}})
		r.next()
		if _, ok := r.conf.parentNow(r.zone); ok {
			r.t.Fatal("a look with no NS RRset told reads as the first that counts")
		}
		r.parentErr = nil
	}
	// gone has the DNSKEY gone after wait, the delay included, and not before;
	// the wait counts from now
	gone := func(r *leaverRig, wait time.Duration) {
		r.t.Helper()
		r.aged(wait - 2*time.Minute)
		r.next()
		if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
			r.t.Fatalf("its DNSKEY went before %s: %v, steps %v", wait, r.withdrawals, r.taken())
		}
		r.aged(4 * time.Minute)
		r.next()
		if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
			r.t.Errorf("its DNSKEY did not go after %s: %v, steps %v", wait, r.withdrawals, r.taken())
		}
	}

	t.Run("keys unknown", func(t *testing.T) {
		r := newSweepRig(t, "dsheldkeys.remove.example.")
		r.toDSStep()
		r.newLook()
		r.keysUnknown = true
		kept(r.leaverRig, 7200, 1, 2)
		r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTTL: 120, dsTold: true})
		r.next()
		gone(r.leaverRig, 2*time.Hour+parentPublishDelayDefault)
	})

	t.Run("word before any read", func(t *testing.T) {
		logs := captureLog(t)
		r := newLeaverRigAt(t, "dsheldword.remove.example.", removalAt(t, 41, "agent", "a,b", "a,n"), removalAt(t, 42, "agent", "a,b", "a"),
			parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1, 2}, dsTTL: 120, dsTold: true})
		r.newLook()
		for range 3 {
			kept(r, 7200, 1, 2)
		}
		if _, err := r.conf.goOnPastParent(r.zone); err != nil {
			t.Fatal(err)
		}
		r.parentErr = errors.New("no server gave an NS RRset")
		r.next()
		if !slices.Contains(r.withdrawals, "n.role.example CDS") {
			t.Fatalf("the step was not taken at the word: %v, steps %v", r.withdrawals, r.taken())
		}
		r.next()
		if !strings.Contains(logs.String(), "outcome=server-silent") {
			t.Fatalf("no wait counting before any read: %s", logs)
		}
		r.aged(90 * time.Minute) // error looks only, the leaver's DS kept at 7200
		r.next()
		r.parentErr = nil
		r.served(parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1}, dsTTL: 120, dsTold: true})
		r.next()
		if !strings.Contains(logs.String(), "outcome=unread-before") {
			t.Errorf("no unread-before wait: %s", logs)
		}
		gone(r, 2*time.Hour+parentPublishDelayDefault)
	})

	t.Run("only others' DS kept", func(t *testing.T) {
		r := newSweepRig(t, "dsheldothers.remove.example.")
		r.toDSStep()
		r.newLook()
		kept(r.leaverRig, 7200, 1)
		r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1, 2}, dsTTL: 120, dsTold: true})
		r.next()
		r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTTL: 120, dsTold: true})
		r.next()
		gone(r.leaverRig, 2*time.Hour+parentPublishDelayDefault)
	})

	t.Run("a longer TTL served since", func(t *testing.T) {
		logs := captureLog(t)
		r := newSweepRig(t, "dsheldsince.remove.example.")
		r.toDSStep()
		r.newLook()
		kept(r.leaverRig, 120, 1, 2)
		r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTTL: 7200}) // a server has not told
		r.next()
		if !strings.Contains(logs.String(), "outcome=server-silent") || !strings.Contains(logs.String(), "parent_ds_ttl=2h0m0s") {
			t.Errorf("no server-silent wait of the TTL served since: %s", logs)
		}
		gone(r.leaverRig, 2*time.Hour+parentPublishDelayDefault)
	})
}

// With the parent not read, its CDS stays, and the leader's operator's word goes
// on past that. The word says its TTLs are counted from the leader's first
// reading of the step's wait once the step and the withdrawal are confirmed, not
// from now: the step's wait starts there (CodeRabbit 4872521870 and 4883293436
// on #373). A word at the DS step's own watch counts them from now.
func TestTheDSStepWaitsForALookBeforeItsWithdrawal(t *testing.T) {
	r := newLeaverRigAt(t, "dslook.remove.example.", removalAt(t, 41, "agent", "a,b", "a,n"), removalAt(t, 42, "agent", "a,b", "a"),
		parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1, 2}, dsTTL: 120, dsTold: true})
	r.newLook()
	r.parentErr = errors.New("no answer")
	for range 3 {
		r.next()
		r.served(r.parent)
	}
	if len(r.withdrawals) != 0 {
		t.Fatalf("its CDS went with the parent not read: %v, steps %v", r.withdrawals, r.taken())
	}
	msg, err := r.conf.goOnPastParent(r.zone)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "counted from the leader's first reading of its wait once the step and its CDS withdrawal are confirmed") || strings.Contains(msg, "from now") {
		t.Errorf("the word at the look: %q", msg)
	}
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example CDS") {
		t.Errorf("the word did not go on past it: %v, steps %v", r.withdrawals, r.taken())
	}

	r = newLeaverRigAt(t, "dslookwatch.remove.example.", removalAt(t, 41, "agent", "a,b", "a,n"), removalAt(t, 42, "agent", "a,b", "a"),
		parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1, 2}, dsTTL: 120, dsTold: true})
	r.dsThere = func(seen parentSeen) bool { return !slices.Contains(seen.ds, 2) }
	for range 4 {
		r.next()
	}
	if !slices.Contains(r.withdrawals, "n.role.example CDS") {
		t.Fatalf("its CDS did not go: %v, steps %v", r.withdrawals, r.taken())
	}
	msg, err = r.conf.goOnPastParent(r.zone)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "its TTLs are counted from now") {
		t.Errorf("the word at the DS step's watch: %q", msg)
	}
}

// One RRset that no server tells comes back with the look's error, and with what
// the other told, and neither reads as every server having told of the DS.
func TestALookWithOneRRsetUntoldKeepsTheOther(t *testing.T) {
	failed := errors.New("no answer")
	nsRR := &dns.NS{Hdr: dns.RR_Header{Ttl: 300}, Ns: "ns1.n.example."}
	dsRR := &dns.DS{Hdr: dns.RR_Header{Ttl: 120}, KeyTag: 2}

	seen, err := parentAtEveryServer([]string{"s1", "s2"}, func(_ string, rrtype uint16) ([]dns.RR, error) {
		if rrtype == dns.TypeDS {
			return nil, failed
		}
		return []dns.RR{nsRR}, nil
	})
	if !errors.Is(err, failed) || !slices.Contains(seen.ns, "ns1.n.example.") || !seen.noDS || seen.noNS || seen.dsTold {
		t.Errorf("no server told the DS: err %v, %+v", err, seen)
	}

	seen, err = parentAtEveryServer([]string{"s1", "s2"}, func(_ string, rrtype uint16) ([]dns.RR, error) {
		if rrtype == dns.TypeNS {
			return nil, failed
		}
		return []dns.RR{dsRR}, nil
	})
	if !errors.Is(err, failed) || !slices.Contains(seen.ds, 2) || !seen.noNS || seen.noDS || seen.dsTold {
		t.Errorf("no server told the NS: err %v, %+v", err, seen)
	}
}

// The leaver's NS back at the parent, in a look no server tells the DS in, takes
// the NS step's watch back: the wait does not run out on what an older look read.
func TestAnNSBackInALookWithoutTheDSTakesTheWatchBack(t *testing.T) {
	r := newLeaverRig(t, "nsback.remove.example.", "agent")
	named := r.parent.ns
	r.next()
	r.next()
	r.served(parentSeen{ns: []string{"ns1.a.example.", "ns1.b.example."}, nsTTL: 600, ds: r.parent.ds, dsTTL: 900})
	r.next()
	r.parentErr = errors.New("no answer")
	r.served(parentSeen{ns: named, nsTTL: 600, noDS: true, each: []parentSeen{{noDS: true}}})
	r.next()
	r.aged(2 * time.Hour)
	r.next()
	r.next()
	if !slices.Equal(r.taken(), []string{"names", "ns"}) {
		t.Errorf("the step went on with its NS named: steps %v", r.taken())
	}
}

// The leaver's DS back at the parent, in a look no server tells the NS in, takes
// the DS step's watch back.
func TestADSBackInALookWithoutTheNSTakesTheWatchBack(t *testing.T) {
	r := newSweepRig(t, "dsback.remove.example.")
	r.toDSStep()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTTL: 120, dsTold: true})
	r.next()
	r.parentErr = errors.New("no answer")
	named := r.parent.ns
	r.served(parentSeen{ds: []uint16{1, 2}, dsTTL: 120, noNS: true, each: []parentSeen{{noNS: true}}})
	r.next()
	if seen, _ := r.conf.parentNow(r.zone); !slices.Equal(seen.ns, named) || seen.nsTTL != 600 {
		t.Errorf("the NS not told, from %v: %+v", named, seen)
	}
	r.aged(3 * time.Hour)
	r.next()
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY went with its DS at the parent: %v, steps %v", r.withdrawals, r.taken())
	}
}

// A look past the NS TTL that no server told the NS in does not end the NS wait:
// the names it keeps are an older look's, and the parent may name the leaver
// again. A look that tells the NS ends it, the DS untold (CodeRabbit 4883293427
// on #373).
func TestOnlyALookThatToldTheNSEndsTheNSWait(t *testing.T) {
	r := newLeaverRig(t, "nsuntoldend.remove.example.", "agent")
	r.next()
	r.next()
	gone := []string{"ns1.a.example.", "ns1.b.example."}
	r.served(parentSeen{ns: gone, nsTTL: 600, ds: r.parent.ds, dsTTL: 900})
	r.next() // the wait counts from here
	r.aged(2 * time.Hour)
	r.parentErr = errors.New("no answer")
	r.served(parentSeen{ds: []uint16{1, 2}, dsTTL: 900, noNS: true, each: []parentSeen{{noNS: true}}})
	r.next()
	if !slices.Equal(r.taken(), []string{"names", "ns"}) {
		t.Fatalf("a look that told no NS ended the NS wait: %v", r.taken())
	}
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until a look at the parent after the NS TTL") {
		t.Errorf("the status: %q", line)
	}
	r.served(parentSeen{ns: gone, nsTTL: 600, noDS: true, each: []parentSeen{{noDS: true}}})
	r.next()
	if !slices.Equal(r.taken(), []string{"names", "ns", "confirmers"}) {
		t.Errorf("a look that told the NS gone, the DS untold: %v", r.taken())
	}
}

// So too the DS wait: a look past the DS TTL that no server told the DS in does
// not withdraw the leaver's DNSKEY; a look that tells the DS does, the NS untold
// (CodeRabbit 4883293427 on #373).
func TestOnlyALookThatToldTheDSEndsTheDSWait(t *testing.T) {
	r := newLeaverRig(t, "dsuntoldend.remove.example.", "agent")
	r.toDSStep()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTTL: 900})
	r.next() // the wait counts from here
	r.aged(3 * time.Hour)
	r.parentErr = errors.New("no answer")
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, noDS: true, each: []parentSeen{{noDS: true}}})
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Fatalf("its DNSKEY went at a look that told no DS: %v", r.withdrawals)
	}
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until a look at the parent after the DS TTL") {
		t.Errorf("the status: %q", line)
	}
	r.served(parentSeen{ds: []uint16{1}, dsTTL: 900, noNS: true, each: []parentSeen{{noNS: true}}})
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY did not go at a look that told its DS gone, the NS untold: %v, steps %v", r.withdrawals, r.taken())
	}
}

// What no server told stays as the last look that told it: a DS not told is not a
// DS gone, and the look moves on only what it told.
func TestAnRRsetNoServerToldStaysAsLastTold(t *testing.T) {
	r := newSweepRig(t, "dsuntold.remove.example.")
	r.toDSStep()
	before, _ := r.conf.parentNow(r.zone)
	r.parentErr = errors.New("no answer")
	r.served(parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 300, nsServer: "s1", noDS: true, each: []parentSeen{{noDS: true}}})
	r.next()
	seen, _ := r.conf.parentNow(r.zone)
	if !slices.Equal(seen.ns, []string{"ns1.a.example."}) || seen.nsTTL != 300 || seen.nsServer != "s1" {
		t.Errorf("the NS told did not move on: %+v", seen)
	}
	if !slices.Equal(seen.ds, before.ds) || len(seen.dsRRs) != len(before.dsRRs) || seen.dsTTL != before.dsTTL || seen.dsTold {
		t.Errorf("the DS not told, from %+v: %+v", before, seen)
	}
	r.aged(3 * time.Hour)
	r.next()
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("a DS not told read as gone: %v, steps %v", r.withdrawals, r.taken())
	}
}

// A look that told nothing leaves the last standing: it is not an RRset gone.
func TestALookThatToldNothingLeavesTheLastStanding(t *testing.T) {
	r := newSweepRig(t, "dsnothing.remove.example.")
	r.toDSStep()
	before, _ := r.conf.parentNow(r.zone)
	r.parentErr = errors.New("no answer")
	r.served(parentSeen{})
	r.next()
	seen, _ := r.conf.parentNow(r.zone)
	if !slices.Equal(seen.ns, before.ns) || !slices.Equal(seen.ds, before.ds) || !seen.at.Equal(before.at) {
		t.Errorf("from %+v: %+v", before, seen)
	}
}

// With no look before it that told both, a look that tells one finds nothing out:
// an empty DS would read as none.
func TestAFirstLookWithOneRRsetUntoldIsNoLook(t *testing.T) {
	r := newSweepRig(t, "dsfirst.remove.example.")
	r.newLook()
	r.parentErr = errors.New("no answer")
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, noDS: true, each: []parentSeen{{noDS: true}}})
	if _, ok := r.conf.parentNow(r.zone); ok {
		t.Error("a first look with no DS told reads as known")
	}
}

// A DS that is neither its nor in the step's set has no say.
func TestAnotherDSOutsideTheSetDoesNotHoldTheStep(t *testing.T) {
	r := newSweepRig(t, "dsstray.remove.example.")
	r.toDSStep()
	r.newLook()
	r.dsThere = func(parentSeen) bool { return false } // dsLeft would hold it
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{7}, dsTTL: 120, dsTold: true})
	r.next()
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("a DS not its held the step: %v, steps %v", r.withdrawals, r.taken())
	}
}

// Seen, then gone: the DS TTL and the delay, even with every server telling it has
// gone and a server silent later.
func TestALeaversDSSeenAndGoneWaitsItsTTLAndTheDelay(t *testing.T) {
	r := newSweepRig(t, "dsseen.remove.example.")
	r.toDSStep()
	r.newLook()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1, 2}, dsTTL: 120})
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent no longer serves its DS") {
		t.Errorf("the status while it is served: %q", line)
	}
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, dsTold: true})
	r.next()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600})
	r.aged(6 * time.Minute) // past the delay, within its sum with the DS TTL
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Fatalf("its DNSKEY went before the DS TTL and the delay: %v", r.withdrawals)
	}
	r.aged(2 * time.Minute)
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY did not go after them: %v, steps %v", r.withdrawals, r.taken())
	}
}

// A server that has not told: the hour stays and the log says why, until every
// server tells.
func TestASilentServerKeepsTheHour(t *testing.T) {
	logs := captureLog(t)
	r := newSweepRig(t, "dssilent.remove.example.")
	r.toDSStep()
	r.newLook()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTTL: 120})
	r.next()
	for _, term := range []string{"a removal's DS step counts its wait", "outcome=server-silent", "parent_ds_ttl=1h0m0s", "ttl_seen=false", "parent_publish_delay=5m0s"} {
		if !strings.Contains(logs.String(), term) {
			t.Errorf("no %s in the log", term)
		}
	}
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "waiting for the hour, as a server of the parent has not told of its DS, until ") {
		t.Errorf("the status: %q", line)
	}
	r.aged(62 * time.Minute)
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Fatalf("its DNSKEY went within the hour and the delay: %v", r.withdrawals)
	}
	r.aged(4 * time.Minute)
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY did not go after them: %v, steps %v", r.withdrawals, r.taken())
	}

	r = newSweepRig(t, "dstells.remove.example.")
	r.toDSStep()
	r.newLook()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTTL: 120})
	r.next()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTTL: 120, dsTold: true})
	r.next()
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("every server telling did not end it: %v, steps %v", r.withdrawals, r.taken())
	}
}

// None of its KSKs held: which DS is its cannot be told. The hour stays, every
// server telling or not, and the watch goes by dsLeft.
func TestALeaverWithItsKeysUnknownKeepsTheHour(t *testing.T) {
	logs := captureLog(t)
	r := newSweepRig(t, "dskeys.remove.example.")
	r.toDSStep()
	r.newLook()
	r.keysUnknown = true
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1, 2}, dsTTL: 120, dsTold: true})
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent no longer serves its DS") {
		t.Errorf("the status while dsLeft holds: %q", line)
	}
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTTL: 120, dsTold: true})
	r.next()
	for _, term := range []string{"a removal's DS step counts its wait", "outcome=keys-unknown", "parent_ds_ttl=1h0m0s", "ttl_seen=false"} {
		if !strings.Contains(logs.String(), term) {
			t.Errorf("no %s in the log", term)
		}
	}
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "waiting for the hour, as this agent does not hold its KSKs, until ") {
		t.Errorf("the status: %q", line)
	}
	r.aged(62 * time.Minute)
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Fatalf("its DNSKEY went within the hour and the delay: %v", r.withdrawals)
	}
	r.aged(4 * time.Minute)
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY did not go after them: %v, steps %v", r.withdrawals, r.taken())
	}
}

// The leader's operator's word with no look that found anything: the hour stays.
func TestTheWordWithNoLookKeepsTheHour(t *testing.T) {
	logs := captureLog(t)
	r := newSweepRig(t, "dsword.remove.example.")
	r.toDSStep()
	r.newLook()
	r.parentErr = errors.New("no answer")
	r.next()
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatal(err)
	}
	r.next()
	if !strings.Contains(logs.String(), "outcome=server-silent") {
		t.Errorf("the log: %s", logs)
	}
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY went at the word: %v", r.withdrawals)
	}
}

// The word given at the DS step's look, before the step is taken: its hour counts
// from its wait's first read past its CDS withdrawal, not from the word, whether
// that withdrawal is confirmed at once or late.
func TestTheWordAtTheLookKeepsTheHour(t *testing.T) {
	for _, c := range []struct {
		name      string
		confirmed bool
	}{{"at once", true}, {"late", false}} {
		t.Run(c.name, func(t *testing.T) {
			logs := captureLog(t)
			r := newLeaverRigAt(t, "lookword.remove.example.", removalAt(t, 41, "agent", "a,b", "a,n"), removalAt(t, 42, "agent", "a,b", "a"),
				parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1, 2}, dsTTL: 120, dsTold: true})
			r.newLook()
			r.parentErr = errors.New("no answer")
			for range 3 {
				r.next()
				r.served(r.parent)
			}
			r.confirmed = c.confirmed
			if _, err := r.conf.goOnPastParent(r.zone); err != nil {
				t.Fatal(err)
			}
			if c.confirmed {
				r.aged(2 * time.Hour) // a voting member slow to hold the step
				r.next()
			} else {
				r.next()
				r.next()
				r.aged(2 * time.Hour)
				r.confirmWithdrawal(roleN, "CDS")
			}
			for range 4 {
				r.next()
			}
			if !slices.Contains(r.withdrawals, "n.role.example CDS") || slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
				t.Errorf("its DNSKEY went within the hour: %v, steps %v", r.withdrawals, r.taken())
			}
			if !strings.Contains(logs.String(), "outcome=server-silent") {
				t.Errorf("no server-silent wait: %s", logs)
			}
		})
	}
}

// The word given at the DS step's look, the parent not read, and a parent that
// drops the leaver's DS with its CDS and then answers at every server: what it
// served before the CDS went was never read, so the hour stays. A look that read
// the parent before the CDS went keeps the step's end at once
// (TestALeaversDSNeverSeenEndsTheStepAtOnce; CodeRabbit on #373).
func TestTheWordAtTheLookWithTheParentReadOnlyAfterKeepsTheHour(t *testing.T) {
	logs := captureLog(t)
	r := newLeaverRigAt(t, "lookread.remove.example.", removalAt(t, 41, "agent", "a,b", "a,n"), removalAt(t, 42, "agent", "a,b", "a"),
		parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1, 2}, dsTTL: 120, dsTold: true})
	r.newLook()
	r.parentErr = errors.New("no answer")
	for range 3 {
		r.next()
		r.served(r.parent)
	}
	r.confirmed = true
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatal(err)
	}
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example CDS") {
		t.Fatalf("the step was not taken at the word: %v, steps %v", r.withdrawals, r.taken())
	}
	r.parentErr = nil
	r.served(parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1}, dsTTL: 120, dsTold: true})
	for range 3 {
		r.next()
	}
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") || strings.Contains(logs.String(), "outcome=never-seen") {
		t.Fatalf("its DNSKEY went at once, the parent read only after its CDS went: %v", r.withdrawals)
	}
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "for the hour, as the parent was not read before its CDS went, until ") {
		t.Errorf("the status: %q", line)
	}
	r.aged(66 * time.Minute)
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY did not go after the hour and the delay: %v, steps %v", r.withdrawals, r.taken())
	}
}

// The word given at the DS step's look starts no wait: the leader's turn can take
// the step by the word, and forget its wait, before the word's own call is done,
// and a wait the word started then would count from before the CDS withdrawal
// (CodeRabbit 4932085313 on #373).
func TestTheWordAtTheLookStartsNoWait(t *testing.T) {
	r := newLeaverRigAt(t, "lookwordwait.remove.example.", removalAt(t, 41, "agent", "a,b", "a,n"), removalAt(t, 42, "agent", "a,b", "a"),
		parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1, 2}, dsTTL: 120, dsTold: true})
	r.newLook()
	r.parentErr = errors.New("no answer")
	for range 3 {
		r.next()
		r.served(r.parent)
	}
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatal(err)
	}
	rb := &r.conf.InternalMp.reconciles
	rb.mu.Lock()
	since, started := rb.zone(canonicalName(r.zone)).since[waitOf(removalKey("n", "ds"), sd(r.v))]
	rb.mu.Unlock()
	if started {
		t.Errorf("the word at the look started the DS step's wait at %s", since)
	}
}

// A status read runs the DS step's look as the turn does. One that ran it before
// the leader took the step by the word, the parent not read, and ends after the
// first read past the CDS withdrawal, does not change how the step's look passed:
// the hour stays (CodeRabbit 4883293431 on #373).
func TestAStatusReadOfTheDSStepsLookChangesNothing(t *testing.T) {
	logs := captureLog(t)
	r := newLeaverRigAt(t, "lookstatus.remove.example.", removalAt(t, 41, "agent", "a,b", "a,n"), removalAt(t, 42, "agent", "a,b", "a"),
		parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1, 2}, dsTTL: 120, dsTold: true})
	r.newLook()
	r.parentErr = errors.New("no answer")
	for range 3 {
		r.next()
		r.served(r.parent)
	}
	r.confirmed = true
	if _, err := r.conf.goOnPastParent(r.zone); err != nil {
		t.Fatal(err)
	}
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example CDS") {
		t.Fatalf("the step was not taken at the word: %v, steps %v", r.withdrawals, r.taken())
	}
	r.parentErr = nil
	r.served(parentSeen{ns: []string{"ns1.a.example."}, nsTTL: 60, ds: []uint16{1}, dsTTL: 120, dsTold: true})
	if _, ok := r.conf.parentNow(r.zone); !ok {
		t.Fatal("the parent is not read")
	}
	// the status read ends: the plan it read had the DS step next
	if w := r.conf.removalDSLook(r.zone, removalKey("n", "ds"), sd(r.v)); w != "" {
		t.Fatalf("the look, the parent read: %q", w)
	}
	for range 3 {
		r.next()
	}
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") || strings.Contains(logs.String(), "outcome=never-seen") {
		t.Fatalf("its DNSKEY went at once by a status read's look: %v", r.withdrawals)
	}
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "for the hour, as the parent was not read before its CDS went, until ") {
		t.Errorf("the status: %q", line)
	}
}

// leaverDS on real keys, by the same matching as dsLeft, of a provider's that told
// them and of this agent's own signer's.
func TestLeaverDSMatchesAsDSLeftDoes(t *testing.T) {
	yes := true
	r := newComputedDSRig(t, "leaverds.ds.example.", []string{"us", "p2"})
	z := r.mpzd.ZoneName
	item := invItem(t, z, 257, KeyStateActive, &yes)
	zsk := invItem(t, z, 256, KeyStateActive, &yes)
	foreign := invItem(t, z, 257, DnskeyStateForeign, nil)
	r.owner.SetInventory(z, &KeyInventorySnapshot{Zone: z, Inventory: []KeyInventoryItem{item, zsk, foreign}})
	rr, err := dns.NewRR(item.KeyRR)
	if err != nil {
		t.Fatal(err)
	}
	own := rr.(*dns.DNSKEY)
	told, toldZSK, stays := testDnskey(t, z, 257), testDnskey(t, z, 256), testDnskey(t, z, 257)
	const leaver = "agent.p2.example."
	r.distribution(t, AgentId(leaver), word{key: told, state: KeyStateActive, ds: &yes}, word{key: toldZSK, state: KeyStateActive, ds: &yes})
	ourID := ourHsyncIdentities(r.conf.MpConfig())[0]

	for _, c := range []struct {
		name string
		id   string
		key  *dns.DNSKEY
	}{
		{"a provider's", leaver, told},
		{"this agent's own", ourID, own},
	} {
		t.Run(c.name, func(t *testing.T) {
			theirs, held := leaverDS(r.conf, z, c.id)
			if !held {
				t.Fatal("its KSKs are held")
			}
			sha384 := c.key.ToDS(dns.SHA384)
			collides := *sha384
			collides.Digest = strings.Repeat("0", len(sha384.Digest))
			sha256 := c.key.ToDS(dns.SHA256)
			collides256 := *sha256
			collides256.Digest = strings.Repeat("0", len(sha256.Digest))
			noneComputed := *sha384
			noneComputed.DigestType = 99
			otherAlgorithm := noneComputed
			otherAlgorithm.Algorithm++
			for _, d := range []struct {
				name string
				ds   *dns.DS
				want bool
			}{
				{"SHA-256 of its key", sha256, true},
				{"SHA-384 of its key", sha384, true},
				{"SHA-1 of its key", c.key.ToDS(dns.SHA1), true},
				{"another key's SHA-256, tag and algorithm shared", &collides256, false},
				{"another key's SHA-384, tag and algorithm shared", &collides, false},
				{"a digest type none is computed for", &noneComputed, true},
				{"the same, another algorithm", &otherAlgorithm, false},
				{"the SHA-256 of a key that stays", stays.ToDS(dns.SHA256), false},
			} {
				if got := theirs(d.ds); got != d.want {
					t.Errorf("%s: got %v", d.name, got)
				}
			}
		})
	}

	if _, held := leaverDS(r.conf, z, "agent.gone.example."); held {
		t.Error("the KSKs of a provider that told none are not held")
	}
	if keys, _ := r.conf.leaverKSKs(z, leaver); len(keys) != 1 || keys[0].KeyTag() != told.KeyTag() {
		t.Errorf("its KSKs alone: %v", keys)
	}
	if keys, _ := r.conf.leaverKSKs(z, ourID); len(keys) != 1 || keys[0].KeyTag() != own.KeyTag() {
		t.Errorf("our signer's KSKs alone: %v", keys)
	}
}

// otherKSK is a KSK whose tag is not key's.
func otherKSK(t *testing.T, zone string, key *dns.DNSKEY) *dns.DNSKEY {
	t.Helper()
	for {
		if k := testDnskey(t, zone, 257); k.KeyTag() != key.KeyTag() {
			return k
		}
	}
}

// A leaver whose share names a key that can have a DS, ds=1 or undecided,
// without its DNSKEY record has its KSKs not held, as the computed DS set reads
// such a share (dsWaitNoRecord): a DS of that key would read as not its
// (CodeRabbit 4561216244 on #373). A key named with ds=0 holds nothing back.
func TestALeaversKeyNamedWithoutItsRecordLeavesItsKSKsNotHeld(t *testing.T) {
	yes, no := true, false
	r := newComputedDSRig(t, "norecord.ds.example.", []string{"us", "p2"})
	z := r.mpzd.ZoneName
	const leaver = "agent.p2.example."
	held := testDnskey(t, z, 257)
	named := otherKSK(t, z, held)
	share := func(ds *bool, records ...*dns.DNSKEY) {
		op := core.RROperation{Operation: "replace", RRtype: "DNSKEY",
			KeyStates: []core.KeyState{{KeyTag: held.KeyTag(), State: KeyStateActive, DS: &yes}, {KeyTag: named.KeyTag(), State: KeyStateStandby, DS: ds}}}
		for _, k := range records {
			op.Records = append(op.Records, k.String())
		}
		r.conf.noteForeignDistribution(r.ctx, ZoneName(z), leaver, []core.RROperation{op})
	}
	for _, c := range []struct {
		name    string
		ds      *bool
		records []*dns.DNSKEY
		held    bool
	}{
		{"ds=1, no record", &yes, []*dns.DNSKEY{held}, false},
		{"ds undecided, no record", nil, []*dns.DNSKEY{held}, false},
		{"ds=0, no record", &no, []*dns.DNSKEY{held}, true},
		{"ds=1, its record too", &yes, []*dns.DNSKEY{held, named}, true},
	} {
		share(c.ds, c.records...)
		theirs, ok := leaverDS(r.conf, z, leaver)
		if ok != c.held {
			t.Errorf("%s: its KSKs held %v, want %v", c.name, ok, c.held)
			continue
		}
		if ok && !theirs(held.ToDS(dns.SHA256)) {
			t.Errorf("%s: the held key's DS is not its", c.name)
		}
	}
}

// The leaver's keys and whether its share names a key without its record are
// read from one share: the record told between two reads gave a matcher without
// the key and a share read as whole, and a DS of that key read as not its
// (CodeRabbit 4872521896 on #373).
func TestALeaversKeysAndWholenessAreReadFromOneShare(t *testing.T) {
	yes := true
	r := newComputedDSRig(t, "oneshare.ds.example.", []string{"us", "p2"})
	z := r.mpzd.ZoneName
	const leaver = "agent.p2.example."
	held := testDnskey(t, z, 257)
	named := otherKSK(t, z, held)
	states := []core.KeyState{{KeyTag: held.KeyTag(), State: KeyStateActive, DS: &yes}, {KeyTag: named.KeyTag(), State: KeyStateActive, DS: &yes}}
	shares := []map[AgentId]foreignShare{
		{AgentId(leaver): {states: states, dnskeys: []*dns.DNSKEY{held}}},
		{AgentId(leaver): {states: states, dnskeys: []*dns.DNSKEY{held, named}}},
	}
	real := foreignSharesOf
	t.Cleanup(func() { foreignSharesOf = real })
	reads := 0
	foreignSharesOf = func(*MPTransportBridge, ZoneName) map[AgentId]foreignShare {
		reads++
		return shares[min(reads, len(shares))-1]
	}
	theirs, ok := leaverDS(r.conf, z, leaver)
	if ok {
		t.Fatalf("its KSKs held, from a share that names %d without its record: %d reads, the named key's DS its %v", named.KeyTag(), reads, theirs(named.ToDS(dns.SHA256)))
	}
	if theirs, ok := leaverDS(r.conf, z, leaver); !ok || !theirs(named.ToDS(dns.SHA256)) || !theirs(held.ToDS(dns.SHA256)) {
		t.Errorf("from the share with its record: held %v", ok)
	}
}

// The same at the DS step: the parent serves only the DS of the key named
// without its record. The step watches by dsLeft until that DS is gone, and then
// keeps the hour; it does not end at once.
func TestALeaversDSOfAKeyWithoutItsRecordHoldsTheStep(t *testing.T) {
	logs := captureLog(t)
	realLeaverDS := leaverDS
	r := newSweepRig(t, "dsnorecord.remove.example.")
	r.toDSStep()
	leaverDS = realLeaverDS // the rig's own restores it
	yes := true
	held := testDnskey(t, r.zone, 257)
	named := otherKSK(t, r.zone, held)
	tm := r.conf.InternalMp.MPTransport
	tm.foreignKeyStatesMu.Lock()
	tm.foreignKeyStates = map[ZoneName]map[AgentId][]core.KeyState{ZoneName(r.zone): {AgentId(roleN): {
		{KeyTag: held.KeyTag(), State: KeyStateActive, DS: &yes}, {KeyTag: named.KeyTag(), State: KeyStateActive, DS: &yes}}}}
	tm.foreignDnskeys = map[ZoneName]map[AgentId][]*dns.DNSKEY{ZoneName(r.zone): {AgentId(roleN): {held}}}
	tm.foreignKeyStatesMu.Unlock()
	namedDS := named.ToDS(dns.SHA256)
	r.dsThere = func(seen parentSeen) bool { // dsLeft: the named key's DS is in no set
		return !slices.ContainsFunc(seen.dsRRs, func(ds *dns.DS) bool { return dns.IsDuplicate(ds, namedDS) })
	}

	r.newLook()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{named.KeyTag()}, dsRRs: []*dns.DS{namedDS}, dsTTL: 120, dsTold: true})
	r.next()
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Fatalf("its DNSKEY went with the DS of its key named without a record still served: steps %v", r.taken())
	}
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent no longer serves its DS") {
		t.Errorf("the status: %q", line)
	}
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTTL: 120, dsTold: true})
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Fatalf("its DNSKEY went at once: steps %v", r.taken())
	}
	if !strings.Contains(logs.String(), "outcome=keys-unknown") || strings.Contains(logs.String(), "a removal's DS step ends at once") {
		t.Errorf("not the hour: %s", logs)
	}
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "waiting for the hour, as this agent does not hold its KSKs, until ") {
		t.Errorf("the status: %q", line)
	}
	r.aged(66 * time.Minute)
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY did not go after the hour and the delay: %v, steps %v", r.withdrawals, r.taken())
	}
}

// Every server told, at a real look as a look asks (askParent): an address that
// gives no NS RRset, or whose query fails, has not told, nor has one whose DS
// reply holds no DS and no SOA (parentDSIn). Other providers' DS do not take it
// back (CodeRabbit 4872521797 on #373). The replies are unsigned, read through
// a parent held insecure.
func TestOnlyEveryServerAnsweringTellsOfTheDS(t *testing.T) {
	const zone = "told.remove.example."
	insecureParent(t, zone)
	const ds = "1 15 2 " + "aa00000000000000000000000000000000000000000000000000000000000000"
	ask := func(server string, rrtype uint16) ([]dns.RR, error) {
		return askParent(zone, "remove.example.", server, rrtype)
	}
	names := []string{"ns1.a.example."}
	none := parentServer(t, zone, names, 300, nil, 0)
	other := parentServer(t, zone, names, 300, nil, 0)
	holds := parentServer(t, zone, names, 300, []string{ds}, 120)
	empty := parentServer(t, zone, nil, 0, nil, 0)
	noSOA := parentServerSOA(t, zone, names, 300, nil, 0, false)
	gone := goneServer(t)
	for _, tc := range []struct {
		name    string
		servers []string
		want    bool
	}{
		{"every server answers, no DS", []string{none, other}, true},
		{"every server answers, one holds a DS", []string{none, holds}, true},
		{"one does not answer", []string{none, gone}, false},
		{"one has no NS RRset", []string{none, empty}, false},
		{"one's DS reply has no DS and no SOA", []string{none, noSOA}, false},
	} {
		seen, err := parentAtEveryServer(tc.servers, ask)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if seen.dsTold != tc.want {
			t.Errorf("%s: dsTold = %v", tc.name, seen.dsTold)
		}
	}
	for _, failed := range []uint16{dns.TypeNS, dns.TypeDS} {
		seen, err := parentAtEveryServer([]string{none, other}, func(server string, rrtype uint16) ([]dns.RR, error) {
			if server == other && rrtype == failed {
				return nil, errors.New("refused")
			}
			return ask(server, rrtype)
		})
		if err != nil {
			t.Fatalf("its %s query failing: %v", dns.TypeToString[failed], err)
		}
		if seen.dsTold {
			t.Errorf("told with a server's %s query failing", dns.TypeToString[failed])
		}
	}
}

// What a look saw served stays known after the DS has gone, each once.
func TestEveryDSServedIsKept(t *testing.T) {
	ds := func(tag uint16) *dns.DS {
		return &dns.DS{Hdr: dns.RR_Header{Name: "x.example.", Rrtype: dns.TypeDS, Class: dns.ClassINET}, KeyTag: tag, Algorithm: 15, DigestType: dns.SHA256, Digest: "aa"}
	}
	first := parentSeen{dsRRs: []*dns.DS{ds(1), ds(2)}}
	first.after(parentSeen{})
	second := parentSeen{dsRRs: []*dns.DS{ds(1)}}
	second.after(first)
	third := parentSeen{}
	third.after(second)
	if len(third.dsEver) != 2 {
		t.Errorf("kept: %v", third.dsEver)
	}
}

// The parent's way: its TTL and its delay, the longer here.
func TestTheNSStepWaitsTheParentsTTLPlusItsDelay(t *testing.T) {
	logs := captureLog(t)
	r := newLeaverRig(t, "nsparent.remove.example.", "agent")
	r.zoneServesNS(60)
	r.providersDelay(20 * time.Second)
	r.next()
	r.next()
	r.served(parentSeen{ns: []string{"ns1.a.example.", "ns1.b.example."}, nsTTL: 600, nsServer: parentA})
	r.next()
	for _, term := range []string{"parent_ns_ttl=600", "parent_server=" + parentA, "parent_publish_delay=5m0s", "zone_ns_ttl=60", "delay=20s"} {
		if !strings.Contains(logs.String(), term) {
			t.Errorf("no %s in the log", term)
		}
	}
	r.aged(14 * time.Minute)
	r.next()
	if len(r.taken()) != 2 {
		t.Fatalf("went on within the parent's TTL and delay: %v", r.taken())
	}
	r.aged(2 * time.Minute)
	r.next()
	if !slices.Equal(r.taken(), []string{"names", "ns", "confirmers"}) {
		t.Errorf("after them: %v", r.taken())
	}
}

// The zone's way: a resolver may hold the slowest provider's old apex NS after
// a parent that took the change in seconds.
func TestTheNSStepWaitsTheZonesTTLPlusTheProvidersDelay(t *testing.T) {
	r := newLeaverRig(t, "nszone.remove.example.", "agent")
	r.conf.MpConfig().Transitions.ParentPublishDelay = 20
	r.zoneServesNS(3600)
	r.providersDelay(10 * time.Minute)
	r.next()
	r.next()
	r.served(parentSeen{ns: []string{"ns1.a.example.", "ns1.b.example."}, nsTTL: 60, nsServer: parentA})
	r.next()
	r.aged(69 * time.Minute)
	r.next()
	if len(r.taken()) != 2 {
		t.Fatalf("went on within the zone's TTL and the providers' delay: %v", r.taken())
	}
	r.aged(2 * time.Minute)
	r.next()
	if !slices.Equal(r.taken(), []string{"names", "ns", "confirmers"}) {
		t.Errorf("after them: %v", r.taken())
	}
}

func TestTheNSWatchWaitsForEveryServerAndNamesTheOneBehind(t *testing.T) {
	r := newLeaverRig(t, "nsevery.remove.example.", "agent")
	dropped := parentSeen{nsServer: parentA, ns: []string{"ns1.a.example.", "ns1.b.example."}, nsTTL: 600}
	stale := parentSeen{nsServer: parentB, ns: []string{"ns1.a.example.", "ns1.b.example.", "ns1.n.example."}, nsTTL: 600}
	r.next()
	r.next()
	r.served(parentFrom(stale, stale))
	r.next()
	line := r.conf.thawLine(r.zone)
	if !strings.Contains(line, "until the parent no longer names ns1.n.example.") || strings.Contains(line, "still at") {
		t.Errorf("no server is behind while all name it: %q", line)
	}
	r.served(parentFrom(dropped, stale))
	r.next()
	line = r.conf.thawLine(r.zone)
	if !strings.Contains(line, "until the parent no longer names ns1.n.example. (still at "+parentB+";") {
		t.Errorf("the status does not name the server behind: %q", line)
	}
	r.aged(24 * time.Hour) // nothing counts yet
	r.next()
	if len(r.taken()) != 2 {
		t.Fatalf("went on while a server names it: %v", r.taken())
	}
	r.served(parentFrom(dropped, dropped))
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "waiting for the NS TTL until ") {
		t.Errorf("once every server has dropped it: %q", line)
	}
	r.aged(14 * time.Minute)
	r.next()
	if len(r.taken()) != 2 {
		t.Fatalf("the wait counted from the first server: %v", r.taken())
	}
	r.served(parentFrom(dropped, stale)) // a server that was not heard, answering stale
	r.next()
	r.served(parentFrom(dropped, dropped))
	r.next()
	r.aged(14 * time.Minute)
	r.next()
	if len(r.taken()) != 2 {
		t.Fatalf("the wait did not start over: %v", r.taken())
	}
	r.aged(2 * time.Minute)
	r.next()
	if !slices.Equal(r.taken(), []string{"names", "ns", "confirmers"}) {
		t.Errorf("after the wait: %v", r.taken())
	}
}

func TestTheDSWatchWaitsForEveryServerAndNamesTheOneBehind(t *testing.T) {
	r := newSweepRig(t, "dsevery.remove.example.")
	r.toDSStep()
	dropped := serverWithDS(parentA, r.parent.ns, 120, 1)
	stale := serverWithDS(parentB, r.parent.ns, 120, 1, 2)
	r.served(parentFrom(stale, stale))
	r.next()
	line := r.conf.thawLine(r.zone)
	if !strings.Contains(line, "until the parent no longer serves its DS") || strings.Contains(line, "still at") {
		t.Errorf("no server is behind while all serve it: %q", line)
	}
	r.served(parentFrom(dropped, stale))
	r.next()
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "until the parent no longer serves its DS (still at "+parentB+";") {
		t.Errorf("the status does not name the server behind: %q", line)
	}
	r.aged(24 * time.Hour)
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Fatalf("its DNSKEY went while a server serves its DS: %v", r.withdrawals)
	}
	r.served(parentFrom(dropped, dropped))
	r.next()
	r.aged(6 * time.Minute)
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Fatalf("the wait counted from the first server: %v", r.withdrawals)
	}
	r.aged(2 * time.Minute)
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY did not go after the wait: %v, steps %v", r.withdrawals, r.taken())
	}
}

// parentServer answers as a parent's server does: the delegation in the
// authority section, the DS in the answer, with no DS a NODATA with the
// parent's SOA, and its address is what it returns. It serves them unsigned,
// so a DS look reads them as they stand only through a parent the validator
// holds insecure (insecureParent).
func parentServer(t *testing.T, zone string, ns []string, nsTTL uint32, ds []string, dsTTL uint32) string {
	t.Helper()
	return parentServerSOA(t, zone, ns, nsTTL, ds, dsTTL, true)
}

// parentServerSOA is parentServer, its NODATA with no SOA unless soa.
func parentServerSOA(t *testing.T, zone string, ns []string, nsTTL uint32, ds []string, dsTTL uint32, soa bool) string {
	t.Helper()
	rr := func(s string) dns.RR {
		got, err := dns.NewRR(s)
		if err != nil {
			t.Error(err)
		}
		return got
	}
	addr, _ := parentAt(t, func(q, m *dns.Msg) {
		switch q.Question[0].Qtype {
		case dns.TypeNS:
			for _, name := range ns {
				m.Ns = append(m.Ns, rr(fmt.Sprintf("%s %d IN NS %s", zone, nsTTL, name)))
			}
		case dns.TypeDS:
			m.Authoritative = true
			for _, one := range ds {
				m.Answer = append(m.Answer, rr(fmt.Sprintf("%s %d IN DS %s", zone, dsTTL, one)))
			}
			if len(ds) == 0 && soa {
				m.Ns = []dns.RR{rr("remove.example. 300 IN SOA ns. hostmaster. 1 1 1 1 1")}
			}
		}
	})
	return addr
}

// dsAskedOver counts the DS questions a parent's server was asked over each
// transport.
type dsAskedOver struct {
	mu       sync.Mutex
	udp, tcp int
}

func (a *dsAskedOver) get() (udp, tcp int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.udp, a.tcp
}

// parentAt is a parent's server over UDP and TCP at one port, as a look asks
// it: the NS over UDP, and again over TCP when truncated (askParentNS), the DS
// over TCP alone (askParentDS). answer makes the reply m to the question q.
// Its address is what it returns, with the DS questions it was asked.
func parentAt(t *testing.T, answer func(q, m *dns.Msg)) (string, *dsAskedOver) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	pc, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		ln.Close()
		t.Fatalf("listen udp on the tcp port: %v", err)
	}
	asked := &dsAskedOver{}
	serve := func(overTCP bool) dns.HandlerFunc {
		return func(w dns.ResponseWriter, q *dns.Msg) {
			if q.Question[0].Qtype == dns.TypeDS {
				asked.mu.Lock()
				if overTCP {
					asked.tcp++
				} else {
					asked.udp++
				}
				asked.mu.Unlock()
			}
			m := new(dns.Msg)
			m.SetReply(q)
			answer(q, m)
			_ = w.WriteMsg(m)
		}
	}
	var started sync.WaitGroup
	started.Add(2)
	tcpSrv := &dns.Server{Listener: ln, Handler: serve(true), NotifyStartedFunc: started.Done}
	udpSrv := &dns.Server{PacketConn: pc, Handler: serve(false), NotifyStartedFunc: started.Done}
	go func() { _ = tcpSrv.ActivateAndServe() }()
	go func() { _ = udpSrv.ActivateAndServe() }()
	started.Wait()
	t.Cleanup(func() { _ = tcpSrv.Shutdown(); _ = udpSrv.Shutdown() })
	return ln.Addr().String(), asked
}

// insecureParent has the DS looks validate through a parent, remove.example.,
// that the validator holds provably insecure: an unsigned reply is read as it
// stands, a denial only by the parent's own SOA (#437).
func insecureParent(t *testing.T, zone string) {
	t.Helper()
	newDSParent(t, "remove.example.", zone).insecure()
}

// goneServer is an address nothing answers at.
func goneServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().String()
}

// A real look at the wire, as parentLook asks it (askParent).
func TestALookReadsEveryServerThatAnswers(t *testing.T) {
	const zone = "wire.remove.example."
	insecureParent(t, zone)
	const (
		dsKept = "1 15 2 " + "aa00000000000000000000000000000000000000000000000000000000000000"
		dsGone = "2 15 2 " + "bb00000000000000000000000000000000000000000000000000000000000000"
	)
	ask := func(server string, rrtype uint16) ([]dns.RR, error) {
		return askParent(zone, "remove.example.", server, rrtype)
	}

	dropped := parentServer(t, zone, []string{"ns1.a.example."}, 300, []string{dsKept}, 120)
	stale := parentServer(t, zone, []string{"ns1.a.example.", "NS1.N.example."}, 600, []string{dsKept, dsGone}, 900)
	empty := parentServer(t, zone, nil, 0, nil, 0)
	gone := goneServer(t)

	seen, err := parentAtEveryServer([]string{gone, empty, dropped, stale}, ask)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(seen.ns, "ns1.n.example.") || !slices.Contains(seen.ds, 2) {
		t.Errorf("a server that holds them, read after one that dropped them: %v, %v", seen.ns, seen.ds)
	}
	if len(seen.ns) != 2 || len(seen.dsRRs) != 2 {
		t.Errorf("each read once: %v, %v", seen.ns, seen.dsRRs)
	}
	if seen.nsTTL != 600 || seen.nsServer != stale || seen.dsTTL != 900 {
		t.Errorf("the largest TTLs: NS %d from %s, DS %d", seen.nsTTL, seen.nsServer, seen.dsTTL)
	}
	if len(seen.each) != 2 {
		t.Errorf("the servers that answered: %d, want 2: %+v", len(seen.each), seen.each)
	}
	if got := seen.behind(parentSeen.toldNS, func(one parentSeen) bool { return slices.Contains(one.ns, "ns1.n.example.") }); !slices.Equal(got, []string{stale}) {
		t.Errorf("the server behind: %v, want %s", got, stale)
	}

	// a server that does not answer holds nothing up
	seen, err = parentAtEveryServer([]string{gone, dropped}, ask)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(seen.ns, "ns1.n.example.") || slices.Contains(seen.ds, 2) {
		t.Errorf("read from nothing: %v, %v", seen.ns, seen.ds)
	}

	// with no answer nothing is known, and the last look stands (parentNow)
	if _, err := parentAtEveryServer([]string{gone}, ask); err == nil {
		t.Error("a server that does not answer gave a look")
	}
	if _, err := parentAtEveryServer([]string{empty}, ask); err == nil || !strings.Contains(err.Error(), "no parent server gave an NS RRset") {
		t.Errorf("a server with no NS RRset: %v", err)
	}
	if _, err := parentAtEveryServer(nil, ask); err == nil {
		t.Error("no server gave a look")
	}
}

// A removal's look asks each server for the DS through the reader of #437,
// askParentDS, as the joiner's look does: over TCP alone with DNSSEC OK, so no
// reply is truncated and none is asked again, and each reply validated on its
// own against the parent's keys. It replaces asking over UDP and again over
// TCP when the reply was truncated (CodeRabbit 4851615313 on #373). A DS RRset
// that validates is served, with the TTL served; the parent's own denial that
// validates tells that none is. A reply truncated over TCP, a DS RRset whose
// signature is over another, and the child's own denial from a server that
// hosts both have not told the DS: the look has not heard every server, and
// what they hold is not read. The NS is asked as before.
func TestARemovalsLookAsksTheDSOverTCPAloneAndValidatesIt(t *testing.T) {
	const parent, zone = "remove.example.", "tcp.remove.example."
	p := newDSParent(t, parent, zone)
	childKey, childPriv := signingKey(t, zone)
	p.holdKey(zone, childKey) // the child is signed, its key chained through the parent's DS
	leaver := p.ds(t, 2)
	childSOA := dsTestRR(t, zone+" 3600 IN SOA ns1."+zone+" hostmaster."+zone+" 1 7200 1800 604800 300")
	childNSEC := dsTestRR(t, zone+" 3600 IN NSEC www."+zone+" SOA NS RRSIG NSEC DNSKEY")
	nsecCut := dsTestRR(t, zone+" 3600 IN NSEC zzz."+parent+" NS RRSIG NSEC")
	server := func(ds func(m *dns.Msg)) (string, *dsAskedOver) {
		return parentAt(t, func(q, m *dns.Msg) {
			if q.Question[0].Qtype == dns.TypeNS {
				m.Ns = []dns.RR{dsTestRR(t, zone+" 300 IN NS ns1.a.example.")}
				return
			}
			m.Authoritative = true
			ds(m)
		})
	}
	ask := func(server string, rrtype uint16) ([]dns.RR, error) {
		return askParent(zone, parent, server, rrtype)
	}

	holds, asked := server(func(m *dns.Msg) { m.Answer = p.sign(t, leaver) })
	seen, err := parentAtEveryServer([]string{holds}, ask)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(seen.ds, 2) || !seen.dsTold || seen.dsTTL != 3600 {
		t.Errorf("a DS RRset that validates: %v, told %v, TTL %d; want the leaver's DS, told, its TTL as served", seen.ds, seen.dsTold, seen.dsTTL)
	}
	if udp, tcp := asked.get(); udp != 0 || tcp != 1 {
		t.Errorf("the DS asked over UDP %d times and over TCP %d; want over TCP once", udp, tcp)
	}

	none, _ := server(func(m *dns.Msg) { m.Ns = slices.Concat(p.sign(t, p.soa(t)), p.sign(t, nsecCut)) })
	seen, err = parentAtEveryServer([]string{none}, ask)
	if err != nil {
		t.Fatal(err)
	}
	if len(seen.ds) != 0 || !seen.dsTold {
		t.Errorf("the parent's own denial that validates: %v, told %v; want none, told", seen.ds, seen.dsTold)
	}

	for _, c := range []struct {
		name string
		ds   func(m *dns.Msg)
	}{
		{"a reply truncated over TCP", func(m *dns.Msg) { m.Truncated = true }},
		{"a DS RRset whose signature is over another", func(m *dns.Msg) { m.Answer = []dns.RR{leaver, p.sign(t, p.ds(t, 3))[1]} }},
		{"the child's own denial, from a server that hosts both", func(m *dns.Msg) {
			m.Ns = slices.Concat(signedBy(t, zone, childKey, childPriv, childSOA), signedBy(t, zone, childKey, childPriv, childNSEC))
		}},
	} {
		silent, _ := server(c.ds)
		seen, err := parentAtEveryServer([]string{none, silent}, ask)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if seen.dsTold || len(seen.each) != 2 || !seen.each[1].noDS || len(seen.ds) != 0 {
			t.Errorf("%s: told %v, each %+v, DS %v; want that server's DS not told, and none read", c.name, seen.dsTold, seen.each, seen.ds)
		}
	}
}

// nsTruncatingParent serves zone's NS RRset, ns, over UDP truncated with none of
// it, and over TCP whole, or truncated again when tcpTruncated. Its DS RRset, ds,
// is whole over either, a NODATA with the parent's SOA when ds is empty.
func nsTruncatingParent(t *testing.T, zone string, ns, ds []string, tcpTruncated bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	pc, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		ln.Close()
		t.Fatalf("listen udp on the tcp port: %v", err)
	}
	rr := func(s string) dns.RR {
		got, err := dns.NewRR(s)
		if err != nil {
			t.Error(err)
		}
		return got
	}
	serve := func(overTCP bool) dns.HandlerFunc {
		return func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(q)
			switch {
			case q.Question[0].Qtype == dns.TypeDS:
				m.Authoritative = true
				for _, one := range ds {
					m.Answer = append(m.Answer, rr(zone+" 600 IN DS "+one))
				}
				if len(ds) == 0 {
					m.Ns = []dns.RR{rr("remove.example. 300 IN SOA ns. hostmaster. 1 1 1 1 1")}
				}
			case !overTCP || tcpTruncated:
				m.Truncated = true
			default:
				for _, name := range ns {
					m.Ns = append(m.Ns, rr(zone+" 300 IN NS "+name))
				}
			}
			_ = w.WriteMsg(m)
		}
	}
	var started sync.WaitGroup
	started.Add(2)
	tcpSrv := &dns.Server{Listener: ln, Handler: serve(true), NotifyStartedFunc: started.Done}
	udpSrv := &dns.Server{PacketConn: pc, Handler: serve(false), NotifyStartedFunc: started.Done}
	go func() { _ = tcpSrv.ActivateAndServe() }()
	go func() { _ = udpSrv.ActivateAndServe() }()
	started.Wait()
	t.Cleanup(func() { _ = tcpSrv.Shutdown(); _ = udpSrv.Shutdown() })
	return ln.Addr().String()
}

// An NS reply truncated over UDP is asked again over TCP: read as whole, the
// truncated reply held none of the NS RRset, and the server was passed over
// while another told the leaver's name gone. Truncated over TCP as well, the
// server has not told its NS RRset, and a DS it serves is still read
// (CodeRabbit 4872521818 on #373).
func TestATruncatedNSReplyIsNotReadAsNoNS(t *testing.T) {
	const zone = "nstc.remove.example."
	insecureParent(t, zone)
	const leaver = "2 15 2 " + "bb00000000000000000000000000000000000000000000000000000000000000"
	ask := func(server string, rrtype uint16) ([]dns.RR, error) {
		return askParent(zone, "remove.example.", server, rrtype)
	}

	dropped := nsTruncatingParent(t, zone, []string{"ns1.a.example."}, nil, false)
	names := nsTruncatingParent(t, zone, []string{"ns1.a.example.", "ns1.n.example."}, nil, false)
	seen, err := parentAtEveryServer([]string{dropped, names}, ask)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(seen.ns, "ns1.n.example.") || len(seen.each) != 2 || !seen.dsTold {
		t.Errorf("the NS over TCP: %v, %d servers, told %v; want the leaver's name, both servers, told", seen.ns, len(seen.each), seen.dsTold)
	}

	silent := nsTruncatingParent(t, zone, []string{"ns1.a.example.", "ns1.n.example."}, []string{leaver}, true)
	seen, err = parentAtEveryServer([]string{dropped, silent}, ask)
	if err != nil {
		t.Fatal(err)
	}
	if len(seen.each) != 2 || !seen.each[1].noNS || seen.each[1].noDS || !slices.Contains(seen.ds, 2) {
		t.Errorf("truncated over TCP as well: each %+v, DS %v; want that server's NS not told and its DS read", seen.each, seen.ds)
	}
}

// The parent lowers the DS TTL while the leaver's DS is still served: what it
// gave before can be held for the longer one from the look that saw it lowered.
func TestALoweredDSTTLCountsUntilWhatItGaveHasRunOut(t *testing.T) {
	r := newSweepRig(t, "dslowered.remove.example.")
	r.holds(roleN, dns.TypeDNSKEY)
	r.toDSStep()
	// the rig's parent has served both DS at a TTL of 900
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1, 2}, dsTTL: 120})
	r.next()
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 600, ds: []uint16{1}, dsTTL: 120})
	r.next()
	r.aged(8 * time.Minute) // past the lower TTL and the delay, within the longer's
	r.next()
	if slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Fatalf("its DNSKEY went while a resolver can hold the DS from the longer TTL: %v", r.withdrawals)
	}
	if line := r.conf.thawLine(r.zone); !strings.Contains(line, "for the DS TTL until ") {
		t.Errorf("the status: %q", line)
	}
	r.aged(13 * time.Minute) // past the longer TTL and the delay
	r.next()
	if !slices.Contains(r.withdrawals, "n.role.example DNSKEY") {
		t.Errorf("its DNSKEY did not go after them: %v, steps %v", r.withdrawals, r.taken())
	}
}

// A longer NS TTL is held on to in the same way.
func TestALoweredNSTTLCountsUntilWhatItGaveHasRunOut(t *testing.T) {
	r := newLeaverRig(t, "nslowered.remove.example.", "agent")
	r.zoneServesNS(60)
	r.next()
	r.next()
	// the rig's parent has named it at a TTL of 600
	r.served(parentSeen{ns: r.parent.ns, nsTTL: 60, nsServer: parentA})
	r.next()
	r.served(parentSeen{ns: []string{"ns1.a.example.", "ns1.b.example."}, nsTTL: 60, nsServer: parentA})
	r.next()
	r.aged(7 * time.Minute) // past the lower TTL and the delay, within the longer's
	r.next()
	if len(r.taken()) != 2 {
		t.Fatalf("went on while a resolver can hold the NS from the longer TTL: %v", r.taken())
	}
	r.aged(9 * time.Minute) // past the longer TTL and the delay
	r.next()
	if !slices.Equal(r.taken(), []string{"names", "ns", "confirmers"}) {
		t.Errorf("after them: %v", r.taken())
	}
}

// Only a lowering counts, and what it counts runs out: no largest TTL ever seen
// stays with the zone.
func TestOnlyALoweredTTLIsHeldTo(t *testing.T) {
	now := time.Now()
	ttl := func(s int) time.Duration { return time.Duration(s) * time.Second }
	seen := parentSeen{at: now, nsTTL: 900, dsTTL: 900}
	seen.after(parentSeen{nsTTL: 300, dsTTL: 300})
	if !seen.nsHeldTo.IsZero() || !seen.dsHeldTo.IsZero() {
		t.Errorf("a TTL raised: %v, %v", seen.nsHeldTo, seen.dsHeldTo)
	}
	first := parentSeen{at: now, nsTTL: 300, dsTTL: 300}
	first.after(parentSeen{nsTTL: 900, dsTTL: 900})
	if !first.dsHeldTo.Equal(now.Add(ttl(900))) || !first.nsHeldTo.Equal(now.Add(ttl(900))) {
		t.Errorf("a TTL lowered: %v, %v", first.nsHeldTo, first.dsHeldTo)
	}
	// as it stays where it was, it counts from no later look
	later := parentSeen{at: now.Add(time.Minute), nsTTL: 300, dsTTL: 300}
	later.after(first)
	if !later.dsHeldTo.Equal(first.dsHeldTo) || !later.nsHeldTo.Equal(first.nsHeldTo) {
		t.Errorf("a look at the same TTL moved it: %v, %v", later.nsHeldTo, later.dsHeldTo)
	}
	// a second lowering, from a TTL that ends sooner, does not bring it forward
	again := parentSeen{at: now.Add(time.Minute), dsTTL: 60}
	again.after(first)
	if !again.dsHeldTo.Equal(first.dsHeldTo) {
		t.Errorf("a second lowering brought it forward: %v", again.dsHeldTo)
	}
	// a DS no longer served is as last served, no lowering
	none := parentSeen{at: now.Add(time.Minute)}
	none.after(first)
	if none.dsTTL != 300 || !none.dsHeldTo.Equal(first.dsHeldTo) {
		t.Errorf("no DS: TTL %d, held to %v", none.dsTTL, none.dsHeldTo)
	}
}

// A server tells what it answers: a failed query of one RRset takes nothing from
// its answer for the other, and no server's behind for what it did not tell.
func TestAServerTellsWhatItAnswers(t *testing.T) {
	const leaving = "ns1.n.example."
	ns := func(names ...string) []dns.RR {
		var rrs []dns.RR
		for _, name := range names {
			rrs = append(rrs, &dns.NS{Hdr: dns.RR_Header{Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 600}, Ns: name})
		}
		return rrs
	}
	ds := func(tags ...uint16) []dns.RR {
		var rrs []dns.RR
		for _, tag := range tags {
			rrs = append(rrs, &dns.DS{Hdr: dns.RR_Header{Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 900}, KeyTag: tag, Algorithm: 15, DigestType: dns.SHA256, Digest: fmt.Sprintf("%04X", tag)})
		}
		return rrs
	}
	type answer struct {
		ns, ds       []dns.RR
		nsErr, dsErr error
	}
	failed := errors.New("no answer")
	look := func(a, b answer) (parentSeen, error) {
		return parentAtEveryServer([]string{parentA, parentB}, func(server string, rrtype uint16) ([]dns.RR, error) {
			one := a
			if server == parentB {
				one = b
			}
			if rrtype == dns.TypeNS {
				return one.ns, one.nsErr
			}
			return one.ds, one.dsErr
		})
	}
	holdsNS := func(one parentSeen) bool { return slices.Contains(one.ns, leaving) }
	holdsDS := func(one parentSeen) bool { return slices.Contains(one.ds, 2) }

	seen, err := look(answer{ns: ns("ns1.a.example.", leaving), dsErr: failed}, answer{ns: ns("ns1.a.example."), ds: ds(1)})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(seen.ns, leaving) {
		t.Errorf("a failed DS query took the server's NS RRset: %v", seen.ns)
	}
	if got := seen.behind(parentSeen.toldNS, holdsNS); !slices.Equal(got, []string{parentA}) {
		t.Errorf("behind for its NS: %v", got)
	}
	if got := seen.behind(parentSeen.toldDS, holdsDS); len(got) != 0 {
		t.Errorf("behind for a DS it did not tell: %v", got)
	}

	seen, err = look(answer{nsErr: failed, ds: ds(1, 2)}, answer{ns: ns("ns1.a.example."), ds: ds(1)})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(seen.ds, 2) {
		t.Errorf("a failed NS query took the server's DS RRset: %v", seen.ds)
	}
	if got := seen.behind(parentSeen.toldDS, holdsDS); !slices.Equal(got, []string{parentA}) {
		t.Errorf("behind for its DS: %v", got)
	}
	if got := seen.behind(parentSeen.toldNS, holdsNS); len(got) != 0 {
		t.Errorf("behind for an NS it did not tell: %v", got)
	}
	if seen.nsServer != parentB || seen.nsTTL != 600 {
		t.Errorf("the NS TTL from a server that did not tell it: %d from %s", seen.nsTTL, seen.nsServer)
	}

	// the only server that told it holds it: none is behind the one that did not
	seen, err = look(answer{ns: ns("ns1.a.example."), dsErr: failed}, answer{ns: ns("ns1.a.example."), ds: ds(1, 2)})
	if err != nil {
		t.Fatal(err)
	}
	if got := seen.behind(parentSeen.toldDS, holdsDS); len(got) != 0 {
		t.Errorf("one that told its DS is behind one that did not: %v", got)
	}
	if got := parentFrom(parentSeen{nsServer: parentA, noNS: true}, parentSeen{nsServer: parentB, ns: []string{leaving}}).nsServer; got != parentB {
		t.Errorf("the NS RRset's server: %s", got)
	}

	// no DS and a failed NS query: nothing shows it holds the zone
	seen, err = look(answer{nsErr: failed}, answer{ns: ns("ns1.a.example."), ds: ds(1, 2)})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen.each) != 1 {
		t.Errorf("a server that tells nothing was read: %+v", seen.each)
	}
	if got := seen.behind(parentSeen.toldDS, holdsDS); len(got) != 0 {
		t.Errorf("behind one that tells nothing: %v", got)
	}

	// with an RRset no server tells, it is not known: a look reading it gone
	// would end the watch on it
	if _, err := look(answer{ns: ns(leaving), dsErr: failed}, answer{ns: ns(leaving), dsErr: failed}); !errors.Is(err, failed) {
		t.Errorf("no server told the DS: %v", err)
	}
	if _, err := look(answer{nsErr: failed, ds: ds(2)}, answer{nsErr: failed, ds: ds(2)}); !errors.Is(err, failed) {
		t.Errorf("no server told the NS: %v", err)
	}
}

// Two servers behind are both named, in one order whichever answered first: a
// status that changes logs a line.
func TestServersBehindAreNamedInOneOrder(t *testing.T) {
	holds := func(one parentSeen) bool { return slices.Contains(one.ds, 2) }
	has := func(server string) parentSeen { return parentSeen{nsServer: server, ds: []uint16{2}} }
	dropped := parentSeen{nsServer: "192.0.2.3:53"}
	got := parentFrom(has(parentB), dropped, has(parentA)).behind(parentSeen.toldDS, holds)
	if !slices.Equal(got, []string{parentA, parentB}) {
		t.Errorf("behind: %v", got)
	}
	if said := behindSaid(got); !strings.Contains(said, parentA+", "+parentB) {
		t.Errorf("said: %q", said)
	}
	if said := behindSaid(nil); said != "" {
		t.Errorf("with none: %q", said)
	}
}
