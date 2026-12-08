/*
 * An agent whose supported_mechanisms leave DNS out still reaches its own
 * signer and combiner over DNS, the only mechanism those two speak. Between
 * agents supported_mechanisms decides: such an agent sends nothing to
 * another agent over DNS, and hears nothing from one.
 */

package tdnsmp

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/johanix/tdns-mp/v2/hsync"
	"github.com/johanix/tdns-transport/v2/transport"
	tdns "github.com/johanix/tdns/v2"
	"github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

const (
	localDNSAgentID    = "local-dns.agent.example."
	localDNSSignerID   = "signer.local-dns.example."
	localDNSCombinerID = "combiner.local-dns.example."
	localDNSOtherID    = "bob.agent.example."
)

// localDNSAgent is an agent with the given supported_mechanisms, its signer
// at signerAddr and a combiner, as an agent's config names them. It
// authorizes its signer and combiner, as an agent does, and the other agent
// localDNSOtherID.
func localDNSAgent(t *testing.T, signerAddr string, mechanisms ...string) *peerEnv {
	t.Helper()
	return localDNSAgentWith(t, localDNSSignerID, signerAddr, localDNSCombinerID, true, mechanisms...)
}

// localDNSAgentWith is localDNSAgent with the signer and combiner given:
// signerID "" is a config that names no signer, and combinerConfigured
// false one that names no combiner, where combinerID is what initMPAgent
// then sets, the default "combiner". It authorizes the signer and combiner
// its config names, as initMPAgent does, and the other agent.
func localDNSAgentWith(t *testing.T, signerID, signerAddr, combinerID string, combinerConfigured bool, mechanisms ...string) *peerEnv {
	t.Helper()
	authorized := []string{localDNSOtherID}
	if signerID != "" {
		authorized = append(authorized, signerID)
	}
	if combinerConfigured {
		authorized = append(authorized, combinerID)
	}
	mp := &MultiProviderConf{Identity: localDNSAgentID}
	registry := &AgentRegistry{
		S: core.NewStringer[AgentId, *Agent](), LocalAgent: mp,
		ProviderGroupManager: NewProviderGroupManager(localDNSAgentID), GossipStateTable: NewGossipStateTable(localDNSAgentID),
	}
	msgQs := &MsgQs{
		Msg:               make(chan *AgentMsgPostPlus, 4),
		Hello:             make(chan *AgentMsgReport, 4),
		Beat:              make(chan *AgentMsgReport, 4),
		Ping:              make(chan *AgentMsgReport, 4),
		Confirmation:      make(chan *ConfirmationDetail, 4),
		KeystateInventory: make(chan *KeystateInventoryMsg, 4),
		KeystateSignal:    make(chan *KeystateSignalMsg, 4),
		StatusUpdate:      make(chan *StatusUpdateMsg, 4),
	}
	bridge, err := NewMPTransportBridge(&MPTransportBridgeConfig{
		Role: roleAgent, LocalID: localDNSAgentID, ControlZone: localDNSAgentID,
		APITimeout: 2 * time.Second, DNSTimeout: 2 * time.Second,
		AgentRegistry: registry, MsgQs: msgQs, ChunkMode: "edns0", SupportedMechanisms: mechanisms,
		CombinerID: combinerID, CombinerConfigured: combinerConfigured, SignerID: signerID, SignerAddress: signerAddr,
		AuthorizedPeers: func() []string { return authorized },
		GetZone:         tdns.Zones.Get, GetZoneNames: tdns.Zones.Keys,
	})
	if err != nil {
		t.Fatalf("NewMPTransportBridge: %v", err)
	}
	registry.MPTransport = bridge
	registry.TransportManager = bridge.TransportManager
	return &peerEnv{Identity: localDNSAgentID, Registry: registry, Bridge: bridge, MsgQs: msgQs}
}

// localDNSSigner is the agent's signer: a signer's bridge that authorizes
// the agent.
func localDNSSigner(t *testing.T) *peerEnv {
	t.Helper()
	return newPeer(t, localDNSSignerID, "edns0", &integEnvConfig{
		Role: roleSigner, ControlZoneIsIdentity: true, AuthorizedPeers: []string{localDNSAgentID}})
}

// serveDNSOn serves handle over UDP and TCP at one loopback port, and
// returns that address.
func serveDNSOn(t *testing.T, handle dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		_ = pc.Close()
		t.Fatal(err)
	}
	var started sync.WaitGroup
	started.Add(2)
	servers := []*dns.Server{
		{PacketConn: pc, Handler: handle, NotifyStartedFunc: started.Done},
		{Listener: ln, Net: "tcp", Handler: handle, NotifyStartedFunc: started.Done},
	}
	for _, srv := range servers {
		go func() { _ = srv.ActivateAndServe() }()
	}
	started.Wait()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), integTestTimeout)
		defer cancel()
		for _, srv := range servers {
			_ = srv.ShutdownContext(ctx)
		}
	})
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

// An agent without the DNS mechanism has the DNS transport for its own
// signer and combiner, and DNS goes to them and to no one else. With the
// mechanism, DNS goes to any peer. A combiner its config does not name is
// not its own, though it has a default name.
func TestAnAgentWithoutDNSHasItForItsOwnSignerAndCombinerOnly(t *testing.T) {
	apiOnly := localDNSAgent(t, "127.0.0.1:53", "api")
	if apiOnly.Bridge.DNSTransport == nil {
		t.Fatal("an api-only agent with a signer and a combiner has no DNS transport")
	}
	both := localDNSAgent(t, "127.0.0.1:53", "api", "dns")
	for _, tc := range []struct {
		peer          string
		apiOnly, both bool
	}{
		{localDNSSignerID, true, true},
		{localDNSCombinerID, true, true},
		{"COMBINER.local-dns.example", true, true},
		{localDNSOtherID, false, true},
		{"", false, true},
	} {
		if got := apiOnly.Bridge.dnsWith(tc.peer); got != tc.apiOnly {
			t.Errorf("api-only agent: dnsWith(%q) = %v, want %v", tc.peer, got, tc.apiOnly)
		}
		if got := both.Bridge.dnsWith(tc.peer); got != tc.both {
			t.Errorf("api+dns agent: dnsWith(%q) = %v, want %v", tc.peer, got, tc.both)
		}
	}

	// An agent's config may name no combiner. initMPAgent then still sets
	// combinerID to the default "combiner", and that name is no daemon of
	// the agent's: no DNS to or from a peer of that name, and no DNS
	// transport for it. A configured combiner with no identity has that name
	// and is the agent's own.
	noCombiner := localDNSAgentWith(t, localDNSSignerID, "127.0.0.1:53", "combiner", false, "api")
	if noCombiner.Bridge.DNSTransport == nil {
		t.Error("an api-only agent with a signer and no combiner has no DNS transport")
	}
	neither := localDNSAgentWith(t, "", "", "combiner", false, "api")
	if neither.Bridge.DNSTransport != nil {
		t.Error("an api-only agent with neither a signer nor a combiner has a DNS transport")
	}
	defaultName := localDNSAgentWith(t, "", "", "combiner", true, "api")
	if defaultName.Bridge.DNSTransport == nil {
		t.Error("an api-only agent whose combiner is configured with no identity has no DNS transport")
	}
	noCombinerBoth := localDNSAgentWith(t, localDNSSignerID, "127.0.0.1:53", "combiner", false, "api", "dns")
	for _, tc := range []struct {
		name  string
		agent *peerEnv
		peer  string
		want  bool
	}{
		{"api-only, no combiner", noCombiner, "combiner.", false},
		{"api-only, no combiner", noCombiner, "COMBINER", false},
		{"api-only, no combiner", noCombiner, localDNSSignerID, true},
		{"api-only, neither", neither, "combiner.", false},
		{"api-only, neither", neither, localDNSSignerID, false},
		{"api-only, combiner with no identity", defaultName, "combiner.", true},
		{"api-only, combiner with no identity", defaultName, "COMBINER", true},
		{"api+dns, no combiner", noCombinerBoth, "combiner.", true},
	} {
		if got := tc.agent.Bridge.dnsWith(tc.peer); got != tc.want {
			t.Errorf("%s: dnsWith(%q) = %v, want %v", tc.name, tc.peer, got, tc.want)
		}
	}

	if got := chunkNotifySender("6981284f." + localDNSSignerID); got != localDNSSignerID {
		t.Errorf("chunkNotifySender = %q, want %q", got, localDNSSignerID)
	}
	if got := chunkNotifySender("6981284f."); got != "" {
		t.Errorf("chunkNotifySender of a name with no sender = %q, want none", got)
	}
}

// An agent without the DNS mechanism hands a zone over to its signer: the
// hand-over goes over DNS and reaches the signer as a KEYSTATE "acting".
// Before, the agent had no DNS transport and the hand-over was never sent.
func TestAnAgentWithoutDNSHandsAZoneOverToItsSigner(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	signer := localDNSSigner(t)
	signer.Bridge.StartIncomingMessageRouter(ctx)
	addr := serveDNSOn(t, func(w dns.ResponseWriter, r *dns.Msg) {
		_ = signer.Bridge.ChunkHandler.RouteViaRouter(ctx, r.Question[0].Name, r, w)
	})
	agent := localDNSAgent(t, addr, "api")

	zone := "handed.local-dns.example."
	handover := &ActingHandover{Zone: zone, Serial: 7, Newest: 7, Digest: "d7", Made: time.Now()}
	if _, err := agent.Bridge.sendActingToSigner(ZoneName(zone), &ZoneUpdate{Acting: handover}, "d1"); err != nil {
		t.Fatalf("the hand-over to the signer: %v", err)
	}
	sig, ok := recvWithin(signer.MsgQs.KeystateSignal, integTestTimeout)
	if !ok {
		t.Fatal("the hand-over did not reach the signer")
	}
	if sig.Signal != "acting" || sig.Zone != zone || sig.SenderID != localDNSAgentID || sig.Acting == nil || sig.Acting.Serial != 7 {
		t.Fatalf("the signer has %+v, want the agent's hand-over of %s at serial 7", sig, zone)
	}
}

// An agent hears its signer over DNS whatever its mechanisms: the signer's
// key inventory reaches it. Another agent's NOTIFY reaches it only with the
// DNS mechanism. Without it the NOTIFY is refused before it is read, though
// the agent authorizes that agent.
func TestAnAgentWithoutDNSHearsItsSignerAndNoOtherAgent(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mechanisms []string
		otherHeard bool
	}{
		{"api only", []string{"api"}, false},
		{"api and dns", []string{"api", "dns"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			agent := localDNSAgent(t, "127.0.0.1:53", tc.mechanisms...)
			agent.Bridge.StartIncomingMessageRouter(ctx)
			host, port := parseHostPort(serveDNSOn(t, func(w dns.ResponseWriter, r *dns.Msg) {
				_ = agent.Bridge.chunkNotify(ctx, &tdns.DnsNotifyRequest{ResponseWriter: w, Msg: r, Qname: r.Question[0].Name})
			}), 53)
			agentAt := func(t *testing.T) *transport.Peer {
				p := transport.NewPeer(localDNSAgentID)
				setDNSCarrier(t, p, &transport.Address{Host: host, Port: port, Transport: "udp"})
				return p
			}

			signer := localDNSSigner(t)
			zone := "heard.local-dns.example."
			sctx, scancel := context.WithTimeout(ctx, integTestTimeout)
			defer scancel()
			resp, err := signer.Bridge.sendKeystate(sctx, agentAt(t), &PeerKeystateRequest{
				SenderID: localDNSSignerID, Zone: zone, Signal: "inventory", Timestamp: time.Now()})
			if err != nil || !resp.Accepted {
				t.Fatalf("the signer's inventory: resp %+v, err %v", resp, err)
			}
			inv, ok := recvWithin(agent.MsgQs.KeystateInventory, integTestTimeout)
			if !ok {
				t.Fatal("the signer's inventory did not reach the agent")
			}
			if inv.Zone != zone || inv.SenderID != localDNSSignerID {
				t.Fatalf("the agent has %+v, want the signer's inventory of %s", inv, zone)
			}

			other := newPeer(t, localDNSOtherID, "edns0", &integEnvConfig{ControlZoneIsIdentity: true})
			pctx, pcancel := context.WithTimeout(ctx, integTestTimeout)
			defer pcancel()
			_, err = other.Bridge.DNSTransport.Ping(pctx, agentAt(t), &transport.PingRequest{
				SenderID: localDNSOtherID, Nonce: "0123456789abcdef", Timestamp: time.Now()})
			switch {
			case tc.otherHeard && err != nil:
				t.Fatalf("the other agent's ping over DNS: %v", err)
			case !tc.otherHeard && (err == nil || !strings.Contains(err.Error(), "rcode REFUSED")):
				t.Fatalf("the other agent's ping over DNS: err %v, want REFUSED", err)
			}
		})
	}
}

// An agent without the DNS mechanism beats its signer over DNS, as its infra
// beat loop does: the beat is eligible for DNS because the peer is its own
// signer.
func TestAnAgentWithoutDNSBeatsItsSigner(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	signer := localDNSSigner(t)
	signer.Bridge.StartIncomingMessageRouter(ctx)
	addr := serveDNSOn(t, func(w dns.ResponseWriter, r *dns.Msg) {
		_ = signer.Bridge.ChunkHandler.RouteViaRouter(ctx, r.Question[0].Name, r, w)
	})
	agent := localDNSAgent(t, addr, "api")

	// the signer as an agent registers it (InitializeSignerAsPeer)
	infra := &Agent{Peer: hsync.NewPeer(hsync.PeerID(localDNSSignerID))}
	infra.DnsMethod, infra.IsInfraPeer = true, true
	agent.Registry.S.Set(AgentId(localDNSSignerID), infra)
	host, port := parseHostPort(addr, 53)
	speer := agent.Bridge.PeerRegistry.GetOrCreate(localDNSSignerID)
	setDNSCarrier(t, speer, &transport.Address{Host: host, Port: port, Transport: "udp"})
	speer.SetMechanismState("DNS", transport.PeerStateOperational, "signer infra peer")

	bctx, bcancel := context.WithTimeout(ctx, integTestTimeout)
	defer bcancel()
	resp, err := agent.Bridge.SendBeatWithFallback(bctx, infra, 1)
	if err != nil || resp == nil {
		t.Fatalf("the beat to the signer: resp %+v, err %v", resp, err)
	}
}

// An agent without the DNS mechanism sends no application message over DNS to
// a peer that is not its own signer or combiner, whatever path asks for it (an
// operator's inject, a STATUS-UPDATE): its DNS transport is for those two. With
// the mechanism the same send goes. The other end is a signer's bridge, which
// takes a KEYSTATE, and not this agent's signer.
func TestAnAgentWithoutDNSSendsNoAppMessageToAnotherPeerOverDNS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	other := newPeer(t, localDNSOtherID, "edns0", &integEnvConfig{Role: roleSigner, ControlZoneIsIdentity: true, AuthorizedPeers: []string{localDNSAgentID}})
	other.Bridge.StartIncomingMessageRouter(ctx)
	host, port := parseHostPort(serveDNSOn(t, func(w dns.ResponseWriter, r *dns.Msg) {
		_ = other.Bridge.ChunkHandler.RouteViaRouter(ctx, r.Question[0].Name, r, w)
	}), 53)
	zone := "sent.local-dns.example."
	for _, tc := range []struct {
		name       string
		mechanisms []string
		sent       bool
	}{
		{"api only", []string{"api"}, false},
		{"api and dns", []string{"api", "dns"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent := localDNSAgent(t, "127.0.0.1:53", tc.mechanisms...)
			otherAt := transport.NewPeer(localDNSOtherID)
			setDNSCarrier(t, otherAt, &transport.Address{Host: host, Port: port, Transport: "udp"})
			sctx, scancel := context.WithTimeout(ctx, integTestTimeout)
			defer scancel()
			_, err := agent.Bridge.sendKeystate(sctx, otherAt, injectKeystateRequest(localDNSAgentID, zone))
			switch {
			case tc.sent && err != nil:
				t.Fatalf("the KEYSTATE over DNS: %v", err)
			case !tc.sent && (err == nil || !strings.Contains(err.Error(), "not enabled")):
				t.Fatalf("the KEYSTATE over DNS: err %v, want it refused here", err)
			}
			_, heard := recvWithin(other.MsgQs.KeystateInventory, 200*time.Millisecond)
			if heard != tc.sent {
				t.Fatalf("the other peer heard the KEYSTATE: %v, want %v", heard, tc.sent)
			}
		})
	}
}

// localDNSZoneRecords are a zone's instructions with the agent localDNSAgentID
// as provider us and p2, both servers, and signers= as given.
func localDNSZoneRecords(signers string) []string {
	return []string{
		`3600 IN HSYNC3 ON us ` + localDNSAgentID + ` .`,
		`3600 IN HSYNC3 ON p2 agent.p2.example. .`,
		`3600 IN HSYNCPARAM serial="5" servers="us,p2" signers="` + signers + `"`,
	}
}

// A signer withholds a zone at its first load until its agent hands it over,
// or says that it has no copy (plan S18b). An agent without the DNS mechanism
// says either over DNS, the only mechanism its signer speaks, and the signer
// then releases the zone: it signs it, or relays its copy. Before, that agent
// had no DNS transport and nothing reached its signer, so the zone stayed
// withheld, and the agent, which takes the zone from that signer, never had a
// copy to hand over.
func TestAnAgentWithoutDNSHasItsSignerReleaseAWithheldZone(t *testing.T) {
	for _, tc := range []struct {
		name     string
		zone     string
		signers  string // in the signer's copy, and in a hand-over
		handOver bool   // the agent hands the zone over; otherwise it has no copy
		signs    bool
	}{
		{"no copy, the signer signs", "signs.nocopy.local-dns.example.", "us,p2", false, true},
		{"no copy, the signer relays", "relays.nocopy.local-dns.example.", "p2", false, false},
		{"a hand-over", "handed.withheld.local-dns.example.", "us,p2", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := localDNSZoneRecords(tc.signers)
			r := newSignerRig(t, tc.zone, records...)
			r.conf.SetMpConfig(&MultiProviderConf{Role: "signer", Identity: localDNSSignerID, Agents: []*PeerConf{{Identity: localDNSAgentID}}})
			r.firstLoad(t, records...)
			r.roleTurn()
			if !r.mpzd.Withheld() || len(r.started) != 0 {
				t.Fatalf("handed nothing, and no word from its agent: withheld %v, started %v; want it withheld", r.mpzd.Withheld(), r.started)
			}

			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			signer := localDNSSigner(t)
			signer.Bridge.StartIncomingMessageRouter(ctx)
			addr := serveDNSOn(t, func(w dns.ResponseWriter, req *dns.Msg) {
				_ = signer.Bridge.ChunkHandler.RouteViaRouter(ctx, req.Question[0].Name, req, w)
			})
			agent := localDNSAgent(t, addr, "api")
			// the agent's tracker of its signer, as startHandovers makes it
			ts := newHandoverTracker(AgentId(localDNSAgentID), agent.Bridge.sendActingToSigner)
			ts.toSigner = true
			if tc.handOver {
				ts.handOver(handoverFor(t, tc.zone, records...))
			} else {
				ts.noCopy(tc.zone)
			}

			sig, ok := recvWithin(signer.MsgQs.KeystateSignal, integTestTimeout)
			if !ok {
				t.Fatal("the agent's word did not reach its signer over DNS")
			}
			if sig.Signal != "acting" || sig.SenderID != localDNSAgentID || sig.Acting == nil || sig.Acting.NoCopy == tc.handOver {
				t.Fatalf("the signer has %+v, want the agent's KEYSTATE \"acting\" (no copy: %v)", sig, !tc.handOver)
			}
			// as the signer's message handler takes it, and its turn of the
			// zone's role follows. SignerMsgHandler passes an "acting" signal
			// with a sender, as checked above, to signerTakeHandover unchanged;
			// the test calls it itself, since the rig's conf is not the signer
			// bridge's. Should the handler come to filter or change the signal
			// first, this test does not see it.
			r.conf.signerTakeHandover(sig)
			if _, held := actingHeld.Load().get(tc.zone); held != tc.handOver {
				t.Errorf("the signer holds a hand-over: %v, want %v", held, tc.handOver)
			}
			r.roleTurn()
			if r.mpzd.Withheld() {
				t.Fatal("the agent's word reached the signer, and the zone is still withheld")
			}
			if signed := len(r.started) == 1; signed != tc.signs || !r.mpzd.Ready {
				t.Errorf("released: started %v, Ready %v; want it signing %v", r.started, r.mpzd.Ready, tc.signs)
			}
			if d := r.mpzd.MP.MPdata; d == nil || d.WeAreSigner != tc.signs {
				t.Errorf("released, the signer's data is %+v; want it a signer %v", d, tc.signs)
			}
		})
	}
}
