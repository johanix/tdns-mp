/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdnsmp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

// SetupAgentAutoZone creates the agent's identity zone and returns it held:
// the transaction it returns keeps the zone unpublished (queries SERVFAIL,
// transfers refused) until SetupAgent has queued every transport record and
// commits it, so the zone's first serial is the complete identity and never
// SOA and NS alone (tdns #653). The signing pass below runs under that hold:
// it stages the keys and the signatures and installs nothing, and the commit's
// publish is the one that signs and installs the first snapshot.
//
// The zone is registered before this returns, so the options, notify targets
// and transfer ACL set here are set on a registered zone, as before.
func (conf *Config) SetupAgentAutoZone(ctx context.Context, zonename string) (*tdns.ZoneData, tdns.TxID, error) {
	lgAgent.Info("creating a minimal auto zone, held until its records are in", "zone", zonename)

	mp := conf.MpConfig()
	// The notified secondaries are granted transfer below, and the transfer
	// ACL takes addresses: refuse a notify target that is not an IP literal
	// before creating anything, rather than NOTIFY a secondary that will then
	// be denied the transfer.
	notify := tdns.NormalizeAddresses(mp.Local.Notify)
	for _, addr := range notify {
		if hostPrefix(addr) == "" {
			return nil, "", fmt.Errorf("SetupAgentAutoZone: multi-provider.local.notify entry %q is not an IP address[:port]; the identity zone's transfer ACL needs an address", addr)
		}
	}

	var zd *tdns.ZoneData
	var txid tdns.TxID
	var err error
	if len(mp.Local.Nameservers) > 0 {
		nsNames := make([]string, len(mp.Local.Nameservers))
		for i, ns := range mp.Local.Nameservers {
			nsNames[i] = dns.Fqdn(ns)
		}
		zd, txid, err = conf.Config.Internal.KeyDB.CreateAutoZoneHeld(zonename, nil, nsNames)
	} else {
		addrs, findErr := conf.Config.FindDnsEngineAddrs()
		if findErr != nil {
			return nil, "", fmt.Errorf("SetupAgentAutoZone: failed to find nameserver addresses: %v", findErr)
		}
		zd, txid, err = conf.Config.Internal.KeyDB.CreateAutoZoneHeld(zonename, addrs, nil)
	}
	if err != nil {
		return nil, "", fmt.Errorf("SetupAgentAutoZone: failed to create minimal auto zone for agent identity %q: %v", zonename, err)
	}
	zd.Options[tdns.OptAllowUpdates] = true
	// Wire SyncQ on the MPZoneData wrapper (SyncQ moved from tdns.ZoneData to MPZoneData)
	if mpzd, ok := Zones.Get(zonename); ok {
		mpzd.SyncQ = conf.InternalMp.SyncQ
	}

	// Check for local notify configuration and set downstream targets.
	// tdns keeps the NOTIFY targets in zd.Notify ([]PeerConf) and uses
	// zd.Downstreams as the provide-xfr ACL (empty => deny); before the
	// re-pin Downstreams WAS the notify list and transfers were not
	// ACL-gated per zone, so the notified secondaries are also granted
	// transfer access here to keep the auto zone transferable (every entry
	// is an IP literal, checked above).
	if len(notify) > 0 {
		for _, addr := range notify {
			zd.Notify = append(zd.Notify, tdns.PeerConf{Addr: addr, Key: tdns.NOKEY})
			zd.Downstreams = append(zd.Downstreams, tdns.AclEntry{Prefix: hostPrefix(addr), Key: tdns.NOKEY})
		}
		lgAgent.Debug("setting downstream notify targets", "zone", zonename, "notify", zd.Notify, "downstreams", zd.Downstreams)
	}

	// Agent auto zone needs to be signed
	zd.Options[tdns.OptOnlineSigning] = true
	if tmp, exists := conf.Config.Internal.DnssecPolicies["default"]; !exists {
		return nil, "", fmt.Errorf("SetupAgentAutoZone: DnssecPolicy 'default' not defined")
	} else {
		zd.DnssecPolicy = &tmp
	}

	// Under the hold: keys and signatures are staged, nothing is installed.
	_, err = zd.SignZone(ctx, conf.Config.Internal.KeyDB, true)
	if err != nil {
		return nil, "", fmt.Errorf("SetupAgentAutoZone: failed to sign zone: %v", err)
	}

	// With a parentsync: block configured the identity zone is a child of
	// its parent like any other zone this daemon is primary for: it
	// publishes CDS from its keys and hands its DS to the parent through the
	// schemes the parent advertises (DSYNC). Without one it stays an island
	// whose TLSA no validating resolver will trust. Finding the parent and its
	// DSYNC records takes the resolver: with imrengine off the sync could never
	// start, so the zone stays an island and the log says why.
	//
	// The option is set here; the work starts after the commit
	// (startIdentityParentSync): a CDS written there is synthesised from the
	// published apex and the SIG(0) key preparation reads it too, and a held
	// zone has no snapshot to read.
	if conf.identityZoneParentSync() {
		zd.Options[tdns.OptParentSync] = true
	} else if len(conf.Config.ParentSync.Schemes) > 0 {
		lgAgent.Warn("identity zone: parentsync is configured but imrengine is not active; the zone's delegation will not be synced", "zone", zonename)
	}

	// Renewal. tdns registers a zone for periodic re-signing when its config
	// carries a signing option; this zone has none (it is built here), so it
	// is put on the resigner's watchlist explicitly. The engine that renews it
	// is started in StartMPAgent and in StartMPAuditor, the two starts that
	// set an identity up; without it the zone was signed once and never
	// renewed.
	zd.KeepRenewed()

	return zd, txid, nil
}

// identityCommitTimeout bounds the wait for the commit's answer. The commit
// travels the update queue behind the identity's records and publishes in the
// updater's goroutine, so the answer follows within the time those take; tdns
// releases or fails a hold that outlives its own limit of the same length.
const identityCommitTimeout = 30 * time.Second

// commitIdentityZone commits the identity zone's creation transaction the way
// its records travelled: through the update queue, behind them, with a Resp.
// The zone is not Ready, so the commit's publish happens in the updater's
// goroutine and the answer says whether the first snapshot is installed. On
// success the gate the first hello waits on opens.
func (conf *Config) commitIdentityZone(ctx context.Context, zd *tdns.ZoneData, txid tdns.TxID) error {
	q := conf.Config.Internal.KeyDB.UpdateQ
	if q == nil {
		return fmt.Errorf("commitIdentityZone: KeyDB.UpdateQ is nil")
	}
	resp := make(chan tdns.ZoneUpdateResult, 1)
	// The send waits for the queue: a commit that gave up would leave the zone
	// held and failing closed.
	select {
	case q <- tdns.UpdateRequest{Cmd: tdns.UpdateCmdTxCommit, ZoneName: zd.ZoneName, TxID: txid, Resp: resp}:
	case <-ctx.Done():
		return fmt.Errorf("commitIdentityZone: %w before the commit of %s was queued", ctx.Err(), zd.ZoneName)
	}
	select {
	case res := <-resp:
		if res.Err != nil {
			return fmt.Errorf("identity zone %s was not published: %w", zd.ZoneName, res.Err)
		}
	case <-time.After(identityCommitTimeout):
		return fmt.Errorf("identity zone %s: no answer to its commit within %v", zd.ZoneName, identityCommitTimeout)
	case <-ctx.Done():
		return fmt.Errorf("commitIdentityZone: %w while waiting for the commit of %s", ctx.Err(), zd.ZoneName)
	}
	zd.Lock()
	serial := zd.CurrentSerial
	zd.Unlock()
	lgAgent.Info("identity zone published as one serial", "zone", zd.ZoneName, "serial", serial)
	conf.InternalMp.IdentityReady.Publish()
	return nil
}

// startIdentityParentSync starts the identity zone's delegation sync, once
// the zone is published, and publishes the zone's CDS first where nothing
// else does: both read the zone's apex through accessors that need it Ready,
// which a held zone is not.
//
// Where tdns's DS engine runs (the agent) the CDS is the engine's to write,
// as for any zone tdns signs: from the keys' ds column, at the key state
// worker's next tick, and before a NOTIFY(CDS) goes out. A CDS written here
// as well would be a second writer with another rule, every SEP key of the
// served DNSKEY RRset, and the two differ whenever the zone holds a KSK that
// is published or retired: the zone would serve one set and then the other.
//
// Where no DS engine runs (the auditor) the CDS is published here, a serial
// of its own, after the one that carries the identity; the parent, not
// discovery, is what reads it. A publish that succeeds comes before the
// delegation sync starts. One that fails leaves the CDS owed: nothing else
// publishes this CDS, so the sync tries it again at the start of each of
// its rounds, and, should the parent be in sync while it is still owed,
// goes on trying it alone until it is published (publishOwedIdentityCds).
// The sync is not held up for it: the UPDATE and API schemes do not read
// the CDS.
//
// The CDS write and the SIG(0) key preparation never run together: after
// this start both happen only in the sync's own goroutine, the key in the
// round that queues the setup, after that round's CDS retry and its look at
// the parent. Both write the key store (the updater persists the CDS update
// there), and the key store takes one transaction at a time and refuses a
// second rather than wait for it. With the CDS queued and not waited for,
// the two ran together and one of them lost: either the update was refused
// and the zone published no CDS, or no key was generated and the setup was
// queued without one.
func (conf *Config) startIdentityParentSync(ctx context.Context, zd *tdns.ZoneData) {
	if !zd.Options[tdns.OptParentSync] {
		return
	}
	cdsOwed := conf.publishIdentityCdsAtStart(ctx, zd)
	go conf.syncIdentityDelegation(ctx, zd, cdsOwed)
}

// publishIdentityCdsAtStart is startIdentityParentSync's CDS publish, where no
// DS engine writes the CDS. It reports whether the CDS is still owed: the
// publish failed, and the delegation sync tries it again.
func (conf *Config) publishIdentityCdsAtStart(ctx context.Context, zd *tdns.ZoneData) bool {
	// A role that runs the DS engine made its queue at its start
	// (ensureDSEngineQueue).
	if zd.KeyDB != nil && zd.KeyDB.DSEngineQ != nil {
		return false
	}
	if err := conf.publishIdentityCds(ctx, zd); err != nil {
		lgAgent.Warn("identity zone: could not publish CDS; the delegation sync tries again", "zone", zd.ZoneName, "err", err)
		return true
	}
	return false
}

// publishIdentityCds publishes the CDS for the SEP keys of the zone's served
// DNSKEY RRset, as PublishCdsRRs does, and returns once the zone serves it.
// For a role without a DS engine only (startIdentityParentSync).
func (conf *Config) publishIdentityCds(ctx context.Context, zd *tdns.ZoneData) error {
	if hook := conf.InternalMp.identityCds; hook != nil {
		return hook(ctx, zd)
	}
	cds, err := zd.SynthesizeCdsRRs()
	if err != nil {
		return err
	}
	if len(cds) == 0 {
		return nil
	}
	return zd.PublishCDSAndWait(ctx, zd.KeyDB, cds)
}

// publishApiTransport publishes HTTPS transport records (URI, address, TLSA, SVCB)
// for the agent identity zone. Called directly for auto zones or via OnFirstLoad for config zones.
func (conf *Config) publishApiTransport(zd *tdns.ZoneData) error {
	mp := conf.MpConfig()
	identity := mp.Identity
	lgAgent.Info("publishing URI record for API transport", "agent", identity)

	// Publish _https._tcp URI record
	uristr := strings.Replace(mp.Api.BaseUrl, "{TARGET}", identity, 1)
	uristr = strings.Replace(uristr, "{PORT}", fmt.Sprintf("%d", mp.Api.Port), 1)
	uri, err := url.Parse(uristr)
	if err != nil {
		return fmt.Errorf("publishApiTransport: failed to parse base URL: %q", uristr)
	}
	host, _, err := net.SplitHostPort(uri.Host)
	if err != nil {
		host = uri.Host
	}
	lgAgent.Debug("publishing _https._tcp URI record", "agent", identity, "target", host)

	err = zd.PublishUriRR("_https._tcp."+identity, identity, mp.Api.BaseUrl, mp.Api.Port)
	if err != nil {
		return fmt.Errorf("publishApiTransport: failed to publish URI record: %v", err)
	}
	lgAgent.Debug("published URI record", "agent", identity)

	for _, addr := range mp.Api.Addresses.Publish {
		err = zd.PublishAddrRR(host, addr)
		if err != nil {
			return fmt.Errorf("publishApiTransport: failed to publish address record for %s %s: %v", host, addr, err)
		}
	}
	lgAgent.Debug("published address records", "agent", identity)

	err = zd.PublishTlsaRR(host, mp.Api.Port, mp.Api.CertData)
	if err != nil {
		return fmt.Errorf("publishApiTransport: failed to publish TLSA record: %v", err)
	}
	lgAgent.Debug("published TLSA record", "agent", identity)

	var value []dns.SVCBKeyValue
	var ipv4hint, ipv6hint []net.IP

	for _, addr := range mp.Api.Addresses.Publish {
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			ipv4hint = append(ipv4hint, ip)
		} else {
			ipv6hint = append(ipv6hint, ip)
		}
	}

	if mp.Api.Port != 0 {
		value = append(value, &dns.SVCBPort{Port: mp.Api.Port})
	}
	if len(ipv4hint) > 0 {
		value = append(value, &dns.SVCBIPv4Hint{Hint: ipv4hint})
	}
	if len(ipv6hint) > 0 {
		value = append(value, &dns.SVCBIPv6Hint{Hint: ipv6hint})
	}

	err = zd.PublishSvcbRR(host, mp.Api.Port, value)
	if err != nil {
		return fmt.Errorf("publishApiTransport: failed to publish SVCB record: %v", err)
	}
	lgAgent.Debug("published SVCB record for API transport", "agent", identity)

	return nil
}

// publishDnsTransport publishes DNS transport records (URI, address, KEY, JWK, SVCB)
// for the agent identity zone. Called directly for auto zones or via OnFirstLoad for config zones.
func (conf *Config) publishDnsTransport(zd *tdns.ZoneData) error {
	mp := conf.MpConfig()
	identity := dns.Fqdn(mp.Identity)
	lgAgent.Info("publishing DNS transport records", "agent", identity)

	uristr := strings.Replace(mp.Dns.BaseUrl, "{TARGET}", identity, 1)
	uristr = strings.Replace(uristr, "{PORT}", fmt.Sprintf("%d", mp.Dns.Port), 1)
	uri, err := url.Parse(uristr)
	if err != nil {
		return fmt.Errorf("publishDnsTransport: failed to parse base URL: %q", uristr)
	}

	lgAgent.Debug("parsed DNS transport URI", "uri", uri, "host", uri.Host)
	host, _, err := net.SplitHostPort(uri.Host)
	if err != nil {
		host = uri.Host
	}
	lgAgent.Debug("publishing _dns._tcp URI record", "agent", identity, "target", host)

	err = zd.PublishUriRR("_dns._tcp."+identity, identity, mp.Dns.BaseUrl, mp.Dns.Port)
	if err != nil {
		return fmt.Errorf("publishDnsTransport: failed to publish URI record: %v", err)
	}
	lgAgent.Debug("published DNS URI record", "agent", identity)

	for _, addr := range mp.Dns.Addresses.Publish {
		err = zd.PublishAddrRR(host, addr)
		if err != nil {
			return fmt.Errorf("publishDnsTransport: failed to publish address record for %s %s: %v", host, addr, err)
		}
	}
	lgAgent.Debug("published address records", "agent", identity)

	publishName := "dns." + identity
	err = AgentJWKKeyPrep(zd, publishName, NewHsyncDB(zd.KeyDB), mp)
	if err != nil {
		lgAgent.Warn("failed to publish JWK record, continuing without JWK", "err", err)
	} else {
		lgAgent.Debug("published JWK record", "name", publishName)
	}

	var value []dns.SVCBKeyValue
	var ipv4hint, ipv6hint []net.IP

	for _, addr := range mp.Dns.Addresses.Publish {
		ip := net.ParseIP(addr)
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			ipv4hint = append(ipv4hint, ip)
		} else {
			ipv6hint = append(ipv6hint, ip)
		}
	}

	if mp.Dns.Port != 0 {
		value = append(value, &dns.SVCBPort{Port: mp.Dns.Port})
	}
	if len(ipv4hint) > 0 {
		value = append(value, &dns.SVCBIPv4Hint{Hint: ipv4hint})
	}
	if len(ipv6hint) > 0 {
		value = append(value, &dns.SVCBIPv6Hint{Hint: ipv6hint})
	}

	err = zd.PublishSvcbRR(host, mp.Dns.Port, value)
	if err != nil {
		return fmt.Errorf("publishDnsTransport: failed to publish SVCB record: %v", err)
	}
	lgAgent.Debug("published SVCB record for DNS transport", "agent", identity)

	return nil
}

func (conf *Config) SetupAgent(ctx context.Context, all_zones []string) error {
	lgAgent.Debug("SetupAgent enter", "zones", all_zones)

	mp := conf.MpConfig()
	if len(mp.Api.Addresses.Listen) == 0 && len(mp.Dns.Addresses.Listen) == 0 {
		lgAgent.Error("neither API nor DNS addresses set in config file")
		return errors.New("SetupAgent: neither API nor DNS addresses set in config file")
	}

	// Ensure identity is FQDN
	mp.Identity = dns.Fqdn(mp.Identity)

	// Determine if agent identity zone is an auto zone or a config-defined zone.
	// The identity is folded at config load (#287); a config-defined zone is
	// named as the config writes it, and Zones has it under that name.
	identityZone := mp.Identity
	i := slices.IndexFunc(all_zones, func(z string) bool { return sameName(z, mp.Identity) })
	isAutoZone := i < 0
	if !isAutoZone {
		identityZone = all_zones[i]
	}
	var autoZd *tdns.ZoneData
	var autoTx tdns.TxID

	// Create auto zone for agent identity if needed. It comes back held, and
	// is committed below once the transport records are queued. An error exit
	// between the two ends the daemon's start, so no held zone outlives it.
	if isAutoZone {
		var err error
		autoZd, autoTx, err = conf.SetupAgentAutoZone(ctx, mp.Identity)
		if err != nil {
			return fmt.Errorf("SetupAgent: failed to create auto zone for agent identity %q: %v",
				mp.Identity, err)
		}
	}

	// Determine which transports need setup
	apiSupported := slices.Contains(mp.SupportedMechanisms, "api")
	wantApi := apiSupported && len(mp.Api.Addresses.Publish) > 0
	dnsSupported := slices.Contains(mp.SupportedMechanisms, "dns")
	wantDns := dnsSupported && len(mp.Dns.Addresses.Publish) > 0

	// Load and verify API certificate if API transport is configured
	if wantApi {
		certFile := mp.Api.CertFile
		keyFile := mp.Api.KeyFile

		if certFile == "" || keyFile == "" {
			return errors.New("SetupAgent: API transport defined, but cert or key file not set")
		}

		certPEM, err := os.ReadFile(certFile)
		if err != nil {
			return fmt.Errorf("SetupAgent: error reading cert file: %v", err)
		}

		keyPEM, err := os.ReadFile(keyFile)
		if err != nil {
			return fmt.Errorf("SetupAgent: error reading key file: %v", err)
		}

		mp.Api.CertData = string(certPEM)
		mp.Api.KeyData = string(keyPEM)

		block, _ := pem.Decode(certPEM)
		if block == nil {
			return fmt.Errorf("SetupAgent: failed to parse certificate PEM")
		}

		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("SetupAgent: failed to parse certificate: %v", err)
		}

		// The identity is folded at config load; the CN is as issued.
		if !sameName(cert.Subject.CommonName, mp.Identity) {
			return fmt.Errorf("SetupAgent: certificate CN %q does not match agent identity %q",
				cert.Subject.CommonName, mp.Identity)
		}

		lgAgent.Info("client certificate loaded", "subject", cert.Subject.CommonName,
			"notBefore", cert.NotBefore, "notAfter", cert.NotAfter)
	}

	if isAutoZone {
		// The records are queued on the held zone, and the commit follows them
		// through the same queue: the first snapshot has them all, and the
		// first hello leaves only once it is installed.
		if wantApi {
			if err := conf.publishApiTransport(autoZd); err != nil {
				return fmt.Errorf("SetupAgent: failed to publish API transport: %v", err)
			}
		}
		if wantDns {
			if err := conf.publishDnsTransport(autoZd); err != nil {
				return fmt.Errorf("SetupAgent: failed to publish DNS transport: %v", err)
			}
		}
		if err := conf.commitIdentityZone(ctx, autoZd, autoTx); err != nil {
			return fmt.Errorf("SetupAgent: %v", err)
		}
		conf.startIdentityParentSync(ctx, autoZd)
	} else {
		// A config-defined identity zone publishes its transport records when
		// it loads, one at a time, as before (step 2 is the auto zone). The
		// hello gate opens from the last of its first-load callbacks, below:
		// after the zone is served and its records are queued, which is the
		// best this path knows; whether they are published yet it cannot tell.
		zdp, ok := Zones.Get(identityZone)
		if !ok {
			return fmt.Errorf("SetupAgent: config zone %q not found in Zones", identityZone)
		}
		// The zone this daemon builds becomes a parentsync child
		// (SetupAgentAutoZone). One from the config is one only if its config
		// gives it the option, which it keeps, and is then synced (below, and
		// configIdentityZoneSyncedHere); without it, an operator who
		// configured parentsync: is told so here, once, at the start.
		conf.warnConfigIdentityZoneNotSynced(zdp.ZoneData)
		syncedHere := conf.configIdentityZoneSyncedHere(zdp.ZoneData)
		// Under the zone's lock, as tdns drains OnFirstLoad: the refresh
		// engine runs already (both roles start it before SetupAgent), and
		// a drain between two unlocked appends could take the slice and
		// clear the callbacks appended after.
		zdp.Lock()
		if wantApi {
			zdp.OnFirstLoad = append(zdp.OnFirstLoad, func(zd *tdns.ZoneData) {
				if err := conf.publishApiTransport(zd); err != nil {
					lgAgent.Error("publishApiTransport failed in OnFirstLoad", "zone", zd.ZoneName, "err", err)
				}
			})
		}
		if wantDns {
			zdp.OnFirstLoad = append(zdp.OnFirstLoad, func(zd *tdns.ZoneData) {
				if err := conf.publishDnsTransport(zd); err != nil {
					lgAgent.Error("publishDnsTransport failed in OnFirstLoad", "zone", zd.ZoneName, "err", err)
				}
			})
		}
		zdp.OnFirstLoad = append(zdp.OnFirstLoad, func(zd *tdns.ZoneData) {
			lgAgent.Info("identity zone loaded and its transport records queued; the first hello may leave", "zone", zd.ZoneName)
			conf.InternalMp.IdentityReady.Publish()
		})
		if syncedHere {
			// Off the refresh engine's loop, which drains OnFirstLoad: the
			// auditor's CDS publish waits for the zone to serve it.
			zdp.OnFirstLoad = append(zdp.OnFirstLoad, func(zd *tdns.ZoneData) {
				go conf.startIdentityParentSync(ctx, zd)
			})
		}
		zdp.Unlock()
	}

	lgAgent.Debug("SetupAgent exit")
	return nil
}

// AgentSig0KeyPrep makes sure an identity zone holds the SIG(0) key that the
// DSYNC UPDATE scheme signs with, and publishes its KEY. The key is named after
// the zone: SendDelegationUpdate and the parent-side bootstrap both look it up
// under the zone name. It is prepared only for a parentsync child that may use
// UPDATE; any other zone has no use for it. The algorithm is
// parentsync.update.keygen.algorithm, the one DelegationSyncSetup generates with.
func AgentSig0KeyPrep(zd *tdns.ZoneData, ps tdns.ParentSyncConf, hdb *HsyncDB) error {
	if !identityZoneUsesUpdate(zd, ps.Schemes) {
		return nil
	}
	alg := keygenAlgorithm(ps.Update.Keygen.Algorithm, dns.ED25519)
	if err := zd.Sig0KeyPreparation(zd.ZoneName, alg, hdb.KeyDB); err != nil {
		return err
	}
	lgAgent.Debug("identity zone: SIG(0) key prepared", "zone", zd.ZoneName)
	return nil
}

// identityZoneUsesUpdate reports whether the zone is a parentsync child that
// may reach its parent through the UPDATE scheme, and so needs its SIG(0) key.
func identityZoneUsesUpdate(zd *tdns.ZoneData, schemes []string) bool {
	return zd.Options[tdns.OptParentSync] && slices.ContainsFunc(schemes, func(s string) bool {
		return strings.EqualFold(strings.TrimSpace(s), "update") // not-a-name: a mode keyword
	})
}

// keygenAlgorithm maps a configured algorithm name to its number. An empty name
// means the default; an unknown one is reported and replaced by it.
func keygenAlgorithm(name string, defaultAlg uint8) uint8 {
	if name == "" {
		return defaultAlg
	}
	if alg := dns.StringToAlgorithm[strings.ToUpper(name)]; alg != 0 {
		return alg
	}
	lgAgent.Warn("unknown keygen algorithm, using default", "algorithm", name, "default", dns.AlgorithmToString[defaultAlg])
	return defaultAlg
}

// parentSyncKeygenAlgorithm is parentsync.update.keygen.algorithm for a SIG(0)
// keypair generated where no ParentSyncConf is in hand: leader election, when
// no peer has the zone's key. It reads the installed parentsync: block, which
// tdns folds a deprecated delegationsync.child: into and swaps in on reload.
// The viper key it replaces, delegationsync.child.update.keygen.algorithm,
// found the deprecated spelling only.
func parentSyncKeygenAlgorithm() uint8 {
	return keygenAlgorithm(tdns.ParentSyncConfig().Update.Keygen.Algorithm, dns.ED25519)
}

// AgentJWKKeyPrep publishes a JWK record for the agent's JOSE/HPKE long-term public keys.
func AgentJWKKeyPrep(zd *tdns.ZoneData, publishname string, hdb *HsyncDB, mp *MultiProviderConf) error {
	lgAgent.Info("publishing JWK record", "zone", zd.ZoneName, "name", publishname)

	// Check if JWK publication is disabled
	if zd.Options[tdns.OptDontPublishJWK] {
		lgAgent.Debug("JWK publication disabled by dont-publish-jwk option", "zone", zd.ZoneName)
		return nil
	}

	// Load JOSE private key from config
	privKeyPath := strings.TrimSpace(mp.LongTermJosePrivKey)
	if privKeyPath == "" {
		return fmt.Errorf("AgentJWKKeyPrep: no JOSE key path configured")
	}

	privKeyData, err := os.ReadFile(privKeyPath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("AgentJWKKeyPrep: JOSE key file not found: %q", privKeyPath)
		}
		return fmt.Errorf("AgentJWKKeyPrep: failed to read JOSE key: %w", err)
	}

	// Strip comments from key file
	privKeyData = tdns.StripKeyFileComments(privKeyData)

	// The configured backend parses the key
	backend, err := cryptoBackend(mp)
	if err != nil {
		return fmt.Errorf("AgentJWKKeyPrep: %w", err)
	}
	privKey, err := backend.ParsePrivateKey(privKeyData)
	if err != nil {
		return fmt.Errorf("AgentJWKKeyPrep: failed to parse private key: %w", err)
	}

	// Derive public key from private key
	josePubKey, err := backend.PublicFromPrivate(privKey)
	if err != nil {
		return fmt.Errorf("AgentJWKKeyPrep: failed to derive public key: %w", err)
	}

	// Serialize the JOSE public key to JWK JSON to extract the underlying key
	pubKeyData, err := backend.SerializePublicKey(josePubKey)
	if err != nil {
		return fmt.Errorf("AgentJWKKeyPrep: failed to serialize public key: %w", err)
	}

	// Parse the JWK JSON to extract the underlying ECDSA public key
	var jwk struct {
		Key *ecdsa.PublicKey `json:"-"`
		Kty string           `json:"kty"`
		Crv string           `json:"crv"`
		X   string           `json:"x"`
		Y   string           `json:"y"`
	}
	if err := json.Unmarshal(pubKeyData, &jwk); err != nil {
		return fmt.Errorf("AgentJWKKeyPrep: failed to parse JWK: %w", err)
	}

	// Manually decode the ECDSA coordinates from the JWK
	xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		return fmt.Errorf("AgentJWKKeyPrep: failed to decode X coordinate: %w", err)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil {
		return fmt.Errorf("AgentJWKKeyPrep: failed to decode Y coordinate: %w", err)
	}

	// Reconstruct the ECDSA public key with the correct curve
	var curve elliptic.Curve
	switch jwk.Crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	case "P-521":
		curve = elliptic.P521()
	default:
		return fmt.Errorf("AgentJWKKeyPrep: unsupported JWK curve %q", jwk.Crv)
	}
	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	ecdsaPubKey := &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}

	// Check if HPKE key exists (future support)
	// TODO: Check for HPKE X25519 key when implemented
	hasHPKEKey := false
	use := ""
	if hasHPKEKey {
		use = "sig"
	}

	// Publish the JWK record at the publishname (dns.<identity>)
	err = zd.PublishJWKRR(publishname, ecdsaPubKey, use)
	if err != nil {
		return fmt.Errorf("AgentJWKKeyPrep: failed to publish JWK record: %w", err)
	}

	lgAgent.Info("published JWK record", "name", publishname)
	return nil
}

// hostPrefix turns a notify address (host or host:port) into the single-host
// CIDR that AclEntry.Prefix requires (ValidateACL rejects a bare IP).
// Returns "" when the host is not an IP literal.
func hostPrefix(addr string) string {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	if ip.Is4() {
		return ip.String() + "/32"
	}
	return ip.String() + "/128"
}

// identityZoneParentSync reports whether the identity zone acts as a
// parentsync child: a parentsync: block names at least one scheme, and the
// resolver that finds the parent and its DSYNC records is running.
// syncIdentityDelegation waits for that resolver, so starting it without one
// would wait for a readiness that is never published.
func (conf *Config) identityZoneParentSync() bool {
	imrActive := conf.Config.Imr.Active == nil || *conf.Config.Imr.Active
	return len(conf.Config.ParentSync.Schemes) > 0 && imrActive
}

// configIdentityZoneNotSynced is what the operator is told about an identity
// zone that is listed in the config without the parentsync option while a
// parentsync: block is configured: what is not done for it, what that
// costs, and the ways out.
const configIdentityZoneNotSynced = "identity zone is listed in the config without the parentsync option, so parentsync does not apply to it: " +
	"no CDS is published, no DS is sent to the parent and the delegation is not synced. " +
	"Without a DS at the parent a validating peer does not trust the zone's TLSA. " +
	"Give the zone the parentsync option, leave it out of the config so that the daemon builds it, or install its DS at the parent by hand"

// warnConfigIdentityZoneNotSynced warns that a config-listed identity zone is
// not a parentsync child, when one the daemon builds would have been
// (identityZoneParentSync). The daemon builds its zone a parentsync child
// (tdns-mp #73); a config-listed zone is one only if its config gives it the
// parentsync option, which it keeps (Johan, 2026-11-09). It is then synced,
// by the election on the agent and from its first load on the auditor
// (configIdentityZoneSyncedHere): there is nothing to warn about. Without
// the option it gets none of it, and until #73 nothing said so. The daemon
// keeps running; the zone still serves its transport records.
//
// The warning goes to the log only, once, at the start. It is not put on the
// zone as a ConfigWarning: tdns refuses a manual serial bump for a zone with
// any entry in its error list, and clears a config-listed zone's list at the
// next parse of the configuration, so the entry would change what the
// operator can do with the zone and then vanish at a reload.
func (conf *Config) warnConfigIdentityZoneNotSynced(zd *tdns.ZoneData) {
	if !conf.identityZoneParentSync() || zd.Options[tdns.OptParentSync] {
		return
	}
	lgAgent.Warn(configIdentityZoneNotSynced, "zone", zd.ZoneName)
}

// configIdentityZoneSyncedHere reports whether SetupAgent starts the
// delegation sync of a config-listed identity zone itself, from the zone's
// first load, through the path the daemon-built zone takes
// (startIdentityParentSync): its CDS, then syncIdentityDelegation, which
// asks the parent only once it offers a usable scheme.
//
// That is for a zone whose config gives it the parentsync option, with a
// parentsync: block and the resolver, where no leader election runs: the
// auditor. tdns starts nothing for such a zone in an agent or an auditor:
// SetupZoneSync queues the setup, and the compare at load, only for an
// authoritative server's zone or a multi-provider agent's multi-provider
// zone. On the agent the zone's first load elects (electAtFirstLoad), and
// the elected leader sets up its SIG(0) key and asks for the sync
// (onLeaderElected); a second start here would race that key setup.
func (conf *Config) configIdentityZoneSyncedHere(zd *tdns.ZoneData) bool {
	return zd.Options[tdns.OptParentSync] && conf.identityZoneParentSync() &&
		conf.InternalMp.LeaderElectionManager == nil
}

// identitySyncPace is how syncIdentityDelegation paces its asks, and how
// often it says in the log that they fail.
//
// The first attempts come at a fixed, short interval: right after a cold
// start the parent may not yet see the zone at its nameservers and refuses a
// DS it cannot check, and that passes within minutes. After them the
// interval doubles per attempt up to max and stays there. An ask costs the
// parent a few queries and, while it disagrees, a NOTIFY or an UPDATE, so
// one an hour is cheap however long the parent stays away, and the DS is in
// place within the hour once it is back. tdns's KSK rollover probes a parent
// that offers it no scheme at the same cap.
//
// A sync that keeps failing is logged at warn level at its first refusal,
// at the end of the fast attempts, and then once per remind of waiting. The
// attempts between are logged at debug level: a parent that is away for a
// day leaves a handful of lines in the log, not one per attempt.
//
// A parent that offers no scheme this zone can use is not asked at all: it
// is looked at again once per recheck, at debug level, after one warning
// (parent_offer.go).
type identitySyncPace struct {
	fast     int           // attempts at the first interval
	interval time.Duration // between the fast attempts; doubled per attempt after them
	max      time.Duration // where the doubling stops
	remind   time.Duration // the waiting between two reminders in the log
	recheck  time.Duration // between two looks at a parent that offers no usable scheme; max when unset
}

// identitySync is the pace in use. A variable so a test need not wait out
// the real schedule; syncIdentityDelegation reads it once, when it starts.
var identitySync = identitySyncPace{fast: 12, interval: 15 * time.Second, max: time.Hour, remind: 6 * time.Hour, recheck: time.Hour}

// syncIdentityDelegation brings the parent's DS for the identity zone in
// line with the zone's keys through the schemes the parent advertises. It
// waits for the resolver the syncher discovers the parent's DSYNC records
// with, then asks for an explicit sync and repeats, at the pace of
// identitySync, until the analysis says the parent agrees or ctx ends. It
// does not give up: nothing else asks for this zone (tdns's zone updater
// re-queues a sync only after an update from outside the daemon), so a
// parent that was unreachable, or refused the DS, for longer than the fast
// attempts used to leave the zone without a DS until the next start
// (tdns-mp #74).
//
// Before each ask it looks at what the parent offers (parentOfferOf). A
// parent that publishes no DSYNC, or none with a scheme this zone can use,
// is the common case (Johan, 2026-11-09): it is warned about once, nothing
// is asked of the syncher, and the parent is looked at again once per
// pace.recheck, at debug level, until a usable scheme appears (logged at
// info level). The SIG(0) key is prepared, and its setup queued, only when
// the parent advertises the UPDATE scheme's target (or nothing is known of
// it); a parent that offers other schemes but not that one is warned about
// once, and the sync goes on through them. When nothing can be known of
// the parent (no resolver, a failed lookup), the sync asks as it did before
// the look, and the syncher meets the failure.
//
// It ends once the parent is in sync: a change of the zone's keys after
// that is not followed up from here.
//
// cdsOwed says that the zone's CDS, which only startIdentityParentSync
// publishes, could not be published there. Each round tries it again,
// before anything else. A CDS still owed when the parent is in sync is
// tried again alone after that, with no more asks, until it is published
// or ctx ends (publishOwedIdentityCds).
//
// The parent is not set here: tdns resolves it through the resolver as for
// any other zone (AnalyseZoneDelegation, via ResolveParentVia), because the
// name one label up need not be a zone cut and a parent set on the zone is
// used as the UPDATE zone as it stands.
func (conf *Config) syncIdentityDelegation(ctx context.Context, zd *tdns.ZoneData, cdsOwed bool) {
	pace := identitySync
	if pace.recheck <= 0 {
		pace.recheck = pace.max
	}
	if !conf.Config.Internal.ImrReady.Wait(ctx) {
		return
	}
	// The UPDATE scheme signs with the zone's own SIG(0) key, and a parent
	// accepts that key only after the bootstrap in DelegationSyncSetup. tdns
	// queues that setup for the zones it loads (SetupZoneSync), but not for an
	// identity zone: it is not multi-provider, and this daemon builds it
	// itself. So it is queued here, ahead of the first sync that may use it;
	// the syncher handles requests in order.
	//
	// The zone's SIG(0) key is prepared right before the setup is queued, and
	// only then: once the parent advertises the UPDATE target the bootstrap
	// goes to, or when nothing can be known of the parent. A parent with no
	// UPDATE target gets no key, and the zone no KEY record, for a bootstrap
	// that cannot happen. The syncher is already running when the identity
	// zone is set up, so a key prepared elsewhere while a queued setup runs
	// could leave both generating one. In this order the setup finds the key
	// and only bootstraps it.
	wantSetup := identityZoneUsesUpdate(zd, conf.Config.ParentSync.Schemes)
	wait := pace.interval
	var quiet time.Duration // waited since the last warning
	var toldSent, toldRefused bool
	for attempt := 1; ; attempt++ {
		// The CDS the start could not publish, before the round's key
		// preparation and its requests: one key store transaction at a
		// time (startIdentityParentSync).
		if cdsOwed {
			if err := conf.publishIdentityCds(ctx, zd); err != nil {
				lgAgent.Debug("identity zone: the CDS is still not published; tried again next round", "zone", zd.ZoneName, "err", err)
			} else {
				cdsOwed = false
				lgAgent.Info("identity zone: CDS published", "zone", zd.ZoneName)
			}
		}
		// Nothing is asked of a parent that offers no scheme this zone can
		// use: it is looked at again later, quietly.
		off, oerr := conf.parentOfferOf(ctx, zd, zd.KeyDB)
		if oerr == nil && !conf.noteParentOffer(zd.ZoneName, off, false) {
			attempt-- // no ask was made
			select {
			case <-time.After(pace.recheck):
				continue
			case <-ctx.Done():
				return
			}
		}
		if wantSetup && (oerr != nil || conf.noteUpdateOffer(zd.ZoneName, off, false)) {
			wantSetup = false
			if err := AgentSig0KeyPrep(zd, conf.Config.ParentSync, NewHsyncDB(zd.KeyDB)); err != nil {
				lgAgent.Warn("identity zone: could not prepare the SIG(0) key; the delegation sync setup tries again", "zone", zd.ZoneName, "err", err)
			}
			select {
			case conf.Config.Internal.DelegationSyncQ <- tdns.DelegationSyncRequest{
				Command: "DELEGATION-SYNC-SETUP", ZoneName: zd.ZoneName, ZoneData: zd}:
			case <-ctx.Done():
				return
			}
		}
		resp := make(chan tdns.DelegationSyncStatus, 1)
		select {
		case conf.Config.Internal.DelegationSyncQ <- tdns.DelegationSyncRequest{
			Command: "EXPLICIT-SYNC-DELEGATION", ZoneName: zd.ZoneName, ZoneData: zd, Response: resp}:
		case <-ctx.Done():
			return
		}
		var st tdns.DelegationSyncStatus
		select {
		case st = <-resp:
		case <-time.After(time.Minute):
			st.Error, st.ErrorMsg = true, "no answer to the delegation sync request"
		case <-ctx.Done():
			return
		}
		if st.InSync && st.Complete() {
			lgAgent.Info("identity zone: delegation in sync with the parent", "zone", zd.ZoneName, "parent", zd.GetParent(), "attempt", attempt)
			if cdsOwed {
				conf.publishOwedIdentityCds(ctx, zd, wait, pace.max)
			}
			return
		}
		if st.InSync {
			// In sync as far as it read, but not all was read (a DS query
			// that failed): nothing was sent, and the parent is compared
			// again next round, as after a failure.
			st.Error, st.ErrorMsg = true, fmt.Sprintf("the parent's delegation was not all read: %v", st.Unread)
		}
		if attempt >= pace.fast {
			wait *= 2
			if wait > pace.max {
				wait = pace.max
			}
		}
		// Sent and accepted: the next round's analysis confirms it. The
		// synchers answer a refusal and a failure on the way as an error,
		// and no answer and an incomplete read are ones too (above): an
		// answer without an error is a sync that was accepted, whether or
		// not it carries the scheme's message, unless it says that nothing
		// was sent. A parent without a
		// usable scheme is not asked (above); should it drop its last
		// scheme between that look and the syncher's, the syncher sends
		// nothing and says so (NothingSent), with the one warning such a
		// parent gets, and the next round's look waits quietly. The
		// auditor's syncher is tdns's, which keeps that warning in its own
		// notices: it is noted here too, or the next look would warn again.
		sent := !st.Error && !st.NothingSent && st.Rcode == dns.RcodeSuccess
		kv := []any{"zone", zd.ZoneName, "parent", zd.GetParent(), "attempt", attempt, "next", wait,
			"rcode", dns.RcodeToString[int(st.Rcode)], "err", st.ErrorMsg, "answer", st.Msg}
		switch {
		case st.NothingSent && !st.Error:
			n := &conf.InternalMp.parentNotices
			n.note(&n.noScheme, zd.ZoneName, st.Parent, false)
			lgAgent.Debug("identity zone: nothing sent; the parent offers no scheme this zone can use", kv...)
		case !sent && !toldRefused:
			toldRefused, quiet = true, 0
			lgAgent.Warn("identity zone: delegation sync not accepted yet", kv...)
		case attempt == pace.fast || quiet >= pace.remind:
			quiet = 0
			lgAgent.Warn("identity zone: delegation still not in sync with the parent; the sync keeps asking", kv...)
		case sent && !toldSent:
			toldSent = true
			lgAgent.Info("identity zone: delegation sent to the parent", kv...)
		default:
			lgAgent.Debug("identity zone: delegation not in sync yet", kv...)
		}
		quiet += wait
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return
		}
	}
}

// publishOwedIdentityCds ends syncIdentityDelegation for a zone whose parent
// is in sync while its CDS is still owed. Nothing else publishes that CDS
// where no DS engine runs (startIdentityParentSync), so it is tried again,
// alone, in the sync's own goroutine: first after wait, then at an interval
// that doubles up to maxWait, until the zone serves it or ctx ends. Nothing
// more is asked of the parent: it holds the DS already.
func (conf *Config) publishOwedIdentityCds(ctx context.Context, zd *tdns.ZoneData, wait, maxWait time.Duration) {
	if wait <= 0 || wait > maxWait {
		wait = maxWait
	}
	lgAgent.Info("identity zone: the CDS is still not published; it is tried again until it is", "zone", zd.ZoneName, "next", wait)
	for {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return
		}
		err := conf.publishIdentityCds(ctx, zd)
		if err == nil {
			lgAgent.Info("identity zone: CDS published", "zone", zd.ZoneName)
			return
		}
		if wait *= 2; wait > maxWait {
			wait = maxWait
		}
		lgAgent.Debug("identity zone: the CDS is still not published; tried again later", "zone", zd.ZoneName, "next", wait, "err", err)
	}
}
