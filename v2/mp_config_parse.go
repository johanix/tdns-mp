/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * tdns-mp's parser for the multi-provider: config block.
 *
 * Registered as a PostParseConfigHook on the underlying tdns.Config
 * so it runs during tdns.ParseConfig. The result is stashed on
 * conf.SetMpConfig (read back via conf.MpConfig()) and is the runtime source of truth for
 * MP config in tdns-mp (via conf.MpConfig() / WiredMpConfig()).
 *
 * Decodes into tdnsmp.MultiProviderConf (defined in
 * multi_provider_conf.go). The tdns side still has a parallel
 * MultiProviderConf type and parse until Bite 9b of the cutover
 * removes them.
 *
 * Historical context: this file started life as a "shadow" parser
 * that ran alongside tdns's own MP parse for verification. Bites
 * 2-7 of the MP config cutover migrated runtime accessors over to
 * read this parse; bite 8 deleted the verification machinery and
 * dropped the "shadow" naming; bite 9a moved the type definitions
 * into tdns-mp so the parser no longer borrows the tdns type.
 */
package tdnsmp

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"
	"github.com/mitchellh/mapstructure"

	tdns "github.com/johanix/tdns/v2"
)

var lgConfig = tdns.Logger("config")

// RegisterMpConfigParser installs the PostParseConfigHook that
// parses the multi-provider: block and installs the result with
// conf.SetMpConfig. Call from tdnsmp.MainInit before
// delegating to tdns.MainInit so the hook is in place when
// tdns.ParseConfig runs.
//
// SetMpConfig also assigns the wiredMpConfig package-level mirror so
// EnsureMP and external WiredMpConfig() callers can read the parse
// without a *tdnsmp.Config in hand.
//
// With SetupLogging now running before ParseConfig, the hook can
// return parse errors directly — they propagate up through
// tdns.ParseConfig and land in the logfile.
func (conf *Config) RegisterMpConfigParser() {
	conf.Config.Internal.PostParseConfigHook = func(c *tdns.Config, configMap map[string]interface{}) error {
		mp, err := ParseMultiProviderConfig(configMap)
		if err != nil {
			return err
		}
		conf.SetMpConfig(mp)
		return nil
	}
}

// ParseMultiProviderConfig decodes and validates the multi-provider:
// block of a raw config map, exactly as the daemons' config parser hook
// does. Returns nil, nil when the map has no such block. Exported for
// callers that check a config offline (tdns-mpcli config mwe's tests).
func ParseMultiProviderConfig(configMap map[string]interface{}) (*MultiProviderConf, error) {
	mp, err := parseMultiProvider(configMap)
	if err != nil {
		return nil, fmt.Errorf("multi-provider config parse: %w", err)
	}
	if err := ValidateMPConfig(mp); err != nil {
		return nil, fmt.Errorf("multi-provider config validation: %w", err)
	}
	return mp, nil
}

// parseMultiProvider decodes the multi-provider: subtree of the
// configMap into a fresh MultiProviderConf, runs FQDN normalization
// and option-string parsing. Returns nil, nil if no multi-provider:
// section is present (legitimate for non-MP daemons, though tdns-mp
// daemons normally require one).
func parseMultiProvider(configMap map[string]interface{}) (*MultiProviderConf, error) {
	raw, ok := configMap["multi-provider"]
	if !ok || raw == nil {
		return nil, nil
	}

	var mp MultiProviderConf
	decoderConfig := &mapstructure.DecoderConfig{
		TagName: "yaml",
		Result:  &mp,
	}
	decoder, err := mapstructure.NewDecoder(decoderConfig)
	if err != nil {
		return nil, fmt.Errorf("decoder: %w", err)
	}
	if err := decoder.Decode(raw); err != nil {
		return nil, fmt.Errorf("decode multi-provider: %w", err)
	}

	normalizeMultiProviderIdentities(&mp)
	normalizeSyncengineIntervals(&mp)
	parseMultiProviderOptions(&mp)
	if strings.TrimSpace(mp.CryptoBackend) == "" {
		mp.CryptoBackend = DefaultCryptoBackend
	}
	return &mp, nil
}

// normalizeSyncengineIntervals reconciles the two spellings of the beat
// interval. The documented key is syncengine.intervals.beatinterval (the
// sample configs and the test rigs write it); remote.beatinterval is the
// older one the runtime reads (Remote.BeatInterval feeds the engine's beat
// ticker, the transport bridge and the beat interval gossiped to peers).
// A set syncengine.intervals.beatinterval is copied to Remote.BeatInterval,
// so the documented key wins when both are given and every reader sees
// one value.
func normalizeSyncengineIntervals(mp *MultiProviderConf) {
	if bi := mp.Syncengine.Intervals.BeatInterval; bi > 0 {
		mp.Remote.BeatInterval = uint32(bi)
	}
}

// normalizeMultiProviderIdentities FQDN-normalizes every name in the
// multi-provider block, and folds every identity to its canonical form
// (canonicalName), once, here: an identity configured in capitals is the
// same agent as its lower-case spelling, and only the canonical one goes
// to a peer or becomes a registry key (#287). The control zone and the
// protected namespaces are zone names, not identities; they keep their
// case.
func normalizeMultiProviderIdentities(mp *MultiProviderConf) {
	if mp.Identity != "" {
		mp.Identity = canonicalName(mp.Identity)
	}
	if mp.Dns.ControlZone != "" {
		mp.Dns.ControlZone = dns.Fqdn(mp.Dns.ControlZone)
	}
	if mp.Combiner != nil && mp.Combiner.Identity != "" {
		mp.Combiner.Identity = canonicalName(mp.Combiner.Identity)
	}
	if mp.Signer != nil && mp.Signer.Identity != "" {
		mp.Signer.Identity = canonicalName(mp.Signer.Identity)
	}
	for i, p := range mp.AuthorizedPeers {
		if strings.TrimSpace(p) == "" {
			continue
		}
		mp.AuthorizedPeers[i] = canonicalName(p)
	}
	for _, peer := range mp.Peers {
		if peer != nil && peer.Identity != "" {
			peer.Identity = canonicalName(peer.Identity)
		}
	}
	for _, agent := range mp.Agents {
		if agent != nil && agent.Identity != "" {
			agent.Identity = canonicalName(agent.Identity)
		}
	}
	if mp.Role == "combiner" {
		for i, ns := range mp.ProtectedNamespaces {
			if strings.TrimSpace(ns) == "" {
				continue
			}
			mp.ProtectedNamespaces[i] = dns.Fqdn(ns)
		}
	}
}

// parseMultiProviderOptions decodes the string-list option fields
// (combiner_options, signer_options, agent_options) into typed
// option-set maps on the MultiProviderConf. Unknown options are
// logged at Warn level and otherwise ignored — quiet-failure on a
// typo'd option name is the kind of misconfiguration the operator
// will only notice when behaviour silently isn't what they expected.
func parseMultiProviderOptions(mp *MultiProviderConf) {
	mp.CombinerOptions = map[CombinerOption]bool{}
	for _, raw := range mp.CombinerOptionsStrs {
		opt := strings.ToLower(strings.TrimSpace(raw)) // not-a-name: an option name
		if opt == "" {
			continue
		}
		if co, ok := StringToCombinerOption[opt]; ok {
			mp.CombinerOptions[co] = true
		} else {
			lgConfig.Warn("unknown combiner option, ignoring", "option", opt)
		}
	}
	if mp.AddSignature && !mp.CombinerOptions[CombinerOptAddSignature] {
		mp.CombinerOptions[CombinerOptAddSignature] = true
	}

	mp.SignerOptions = map[SignerOption]bool{}
	for _, raw := range mp.SignerOptionsStrs {
		opt := strings.ToLower(strings.TrimSpace(raw)) // not-a-name: an option name
		if opt == "" {
			continue
		}
		if so, ok := StringToSignerOption[opt]; ok {
			mp.SignerOptions[so] = true
		} else {
			lgConfig.Warn("unknown signer option, ignoring", "option", opt)
		}
	}

	mp.AgentOptions = map[AgentOption]bool{}
	for _, raw := range mp.AgentOptionsStrs {
		opt := strings.ToLower(strings.TrimSpace(raw)) // not-a-name: an option name
		if opt == "" {
			continue
		}
		if ao, ok := StringToAgentOption[opt]; ok {
			mp.AgentOptions[ao] = true
		} else {
			lgConfig.Warn("unknown agent option, ignoring", "option", opt)
		}
	}
}
