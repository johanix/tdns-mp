/*
 * Type definitions migrated from tdns to tdns-mp (wire-compatible copies).
 */

package tdnsmp

import (
	"time"

	"github.com/johanix/tdns-mp/v2/hsync"
	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

const (
	DnskeyStateMpdist   = "mpdist"
	DnskeyStateMpremove = "mpremove"
	DnskeyStateForeign  = "foreign"
)

// RRsetString is the string-based RRset shape used in combiner JSON responses.
type RRsetString struct {
	Name   string   `json:"name"`
	RRtype uint16   `json:"rrtype"`
	RRs    []string `json:"rrs"`
	RRSIGs []string `json:"rrsigs,omitempty"`
}

// Combiner API types
type CombinerPost struct {
	Command string              `json:"command"` // add, list, remove
	Zone    string              `json:"zone"`    // zone name
	Data    map[string][]string `json:"data"`    // The RRs as strings, indexed by owner name
}

type CombinerResponse struct {
	Time     time.Time                `json:"time"`
	Error    bool                     `json:"error"`
	ErrorMsg string                   `json:"error_msg,omitempty"`
	Msg      string                   `json:"msg,omitempty"`
	Data     map[string][]RRsetString `json:"data,omitempty"`
}

type CombinerEditPost struct {
	Command string   `json:"command"` // "list", "list-approved", "list-rejected", "approve", "reject", "clear", "purge"
	Zone    string   `json:"zone"`
	EditID  int      `json:"edit_id,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Tables  []string `json:"tables,omitempty"` // for "clear": which tables to clear; empty = all
	Origin  string   `json:"origin,omitempty"` // for "purge": sender ID whose contributions to remove
}

type CombinerEditResponse struct {
	Time     time.Time                      `json:"time"`
	Error    bool                           `json:"error"`
	ErrorMsg string                         `json:"error_msg,omitempty"`
	Msg      string                         `json:"msg,omitempty"`
	Pending  []*PendingEditRecord           `json:"pending,omitempty"`
	Approved []*ApprovedEditRecord          `json:"approved,omitempty"`
	Rejected []*RejectedEditRecord          `json:"rejected,omitempty"`
	Current  map[string]map[string][]string `json:"current,omitempty"` // agent → rrtype → []rr
}

// CombinerConfigPost / CombinerConfigResponse drive
// /combiner/config, the runtime-introspection endpoint that
// returns combiner-side multi-provider config. Useful for
// operator sanity checks of what the running combiner thinks
// its config says (as opposed to what's on disk).
type CombinerConfigPost struct {
	Command string `json:"command"` // currently: "status"
	Verbose bool   `json:"verbose,omitempty"`
}

// CombinerConfigResponse mirrors the subset of MultiProviderConf
// that is meaningful for an operator inspecting a running
// combiner. Secrets (private key paths content, JOSE pub key file
// contents) are excluded by design.
type CombinerConfigResponse struct {
	Time     time.Time `json:"time"`
	Error    bool      `json:"error"`
	ErrorMsg string    `json:"error_msg,omitempty"`
	Msg      string    `json:"msg,omitempty"`

	// Identity and role.
	Identity string `json:"identity,omitempty"`
	Role     string `json:"role,omitempty"`
	Active   bool   `json:"active"`

	// Parsed combiner-side option flags. Keys are the option's
	// canonical lower-case name (matches combiner-options: list in
	// the YAML config).
	CombinerOptions []string `json:"combiner_options,omitempty"`

	// CHUNK transport configuration.
	ChunkMode    string `json:"chunk_mode,omitempty"`
	ChunkMaxSize int    `json:"chunk_max_size,omitempty"`

	// Number of declared agents. Verbose mode populates the
	// per-agent list below.
	AgentCount int `json:"agent_count"`

	// === Verbose mode only (-v) ===

	// AgentIdentities lists the FQDN of each configured agent peer.
	// JOSE public-key paths are omitted; only identities are
	// exposed.
	AgentIdentities []string `json:"agent_identities,omitempty"`

	// ProtectedNamespaces guards combiner zones against namespace
	// intrusion by remote agents.
	ProtectedNamespaces []string `json:"protected_namespaces,omitempty"`

	// SyncApiListen is the combiner's sync-API listen address(es)
	// for inbound HELLO/BEAT/PING over HTTPS.
	SyncApiListen []string `json:"sync_api_listen,omitempty"`

	// ProviderZones declares provider-owned zones where agents may
	// edit signal records. Names only; allowed-rrtypes omitted.
	ProviderZones []string `json:"provider_zones,omitempty"`
}

type CombinerDebugPost struct {
	Command string                 `json:"command"`
	Zone    string                 `json:"zone,omitempty"`
	AgentID string                 `json:"agent_id,omitempty"`
	Data    map[string]interface{} `json:"data,omitempty"`
}

type CombinerDebugResponse struct {
	Time               time.Time                                            `json:"time"`
	Error              bool                                                 `json:"error"`
	ErrorMsg           string                                               `json:"error_msg,omitempty"`
	Msg                string                                               `json:"msg,omitempty"`
	Data               interface{}                                          `json:"data,omitempty"`
	CombinerData       map[string]map[string]map[string][]string            `json:"combiner_data,omitempty"`       // zone → owner → rrtype → []rr
	AgentContributions map[string]map[string]map[string]map[string][]string `json:"agent_contributions,omitempty"` // zone → agent → owner → rrtype → []rr
}

type CombinerDistribPost struct {
	Command string `json:"command"` // "list", "purge"
	Force   bool   `json:"force,omitempty"`
}

// CombinerDistribResponse defined locally (uses local DistributionSummary)
type CombinerDistribResponse struct {
	Time          time.Time              `json:"time"`
	Error         bool                   `json:"error,omitempty"`
	ErrorMsg      string                 `json:"error_msg,omitempty"`
	Msg           string                 `json:"msg,omitempty"`
	Summaries     []*DistributionSummary `json:"summaries,omitempty"`
	Distributions []string               `json:"distributions,omitempty"`
}

// Combiner sync types (local definitions; wire format matches tdns types)
type CombinerSyncRequest struct {
	SenderID       string
	DeliveredBy    string
	Zone           string
	ZoneClass      string
	SyncType       string
	Records        map[string][]string
	Operations     []core.RROperation
	Publish        *core.PublishInstruction
	Serial         uint32
	DistributionID string
	Timestamp      time.Time
	Instr          *MsgStamp // the delivering agent's stamp at its send: replaces are ordered by it (S16)
	// Removal: a removal in any origin's name that the combiner's own agent
	// delivered with the withdrawal's flag (design 3.5, plan S16)
	Removal bool
}

type CombinerSyncResponse struct {
	DistributionID string
	Zone           string
	Nonce          string
	Status         string
	Message        string
	AppliedRecords []string
	RemovedRecords []string
	RejectedItems  []RejectedItem
	IgnoredRecords []string
	Timestamp      time.Time
	DataChanged    bool
	// keyOrder: the order guard's decision on the request's KEY replace,
	// which its publish instruction takes too (combinerProcessOperations)
	keyOrder keyOrder
}

type RejectedItem struct {
	Record string
	Reason string
}

// Combiner edit record types (moved from db_combiner_edits.go)
type PendingEditRecord struct {
	EditID         int                 `json:"edit_id"`
	Zone           string              `json:"zone"`
	SenderID       string              `json:"sender_id"`
	DeliveredBy    string              `json:"delivered_by"`
	DistributionID string              `json:"distribution_id"`
	Records        map[string][]string `json:"records"`
	ReceivedAt     time.Time           `json:"received_at"`
}

type ApprovedEditRecord struct {
	EditID         int                 `json:"edit_id"`
	Zone           string              `json:"zone"`
	SenderID       string              `json:"sender_id"`
	DistributionID string              `json:"distribution_id"`
	Records        map[string][]string `json:"records"`
	ReceivedAt     time.Time           `json:"received_at"`
	ApprovedAt     time.Time           `json:"approved_at"`
}

type RejectedEditRecord struct {
	EditID         int                 `json:"edit_id"`
	Zone           string              `json:"zone"`
	SenderID       string              `json:"sender_id"`
	DistributionID string              `json:"distribution_id"`
	Records        map[string][]string `json:"records"`
	ReceivedAt     time.Time           `json:"received_at"`
	RejectedAt     time.Time           `json:"rejected_at"`
	Reason         string              `json:"reason"`
}

// KeyInventorySnapshot stores a complete key inventory received from the signer.
type KeyInventorySnapshot struct {
	SenderID  string
	Zone      string
	Inventory []KeyInventoryItem
	Owned     bool // the signer's own state machine runs the zone's keys (S3): the DS set's source (S5)
	// The signer's marks (plan S11): it does not sign the zone, a rollover
	// is under way there, and what each of its keys in mpdist or mpremove
	// waits on.
	NotSigning bool
	Rollover   bool
	WaitsOn    map[uint16][]string
	Hold       bool // the signer holds the zone's key machine (plan S6)
	Signs      bool // the signer serves its own signatures: it has started signing (plan S18b)
	Received   time.Time
	seq        uint64 // the inventory's KeystateInventoryMsg.seq
}

// END.1 (E1.a): AgentId and ZoneName are now ALIASES of the hsync types, so the
// fields promoted from the embedded *hsync.Peer (ID PeerID, Zones
// map[hsync.ZoneName]bool) are type-identical to the existing AgentId/ZoneName
// call sites — the embed's "dedupe Identity/PeerID -> hsync.Peer.ID" without a
// ~440-site type cascade. The aliased types' String() methods come from hsync
// (the local copies are removed). hsync.PeerID is itself string (= transport's
// identity by value); it is the surviving thin MP-side join key.
type AgentId = hsync.PeerID

type ZoneName = hsync.ZoneName

type ZoneUpdate struct {
	Zone       ZoneName
	AgentId    AgentId
	ZoneClass  string                   // "mp" (default) or "provider"
	RRsets     map[uint16]core.RRset    // remote updates are only per RRset (i.e. full replace)
	RRs        []dns.RR                 // local updates can be per RR
	Operations []core.RROperation       // explicit operations (takes precedence over RRsets/RRs)
	Publish    *core.PublishInstruction // KEY/CDS publication instruction for combiner
	CatchUp    *CatchUp                 `json:"catch_up,omitempty"` // on the answer to a request for the zone's state
	Acting     *ActingHandover          `json:"acting,omitempty"`   // a hand-over to this agent's combiner (S10)
	Withdraw   *Withdraw                `json:"withdraw,omitempty"` // a withdrawal of AgentId's records (S16)
}

// OwnerData matches tdns.OwnerData; alias keeps *tdns.ZoneData.Data map types aligned.
type OwnerData = tdns.OwnerData

// ZoneRefreshAnalysis carries pre-refresh results for PostRefresh (mirrors tdns.ZoneRefreshAnalysis).
type ZoneRefreshAnalysis struct {
	DelegationChanged bool
	DelegationStatus  tdns.DelegationSyncStatus
	HsyncChanged      bool
	HsyncStatus       *HsyncStatus
	DnskeyChanged     bool
	DnskeyStatus      *DnskeyStatus
	// What the catch-up asks for at the refresh (catchup.go, afterRefresh):
	// the agent's standing in the served zone and in the incoming one,
	// whether this is the zone's first load, and the identities that became
	// voting members.
	StandingBefore standing
	StandingAfter  standing
	FirstLoad      bool
	NewVoters      []AgentId
	// KeyChanged: the apex KEY RRset changed (step 7b's key check).
	KeyChanged bool
	// ActiveBefore: the zone's active instructions before the refresh, for
	// the hook at activation (onActiveChanged).
	ActiveBefore *Instructions
}

// Transaction API types
type TransactionPost struct {
	Command string `json:"command"`           // "open-outgoing", "open-incoming", "errors", "error-details"
	Last    string `json:"last,omitempty"`    // Duration filter for errors (e.g. "30m", "2h")
	DistID  string `json:"dist_id,omitempty"` // For error-details: specific distribution ID
}

type TransactionSummary struct {
	DistributionID string `json:"distribution_id"`
	Peer           string `json:"peer"` // Receiver (outgoing) or Sender (incoming)
	Operation      string `json:"operation"`
	Zone           string `json:"zone,omitempty"`
	Age            string `json:"age"`
	CreatedAt      string `json:"created_at"`
	State          string `json:"state,omitempty"`
}

type TransactionErrorSummary struct {
	DistributionID string `json:"distribution_id"`
	Age            string `json:"age"`
	Sender         string `json:"sender"`
	MessageType    string `json:"message_type"`
	ErrorMsg       string `json:"error_msg"`
	QNAME          string `json:"qname"`
	Timestamp      string `json:"timestamp"`
}

type TransactionResponse struct {
	Time         time.Time                  `json:"time"`
	Error        bool                       `json:"error,omitempty"`
	ErrorMsg     string                     `json:"error_msg,omitempty"`
	Msg          string                     `json:"msg,omitempty"`
	Transactions []*TransactionSummary      `json:"transactions,omitempty"`
	Errors       []*TransactionErrorSummary `json:"errors,omitempty"`
	ErrorDetail  *TransactionErrorSummary   `json:"error_detail,omitempty"`
}

// NewMsgQs creates and returns a *MsgQs with all channels initialized.
func NewMsgQs() *MsgQs {
	return &MsgQs{
		Hello:             make(chan *AgentMsgReport, 100),
		Beat:              make(chan *AgentMsgReport, 100),
		Ping:              make(chan *AgentMsgReport, 100),
		Msg:               make(chan *AgentMsgPostPlus, 100),
		Command:           make(chan *AgentMgmtPostPlus, 100),
		DebugCommand:      make(chan *AgentMgmtPostPlus, 100),
		SynchedDataUpdate: make(chan *SynchedDataUpdate, 100),
		SynchedDataCmd:    make(chan *SynchedDataCmd, 100),
		Confirmation:      make(chan *ConfirmationDetail, 100),
		KeystateInventory: make(chan *KeystateInventoryMsg, 10),
		// a message per zone in a burst, as a transition of many zones
		// sends: one that finds these full is dropped after its ack
		KeystateSignal: make(chan *KeystateSignalMsg, 1024),
		StatusUpdate:   make(chan *StatusUpdateMsg, 1024),
	}
}

// MPdata caches multi-provider membership and signing state for a zone.
// nil means the zone is not confirmed as a multi-provider zone (either OptMultiProvider
// is not set, or the zone owner hasn't declared it via HSYNC3+HSYNCPARAM, or we are
// not a listed provider). Populated during zone refresh by populateMPdata().
//
// NOTE: This is an MP type that lives in tdns (not tdns-mp) because it is
// a field of ZoneMPExtension, which is a field of ZoneData.
type MPdata struct {
	WeAreProvider bool                     // At least one of our agent identities matches an HSYNC3 Identity
	OurLabel      string                   // Our provider label from the matching HSYNC3 record
	WeAreSigner   bool                     // Our label is in Sets.Signing
	WeHoldKeys    bool                     // Our label is in Sets.KeySigners: our keys are published, and ours or not, we keep the other signers' (plan S18b)
	OtherSigners  int                      // Count of the other providers in Sets.KeySigners
	ZoneSigned    bool                     // Sets.Signing is non-empty (zone uses multi-signer)
	Sets          Roles                    // The sets the data is computed from: the step's (plan S13)
	Leaving       bool                     // We sign by the step's sets, though signers= no longer names us (plan S13)
	Options       map[tdns.ZoneOption]bool // MP-specific options (future: migrate from zd.Options)
}
