/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Application-side send path (transport redesign, Stage C2).
 *
 * Before C2 tdns-transport owned one typed send method per verb
 * (DNSTransport.Sync/Keystate/Edits/Config/Audit/SendStatusUpdate) and
 * built the wire payload from core.* structs itself. Since C2 transport
 * carries one opaque AppMessage; the payload builders live here and
 * marshal the same core.* structs the typed methods did, with what
 * tdns-mp adds beside them (the sync family's distribution ID, KEYSTATE's
 * ForeignSpoken). golden_send_test.go locks the bytes.
 */

package tdnsmp

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/johanix/tdns-transport/v2/transport"
	"github.com/johanix/tdns/v2/core"
)

// syncAppMessage builds the sync-family carrier ("sync", "update", "rfi"):
// a core.AgentMsgPost, as DNSTransport.Sync marshalled it, and the sender's
// distribution ID beside it (syncWirePayload).
func syncAppMessage(req *PeerSyncRequest, peerID string) (*transport.AppMessage, error) {
	messageType := core.AgentMsg(req.MessageType)
	if messageType == "" {
		messageType = core.AgentMsgNotify // default to sync
	}
	payload := &syncWirePayload{
		AgentMsgPost: &core.AgentMsgPost{
			MessageType:  messageType,
			OriginatorID: req.SenderID,
			YourIdentity: peerID,
			Zone:         req.Zone,
			Records:      req.Records,
			Operations:   req.Operations,
			Time:         req.Timestamp,
			RfiType:      req.RfiType,
			RfiSubtype:   req.RfiSubtype,
			Nonce:        req.Nonce,
			ZoneClass:    req.ZoneClass,
			Publish:      req.Publish,
		},
		DistributionID: req.DistributionID,
		CatchUp:        req.CatchUp,
		Acting:         req.Acting,
		Instr:          req.Instr,
		Withdraw:       req.Withdraw,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal %s payload: %w", messageType, err)
	}
	return &transport.AppMessage{
		Scope:          req.Zone,
		TypeToken:      string(messageType),
		Payload:        b,
		DistributionID: req.DistributionID,
	}, nil
}

func syncResponseFromApp(req *PeerSyncRequest, resp *transport.AppResponse) *PeerSyncResponse {
	return &PeerSyncResponse{
		ResponderID:    resp.ResponderID,
		Zone:           req.Zone,
		DistributionID: resp.DistributionID,
		Status:         resp.Status,
		Message:        resp.Message,
		Timestamp:      resp.Timestamp,
		AppliedRecords: resp.AppliedRecords,
		RemovedRecords: resp.RemovedRecords,
		RejectedItems:  resp.RejectedItems,
		Truncated:      resp.Truncated,
	}
}

// syncWirePayload is a sync-family message as it goes on the wire: tdns's
// core.AgentMsgPost, and beside it the sender's distribution ID. Over DNS the
// ID travels in the query name as well. Over HTTPS the payload travels
// alone, the receiver gave the message an ID of its own, and its
// confirmation matched nothing at the sender (issue #221). The receiver's
// DnsSyncPayload takes the field, and routeSyncMessage keeps it. A message
// sent without an ID (most RFIs) carries none.
type syncWirePayload struct {
	*core.AgentMsgPost
	DistributionID string          `json:"distribution_id,omitempty"`
	CatchUp        *CatchUp        `json:"catch_up,omitempty"`
	Acting         *ActingHandover `json:"acting,omitempty"`
	Instr          *MsgStamp       `json:"instr,omitempty"` // the sender's stamp (S5b)
	Withdraw       *Withdraw       `json:"withdraw,omitempty"`
}

// keystateWirePayload is the KEYSTATE message as it goes on the wire:
// tdns's core.AgentKeystatePost, whose fields it encodes under their own
// names, and beside them the fields tdns-mp adds (S7, S11). An older receiver
// decodes the post and ignores them; DnsKeystatePayload decodes both.
type keystateWirePayload struct {
	*core.AgentKeystatePost
	ForeignSpoken []string            `json:"ForeignSpoken,omitempty"`
	Resend        []uint16            `json:"Resend,omitempty"`
	Acting        *ActingHandover     `json:"Acting,omitempty"`
	NotSigning    bool                `json:"NotSigning,omitempty"`
	Rollover      bool                `json:"Rollover,omitempty"`
	WaitsOn       map[uint16][]string `json:"WaitsOn,omitempty"`
	Hold          bool                `json:"Hold,omitempty"`     // S6
	Signs         bool                `json:"Signs,omitempty"`    // S18b
	Withheld      bool                `json:"Withheld,omitempty"` // S18b
}

// keystateAppMessage mirrors DNSTransport.Keystate (core.AgentKeystatePost).
func keystateAppMessage(req *PeerKeystateRequest, peerID string) (*transport.AppMessage, error) {
	var coreInventory []core.KeyInventoryEntry
	for _, e := range req.KeyInventory {
		coreInventory = append(coreInventory, core.KeyInventoryEntry{
			KeyTag:    e.KeyTag,
			Algorithm: e.Algorithm,
			Flags:     e.Flags,
			State:     e.State,
			KeyRR:     e.KeyRR,
			Pub:       e.Pub,
			Sign:      e.Sign,
			DS:        e.DS,
		})
	}
	payload := &keystateWirePayload{
		AgentKeystatePost: &core.AgentKeystatePost{
			MessageType:  core.AgentMsgKeystate,
			MyIdentity:   req.SenderID,
			YourIdentity: peerID,
			Zone:         req.Zone,
			KeyTag:       req.KeyTag,
			Algorithm:    req.Algorithm,
			Signal:       req.Signal,
			Message:      req.Message,
			KeyInventory: coreInventory,
			ForeignKeys:  req.ForeignKeys,
			Owned:        req.Owned,
			Time:         req.Timestamp,
		},
		ForeignSpoken: req.ForeignSpoken,
		Resend:        req.Resend,
		Acting:        req.Acting,
		NotSigning:    req.NotSigning,
		Rollover:      req.Rollover,
		WaitsOn:       req.WaitsOn,
		Hold:          req.Hold,
		Signs:         req.Signs,
		Withheld:      req.Withheld,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal keystate payload: %w", err)
	}
	return &transport.AppMessage{Scope: req.Zone, TypeToken: "keystate", Payload: b}, nil
}

// editsAppMessage mirrors DNSTransport.Edits (core.AgentEditsPost).
func editsAppMessage(req *PeerEditsRequest, peerID string) (*transport.AppMessage, error) {
	// core.AgentEditsPost has no nonce; the answer carries the RFI's. Nor
	// the hand-over the combiner holds (S10).
	payload := &struct {
		core.AgentEditsPost
		Nonce  string          `json:"nonce,omitempty"`
		Acting *ActingHandover `json:"acting,omitempty"`
		Instr  *MsgStamp       `json:"instr,omitempty"` // the sender's stamp (S5b)
	}{
		AgentEditsPost: core.AgentEditsPost{
			MessageType:  core.AgentMsgEdits,
			MyIdentity:   req.SenderID,
			YourIdentity: peerID,
			Zone:         req.Zone,
			AgentRecords: req.AgentRecords,
			Message:      req.Message,
			Time:         req.Timestamp,
		},
		Nonce:  req.Nonce,
		Acting: req.Acting,
		Instr:  req.Instr,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal edits payload: %w", err)
	}
	return &transport.AppMessage{Scope: req.Zone, TypeToken: "edits", Payload: b}, nil
}

// configAppMessage mirrors DNSTransport.Config (core.AgentConfigPost).
func configAppMessage(req *PeerConfigRequest, peerID string) (*transport.AppMessage, error) {
	// core.AgentConfigPost has no nonce; the answer carries the RFI's.
	payload := &struct {
		core.AgentConfigPost
		Nonce string    `json:"nonce,omitempty"`
		Instr *MsgStamp `json:"instr,omitempty"` // the sender's stamp (S5b)
	}{
		AgentConfigPost: core.AgentConfigPost{
			MessageType:  core.AgentMsgConfig,
			MyIdentity:   req.SenderID,
			YourIdentity: peerID,
			Zone:         req.Zone,
			Subtype:      req.Subtype,
			ConfigData:   req.ConfigData,
			Message:      req.Message,
			Time:         req.Timestamp,
		},
		Nonce: req.Nonce,
		Instr: req.Instr,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal config payload: %w", err)
	}
	return &transport.AppMessage{Scope: req.Zone, TypeToken: "config", Payload: b, DistributionID: req.DistributionID}, nil
}

// auditAppMessage mirrors DNSTransport.Audit (core.AgentAuditPost).
func auditAppMessage(req *PeerAuditRequest, peerID string) (*transport.AppMessage, error) {
	// core.AgentAuditPost has no nonce; the answer carries the RFI's.
	payload := &struct {
		core.AgentAuditPost
		Nonce string    `json:"nonce,omitempty"`
		Instr *MsgStamp `json:"instr,omitempty"` // the sender's stamp (S5b)
	}{
		AgentAuditPost: core.AgentAuditPost{
			MessageType:  core.AgentMsgAudit,
			MyIdentity:   req.SenderID,
			YourIdentity: peerID,
			Zone:         req.Zone,
			AuditData:    req.AuditData,
			Message:      req.Message,
			Time:         req.Timestamp,
		},
		Nonce: req.Nonce,
		Instr: req.Instr,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal audit payload: %w", err)
	}
	return &transport.AppMessage{Scope: req.Zone, TypeToken: "audit", Payload: b}, nil
}

// statusUpdateAppMessage mirrors DNSTransport.SendStatusUpdate: it stamps
// the identities on the post and sends fire-and-forget.
func statusUpdateAppMessage(post *core.StatusUpdatePost, localID, peerID string) (*transport.AppMessage, error) {
	post.MessageType = core.AgentMsgStatusUpdate
	post.MyIdentity = localID
	post.YourIdentity = peerID
	b, err := json.Marshal(post)
	if err != nil {
		return nil, fmt.Errorf("marshal status-update payload: %w", err)
	}
	return &transport.AppMessage{Scope: post.Zone, TypeToken: "status-update", Payload: b, FireAndForget: true}, nil
}

// --- wrappers over the DNS mechanism (these verbs were DNS-only before C2) ---

func (tm *MPTransportBridge) sendAppDNS(ctx context.Context, peer *transport.Peer, msg *transport.AppMessage, err error) (*transport.AppResponse, error) {
	if err != nil {
		return nil, err
	}
	if tm.DNSTransport == nil {
		return nil, fmt.Errorf("%s: no DNS transport available", msg.TypeToken)
	}
	// the DNS transport of an agent without the DNS mechanism is for its own
	// signer and combiner only
	if !tm.dnsWith(peer.ID) {
		return nil, fmt.Errorf("%s: the DNS mechanism is not enabled, and %s is not this agent's signer or combiner", msg.TypeToken, peer.ID)
	}
	return tm.DNSTransport.SendApp(ctx, peer, msg)
}

func (tm *MPTransportBridge) sendKeystate(ctx context.Context, peer *transport.Peer, req *PeerKeystateRequest) (*PeerKeystateResponse, error) {
	msg, err := keystateAppMessage(req, peer.ID)
	resp, err := tm.sendAppDNS(ctx, peer, msg, err)
	if err != nil {
		return nil, err
	}
	return &PeerKeystateResponse{
		ResponderID: peer.ID,
		Zone:        req.Zone,
		KeyTag:      req.KeyTag,
		Signal:      req.Signal,
		Accepted:    resp.Status == transport.ConfirmSuccess,
		Message:     resp.Message,
		Timestamp:   time.Now(),
	}, nil
}

func (tm *MPTransportBridge) sendEdits(ctx context.Context, peer *transport.Peer, req *PeerEditsRequest) (*PeerEditsResponse, error) {
	req.Instr = tm.stamps.messageStamp(req.Zone) // stamped when sent (rule 6)
	msg, err := editsAppMessage(req, peer.ID)
	resp, err := tm.sendAppDNS(ctx, peer, msg, err)
	if err != nil {
		return nil, err
	}
	return &PeerEditsResponse{
		ResponderID: peer.ID,
		Zone:        req.Zone,
		Accepted:    resp.Status == transport.ConfirmSuccess,
		Message:     resp.Message,
		Timestamp:   time.Now(),
	}, nil
}

// sendAnswer sends msg, the answer to an RFI that arrived on mechanism, on
// that mechanism first (#238). The transport's SendOn does the rest: a
// failure to deliver, or a /msg that does not take the verb, goes on the
// other mechanism, and a refusal the asker judged stops there. That refusal
// comes back as the asker's response, not accepted, as a refusal over DNS
// always has, also when it came on the other mechanism after the first failed
// to deliver. It returns the mechanism that carried the answer, or the one on
// which it was refused.
func (tm *MPTransportBridge) sendAnswer(ctx context.Context, mechanism string, peer *transport.Peer, msg *transport.AppMessage) (*transport.AppResponse, string, error) {
	resp, out, err := tm.TransportManager.SendOn(ctx, peer, mechanism, msg)
	appResp, _ := resp.(*transport.AppResponse)
	if err != nil {
		if out.Refuser != "" && appResp != nil {
			return appResp, out.Refuser, nil
		}
		return nil, "", err
	}
	if appResp == nil {
		return nil, "", fmt.Errorf("%s answer to %s: unexpected response %T", msg.TypeToken, peer.ID, resp)
	}
	if out.Carrier != out.First {
		lgTransport.Debug("answer sent on the other mechanism", "peer", peer.ID, "verb", msg.TypeToken,
			"failed", out.First, "used", out.Carrier, "err", out.FirstErr)
	}
	return appResp, out.Carrier, nil
}

// sendConfig sends a CONFIG answer on mechanism first, the one the RFI
// CONFIG arrived on (sendAnswer).
func (tm *MPTransportBridge) sendConfig(ctx context.Context, peer *transport.Peer, mechanism string, req *PeerConfigRequest) (*PeerConfigResponse, error) {
	req.Instr = tm.stamps.messageStamp(req.Zone) // stamped when sent (rule 6)
	if req.DistributionID == "" {
		// named here rather than by the transport, so that the send's stamp
		// is recorded under it
		req.DistributionID = transport.GenerateDistributionID()
	}
	tm.stamps.sent(req.DistributionID, peer.ID, req.Zone, req.Instr)
	msg, err := configAppMessage(req, peer.ID)
	if err != nil {
		return nil, err
	}
	resp, used, err := tm.sendAnswer(ctx, mechanism, peer, msg)
	if err != nil {
		return nil, err
	}
	return &PeerConfigResponse{
		ResponderID: peer.ID,
		Zone:        req.Zone,
		Accepted:    resp.Status == transport.ConfirmSuccess,
		Message:     resp.Message,
		Mechanism:   used,
		Timestamp:   time.Now(),
	}, nil
}

// sendAudit sends an AUDIT answer on mechanism first, the one the RFI AUDIT
// arrived on (sendAnswer).
func (tm *MPTransportBridge) sendAudit(ctx context.Context, peer *transport.Peer, mechanism string, req *PeerAuditRequest) (*PeerAuditResponse, error) {
	req.Instr = tm.stamps.messageStamp(req.Zone) // stamped when sent (rule 6)
	msg, err := auditAppMessage(req, peer.ID)
	if err != nil {
		return nil, err
	}
	resp, used, err := tm.sendAnswer(ctx, mechanism, peer, msg)
	if err != nil {
		return nil, err
	}
	return &PeerAuditResponse{
		ResponderID: peer.ID,
		Zone:        req.Zone,
		Accepted:    resp.Status == transport.ConfirmSuccess,
		Message:     resp.Message,
		Mechanism:   used,
		Timestamp:   time.Now(),
	}, nil
}

// sendStatusUpdate is fire-and-forget: no confirmation is awaited.
func (tm *MPTransportBridge) sendStatusUpdate(ctx context.Context, peer *transport.Peer, post *core.StatusUpdatePost) error {
	if tm.DNSTransport == nil {
		return fmt.Errorf("status-update: no DNS transport available")
	}
	msg, err := statusUpdateAppMessage(post, tm.DNSTransport.LocalID, peer.ID)
	_, err = tm.sendAppDNS(ctx, peer, msg, err)
	return err
}
