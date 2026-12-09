package tdnsmp

import (
	"context"

	"github.com/gorilla/mux"
	tdns "github.com/johanix/tdns/v2"
)

// SetupMPAgentRoutes registers agent-specific API routes on the
// existing API router. Called from main.go after SetupAPIRouter. Their
// roles over TCP are in mpRouteRoles.
func (conf *Config) SetupMPAgentRoutes(ctx context.Context, apirouter *mux.Router) {
	registerMPRouteRoles()
	kdb := conf.Config.Internal.KeyDB
	sr := apirouter.PathPrefix("/api/v1").Subrouter()
	sr.HandleFunc("/agent", conf.APIagent(ctx, conf.Config.Internal.RefreshZoneCh, NewHsyncDB(kdb))).Methods("POST")
	sr.HandleFunc("/imr", conf.APIimr()).Methods("POST")
	sr.HandleFunc("/gossip", APIgossip(conf)).Methods("POST")
	sr.HandleFunc("/router", APIrouter(conf.InternalMp.TransportManager)).Methods("POST")
	sr.HandleFunc("/peer", APIpeer(conf, conf.InternalMp.TransportManager, conf.InternalMp.AgentRegistry)).Methods("POST")
	sr.HandleFunc("/agent/hsync", conf.APIagentHsync(conf.InternalMp.HsyncDB)).Methods("POST")
	sr.HandleFunc("/zone/mplist", conf.APImplist()).Methods("POST")
	sr.HandleFunc("/agent/distrib", conf.APIagentDistrib(conf.InternalMp.DistributionCache)).Methods("POST")
	sr.HandleFunc("/agent/transaction", conf.APIagentTransaction(conf.InternalMp.DistributionCache)).Methods("POST")
	sr.HandleFunc("/agent/debug", conf.APIagentDebug()).Methods("POST")
	sr.HandleFunc("/keystore", conf.Config.Internal.KeyDB.APIkeystore(conf.Config)).Methods("POST")
	sr.HandleFunc("/truststore", kdb.APItruststore()).Methods("POST")
	sr.HandleFunc("/zone/parentsync", conf.apiZoneParentSync(ctx, tdns.APIzoneParentSync(ctx, &tdns.Globals.App, conf.Config.Internal.RefreshZoneCh, kdb))).Methods("POST")
	sr.HandleFunc("/zone/childsync", tdns.APIzoneChildSync(ctx, &tdns.Globals.App)).Methods("POST")
	sr.HandleFunc("/delegation", tdns.APIdelegation(conf.Config.Internal.DelegationSyncQ)).Methods("POST")
}
