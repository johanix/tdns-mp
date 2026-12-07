/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdnsmp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	tdns "github.com/johanix/tdns/v2"
)

// mpRouteBuilders are the functions that mount tdns-mp's management routes
// on the router tdns's SetupAPIRouter returns, where tdns's role check
// covers them.
var mpRouteBuilders = map[string]func(*Config, context.Context, *mux.Router){
	"SetupMPAgentRoutes":    (*Config).SetupMPAgentRoutes,
	"SetupMPSignerRoutes":   (*Config).SetupMPSignerRoutes,
	"SetupMPCombinerRoutes": (*Config).SetupMPCombinerRoutes,
	"SetupMPAuditorRoutes":  (*Config).SetupMPAuditorRoutes,
}

// separateRouters mount routes that are not the management API, each
// behind a check of its own: the sync API's (the TLSA middleware) and the
// auditor's web pages (their own login). The role table is not theirs.
var separateRouters = map[string]bool{
	"SetupAgentSyncRouter":    true,
	"SetupCombinerSyncRouter": true,
	"registerRoutes":          true, // auditorWebServer's
}

// mountedRoutes runs every route builder on a router of its own and returns
// each route it mounts (the mux path template, which is what tdns's role
// check looks up) with the builders that mount it.
func mountedRoutes(t *testing.T) map[string][]string {
	t.Helper()
	routes := map[string][]string{}
	for name, build := range mpRouteBuilders {
		conf := &Config{Config: &tdns.Config{}}
		conf.InternalMp.MsgQs = NewMsgQs() // the agent's debug route needs it
		r := mux.NewRouter()
		build(conf, context.Background(), r)
		err := r.Walk(func(rt *mux.Route, _ *mux.Router, _ []*mux.Route) error {
			if rt.GetHandler() == nil {
				return nil // the /api/v1 subrouter itself
			}
			tpl, err := rt.GetPathTemplate()
			if err != nil {
				return err
			}
			routes[tpl] = append(routes[tpl], name)
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if len(routes) < 20 {
		t.Fatalf("found only %d mounted routes; the walk is broken: %v", len(routes), routes)
	}
	return routes
}

// tdnsDeclares says whether route is one of tdns's own, whose roles tdns
// declares: tdns ignores a declaration of its own routes, so a probe command
// declared for one keeps the role it had. Only for a route that is not in
// mpRouteRoles: for any other, the probe would replace that declaration.
func tdnsDeclares(route string) bool {
	const probe = "\x00mp-route-roles-probe"
	before := tdns.RequiredApiRole(route, probe)
	try := tdns.RoleReadOnly
	if before == try {
		try = tdns.RoleReadWrite
	}
	tdns.RegisterApiRouteRoles(route, map[string]tdns.ApiRole{probe: try})
	return tdns.RequiredApiRole(route, probe) == before
}

// Every route a tdns-mp daemon mounts has its roles declared: in
// mpRouteRoles, or by tdns for the routes of tdns that tdns-mp mounts too.
// Without that a route needs admin, which only the local socket has, and
// answers 403 over TCP. And every route mpRouteRoles lists is mounted.
func TestMPRouteRolesCoverEveryMountedRoute(t *testing.T) {
	mounted := mountedRoutes(t)
	var routes []string
	for r := range mounted {
		routes = append(routes, r)
	}
	sort.Strings(routes)
	for _, route := range routes {
		if _, ok := mpRouteRoles[route]; ok {
			continue
		}
		if !tdnsDeclares(route) {
			t.Errorf("route %s (mounted by %s) has no entry in mpRouteRoles, so it needs admin over TCP: decide its roles",
				route, strings.Join(mounted[route], ", "))
		}
	}
	for route := range mpRouteRoles {
		if _, ok := mounted[route]; !ok {
			t.Errorf("mpRouteRoles has %s, which no route builder mounts", route)
		}
	}
}

// The declarations are in force: tdns answers each listed command with the
// role mpRouteRoles gives it, so none of them is a route of tdns's (which
// tdns would ignore), and a command not listed still needs admin.
func TestMPRouteRolesInForce(t *testing.T) {
	registerMPRouteRoles()
	for route, cmds := range mpRouteRoles {
		for cmd, want := range cmds {
			if got := tdns.RequiredApiRole(route, cmd); got != want {
				t.Errorf("%s %q: tdns says %s, mpRouteRoles %s", route, cmd, got, want)
			}
		}
		if _, star := cmds["*"]; star {
			continue
		}
		if got := tdns.RequiredApiRole(route, "no-such-command"); got != tdns.RoleAdmin {
			t.Errorf("%s: a command not listed needs %s, want admin (default deny)", route, got)
		}
	}
}

// Representative decisions, so that a change of one is a visible change of a
// test, not only of the table.
func TestMPRouteRoleClassification(t *testing.T) {
	registerMPRouteRoles()
	const (
		ro    = tdns.RoleReadOnly
		rw    = tdns.RoleReadWrite
		admin = tdns.RoleAdmin
	)
	for _, tc := range []struct {
		route, cmd string
		want       tdns.ApiRole
	}{
		// reports
		{"/api/v1/zone/mplist", "", ro}, // tdns-mpcli sends {}
		{"/api/v1/agent", "parentsync-status", ro},
		{"/api/v1/agent", "PARENTSYNC-STATUS", ro}, // tdns lower-cases the command
		{"/api/v1/agent/hsync", "hsync-zonestatus", ro},
		{"/api/v1/agent/debug", "queue-status", ro},
		{"/api/v1/gossip", "gossip-zone-state", ro},
		{"/api/v1/peer", "peer-ping", ro},
		{"/api/v1/router", "router-list", ro},
		{"/api/v1/signer/key", "status", ro},
		{"/api/v1/combiner/edits", "list", ro},
		{"/api/v1/combiner/config", "status", ro},
		{"/api/v1/auditor", "zones", ro},
		{"/api/v1/auditor", "eventlog-list", ro},
		// edits and actions
		{"/api/v1/agent", "add-rr", rw},
		{"/api/v1/agent", "parentsync-bootstrap", rw},
		{"/api/v1/agent", "discover", rw},
		{"/api/v1/agent/distrib", "op", rw},
		{"/api/v1/peer", "peer-reset", rw},
		{"/api/v1/router", "router-reset", rw},
		{"/api/v1/signer/key", "rollover", rw},
		{"/api/v1/signer/key", "policy-set", rw},
		{"/api/v1/combiner/edits", "approve", rw},
		{"/api/v1/combiner", "add", rw},
		{"/api/v1/auditor", "userdb-reload", rw},
		// the local socket only
		{"/api/v1/agent/debug", "inject-hello", admin},
		{"/api/v1/agent/debug", "send-sync-to", admin},
		{"/api/v1/agent/debug", "hsync-init-db", admin},
		{"/api/v1/auditor", "eventlog-clear", admin},
		{"/api/v1/agent", "", admin},                // a request without a command
		{"/api/v1/agent", "no-such-command", admin}, // default deny
		// routes of tdns that tdns-mp mounts too keep tdns's roles
		{"/api/v1/keystore", "dnssec-mgmt", admin},
		{"/api/v1/truststore", "list-child-keys", admin},
		{"/api/v1/imr", "imr-query", ro},
		{"/api/v1/zone/parentsync", "bootstrap", rw},
	} {
		if got := tdns.RequiredApiRole(tc.route, tc.cmd); got != tc.want {
			t.Errorf("%s %q needs %s, want %s", tc.route, tc.cmd, got, tc.want)
		}
	}

	// /agent's imr commands need what /imr's do: the same operations.
	for _, cmd := range []string{"imr-query", "imr-show", "imr-flush", "imr-reset"} {
		if a, i := tdns.RequiredApiRole("/api/v1/agent", cmd), tdns.RequiredApiRole("/api/v1/imr", cmd); a != i {
			t.Errorf("/api/v1/agent %q needs %s, /api/v1/imr %q %s", cmd, a, cmd, i)
		}
	}
}

// TestMPRouteRolesMatchTheHandlers holds mpRouteRoles to the code, as tdns's
// TestApiRoleTableMatchesTheHandlers holds tdns's table. It parses this
// package, finds every route the route builders mount and the handler each
// one calls, and collects the commands each handler dispatches on: a switch
// on its request's Command, a comparison of it with a string, in the handler
// or in a helper the handler hands the Command to. Then:
//
//   - the routes it found are the ones the builders mount (mountedRoutes), so
//     the parse misses none;
//   - every command a handler knows is listed for its route, unless the route
//     is admin for everything ("*": admin);
//   - a non-admin "*" only on a route whose handler has no command at all;
//   - every command listed still exists in its handler;
//   - a tdns-mp handler on a route of tdns's has only commands tdns lets a
//     network client run;
//   - no other function mounts a route, except the separate routers.
func TestMPRouteRolesMatchTheHandlers(t *testing.T) {
	fset := token.NewFileSet()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	funcs := map[string][]*ast.FuncDecl{}
	imports := map[*ast.FuncDecl]map[string]bool{} // the package names each function's file imports
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
		imported := importNames(f)
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok {
				funcs[fd.Name.Name] = append(funcs[fd.Name.Name], fd)
				imports[fd] = imported
			}
		}
	}
	if len(files) < 100 {
		t.Fatalf("parsed only %d files; run from the package directory", len(files))
	}

	type mount struct {
		handler  string // its function's name
		external bool   // not a function of this package (tdns's)
		builder  string
	}
	found := map[string][]mount{}
	for builder := range mpRouteBuilders {
		fds := funcs[builder]
		if len(fds) != 1 {
			t.Fatalf("route builder %s: %d declarations", builder, len(fds))
		}
		fd := fds[0]
		if !startsWithRegistration(fd) {
			t.Errorf("%s does not begin with registerMPRouteRoles(): its routes would need admin over TCP", builder)
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "HandleFunc" {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				t.Errorf("%s: a route whose path is not a string literal, at %s", builder, fset.Position(call.Pos()))
				return true
			}
			p, _ := strconv.Unquote(lit.Value)
			h, ok := call.Args[1].(*ast.CallExpr)
			if !ok {
				t.Errorf("%s: route %s: the handler is not built by a call, at %s", builder, p, fset.Position(call.Pos()))
				return true
			}
			m := mount{builder: builder}
			switch fn := h.Fun.(type) {
			case *ast.Ident:
				m.handler = fn.Name
			case *ast.SelectorExpr:
				m.handler = fn.Sel.Name
				if x, ok := fn.X.(*ast.Ident); ok && imports[fd][x.Name] {
					m.external = true
				}
			}
			if len(funcs[m.handler]) == 0 {
				m.external = true
			}
			route := path.Join("/api/v1", p)
			found[route] = append(found[route], m)
			return true
		})
	}

	// The parse found what the builders mount: no more, no fewer.
	mounted := mountedRoutes(t)
	for route, builders := range mounted {
		var parsed []string
		for _, m := range found[route] {
			parsed = append(parsed, m.builder)
		}
		sort.Strings(builders)
		sort.Strings(parsed)
		if strings.Join(builders, ",") != strings.Join(parsed, ",") {
			t.Errorf("route %s: mounted by %v, but the parse found it in %v: mount routes with HandleFunc in the builder itself", route, builders, parsed)
		}
	}
	for route := range found {
		if _, ok := mounted[route]; !ok {
			t.Errorf("the parse found route %s, which no builder mounts", route)
		}
	}

	ncmds := 0
	for route, ms := range found {
		m := ms[0]
		for _, o := range ms[1:] {
			if o.handler != m.handler {
				t.Errorf("route %s: handler %s in %s, %s in %s; the role table is per route", route, m.handler, m.builder, o.handler, o.builder)
			}
		}
		table, mine := mpRouteRoles[route]
		if !mine {
			// tdns's route (TestMPRouteRolesCoverEveryMountedRoute says
			// when it is not): tdns's own handler is tdns's test's business,
			// a handler of tdns-mp's on it is this test's.
			if m.external || !tdnsDeclares(route) {
				continue
			}
			for _, c := range handlerCommands(t, funcs, m.handler) {
				if tdns.RequiredApiRole(route, c) == tdns.RoleAdmin {
					t.Errorf("route %s is tdns's, but command %q of tdns-mp's %s needs admin there over TCP: tdns does not list it", route, c, m.handler)
				}
			}
			continue
		}
		if m.external {
			t.Errorf("route %s is in mpRouteRoles, but its handler %s is not tdns-mp's, so this test cannot hold its commands to the table", route, m.handler)
			continue
		}
		cmds := handlerCommands(t, funcs, m.handler)
		ncmds += len(cmds)
		star, hasStar := table["*"]
		allAdmin := hasStar && star == tdns.RoleAdmin
		if hasStar && !allAdmin && len(cmds) > 0 {
			t.Errorf("route %s: a non-admin \"*\" on a handler with commands %v; list them instead", route, cmds)
		}
		known := map[string]bool{}
		for _, c := range cmds {
			known[c] = true
			if _, ok := table[c]; !ok && !allAdmin {
				t.Errorf("route %s: command %q (in %s) is not in mpRouteRoles; decide its role", route, c, m.handler)
			}
		}
		for c := range table {
			if c != "" && c != "*" && !known[c] {
				t.Errorf("route %s: mpRouteRoles lists %q, which %s no longer has", route, c, m.handler)
			}
		}
	}
	if ncmds < 80 {
		t.Errorf("found only %d commands in the handlers; the parse is broken", ncmds)
	}

	// No route is mounted anywhere else: a route mounted outside the builders
	// would be outside this test too.
	mountCalls := map[string]bool{"HandleFunc": true, "Handle": true, "Path": true, "PathPrefix": true}
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if _, ok := mpRouteBuilders[fd.Name.Name]; ok || separateRouters[fd.Name.Name] {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && mountCalls[sel.Sel.Name] {
					t.Errorf("%s mounts a route (%s, at %s): mount management routes in a SetupMP*Routes builder, where the role table covers them",
						fd.Name.Name, sel.Sel.Name, fset.Position(call.Pos()))
				}
				return true
			})
		}
	}
}

// startsWithRegistration says whether fd's first statement is the call
// registerMPRouteRoles(), so that the roles are declared before any route
// is mounted, and so before the API serves.
func startsWithRegistration(fd *ast.FuncDecl) bool {
	if fd.Body == nil || len(fd.Body.List) == 0 {
		return false
	}
	es, ok := fd.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := es.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	return ok && id.Name == "registerMPRouteRoles" && len(call.Args) == 0
}

// importNames returns the names under which f refers to the packages it
// imports.
func importNames(f *ast.File) map[string]bool {
	names := map[string]bool{}
	for _, imp := range f.Imports {
		if imp.Name != nil {
			names[imp.Name.Name] = true
			continue
		}
		p, _ := strconv.Unquote(imp.Path.Value)
		base := path.Base(p)
		if len(base) > 1 && base[0] == 'v' && strings.Trim(base[1:], "0123456789") == "" {
			base = path.Base(path.Dir(p)) // a major version suffix
		}
		names[base] = true
	}
	return names
}

// handlerCommands collects the commands the handler function name dispatches
// on, lower-cased and trimmed as tdns's RequiredApiRole does: the string
// cases of a switch on a request's Command and the strings it is compared
// with, in the handler and in the helpers it hands the Command to.
func handlerCommands(t *testing.T, funcs map[string][]*ast.FuncDecl, name string) []string {
	t.Helper()
	fds := funcs[name]
	if len(fds) != 1 {
		t.Errorf("handler %s: %d declarations", name, len(fds))
		return nil
	}
	seen := map[string]bool{}
	readsCommand := func(e ast.Expr) bool {
		found := false
		ast.Inspect(e, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Command" {
				found = true
			}
			return !found
		})
		return found
	}
	collect(fds[0], readsCommand, funcs, seen, map[*ast.FuncDecl]bool{})
	var out []string
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// collect adds to seen the commands fd dispatches on, where isCmd says which
// expressions hold the command, and follows the calls that hand one to a
// function of this package.
func collect(fd *ast.FuncDecl, isCmd func(ast.Expr) bool, funcs map[string][]*ast.FuncDecl, seen map[string]bool, visited map[*ast.FuncDecl]bool) {
	if visited[fd] || fd.Body == nil {
		return
	}
	visited[fd] = true
	add := func(e ast.Expr) {
		if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			s, _ := strconv.Unquote(lit.Value)
			seen[strings.ToLower(strings.TrimSpace(s))] = true
		}
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SwitchStmt:
			if n.Tag != nil && isCmd(n.Tag) {
				for _, st := range n.Body.List {
					for _, e := range st.(*ast.CaseClause).List {
						add(e)
					}
				}
			}
		case *ast.BinaryExpr:
			if n.Op == token.EQL || n.Op == token.NEQ {
				if isCmd(n.X) {
					add(n.Y)
				}
				if isCmd(n.Y) {
					add(n.X)
				}
			}
		case *ast.CallExpr:
			var callee string
			switch fn := n.Fun.(type) {
			case *ast.Ident:
				callee = fn.Name
			case *ast.SelectorExpr:
				callee = fn.Sel.Name
			}
			cands := funcs[callee]
			if len(cands) != 1 {
				return true
			}
			params := paramNames(cands[0])
			for i, a := range n.Args {
				if i < len(params) && params[i] != "_" && isCmd(a) {
					p := params[i]
					collect(cands[0], func(e ast.Expr) bool {
						id, ok := e.(*ast.Ident)
						return ok && id.Name == p
					}, funcs, seen, visited)
				}
			}
		}
		return true
	})
}

// paramNames lists fd's parameters by position.
func paramNames(fd *ast.FuncDecl) []string {
	var out []string
	for _, f := range fd.Type.Params.List {
		if len(f.Names) == 0 {
			out = append(out, "_")
			continue
		}
		for _, n := range f.Names {
			out = append(out, n.Name)
		}
	}
	return out
}

// Over TCP, through tdns's role check as a daemon runs it: a read-only
// client reaches tdns-mp's reports and is refused its edits, a read-write
// client reaches the edits, and the test levers stay on the local socket.
// The routes are mounted as the builders mount them, on a second /api/v1
// subrouter of tdns's router, with a handler that only answers.
func TestMPRoutesOverTCP(t *testing.T) {
	registerMPRouteRoles()
	certs := map[string]tls.Certificate{}
	pins := map[string]string{}
	for _, n := range []string{"reader", "writer", "stranger"} {
		certs[n], pins[n] = testMPClientCert(t, n)
	}
	dir := t.TempDir()
	conf := &tdns.Config{}
	conf.ApiServer.AccessFile = filepath.Join(dir, "access.yaml")
	conf.Internal.ServerErrors = tdns.NewServerErrorRegistry()
	access := "clients:\n" +
		"  - {name: reader, pin: " + pins["reader"] + ", role: read-only}\n" +
		"  - {name: writer, pin: " + pins["writer"] + ", role: read-write}\n"
	if err := os.WriteFile(conf.ApiServer.AccessFile, []byte(access), 0o600); err != nil {
		t.Fatal(err)
	}
	rtr, err := conf.SetupSimpleAPIRouter(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	sr := rtr.PathPrefix("/api/v1").Subrouter()
	answer := func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Write([]byte("ok"))
	}
	for _, p := range []string{"/zone/mplist", "/peer", "/agent", "/agent/debug", "/combiner/edits", "/signer/key", "/auditor"} {
		sr.HandleFunc(p, answer).Methods("POST")
	}
	srv := httptest.NewUnstartedServer(rtr)
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	call := func(who, route, body string) (int, string) {
		t.Helper()
		tc := &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{certs[who]}}
		cl := &http.Client{Transport: &http.Transport{TLSClientConfig: tc}}
		defer cl.CloseIdleConnections()
		resp, err := cl.Post(srv.URL+route, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for _, tc := range []struct {
		who, route, body string
		want             int
		says             string // in a refusal
	}{
		{"reader", "/api/v1/zone/mplist", `{}`, 200, ""},
		{"reader", "/api/v1/peer", `{"command":"peer-ping","peer_id":"a."}`, 200, ""},
		{"reader", "/api/v1/agent", `{"command":"parentsync-status","zone":"a."}`, 200, ""},
		{"reader", "/api/v1/agent/debug", `{"command":"queue-status"}`, 200, ""},
		{"reader", "/api/v1/combiner/edits", `{"command":"list","zone":"a."}`, 200, ""},
		{"reader", "/api/v1/signer/key", `{"command":"status","zone":"a."}`, 200, ""},
		{"reader", "/api/v1/peer", `{"command":"peer-reset","peer_id":"a."}`, 403, "needs read-write; reader is read-only"},
		{"reader", "/api/v1/combiner/edits", `{"command":"approve","edit_id":1}`, 403, "needs read-write"},
		{"writer", "/api/v1/peer", `{"command":"peer-reset","peer_id":"a."}`, 200, ""},
		{"writer", "/api/v1/combiner/edits", `{"command":"approve","edit_id":1}`, 200, ""},
		{"writer", "/api/v1/signer/key", `{"command":"rollover","zone":"a."}`, 200, ""},
		{"writer", "/api/v1/agent/debug", `{"command":"inject-hello"}`, 403, "needs admin"},
		{"writer", "/api/v1/auditor", `{"command":"eventlog-clear","all":true}`, 403, "needs admin"},
		{"writer", "/api/v1/agent", `{"command":"no-such-command"}`, 403, "needs admin"},
		{"stranger", "/api/v1/zone/mplist", `{}`, 403, "not an\nenabled client"},
	} {
		st, body := call(tc.who, tc.route, tc.body)
		if st != tc.want || (tc.says != "" && !strings.Contains(body, tc.says)) {
			t.Errorf("%s %s %s: %d %q, want %d saying %q", tc.who, tc.route, tc.body, st, body, tc.want, tc.says)
		}
	}
}

// testMPClientCert makes a self-signed client certificate and returns it with
// its certificate pin.
func testMPClientCert(t *testing.T, cn string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, tdns.SPKISHA256(leaf)
}
