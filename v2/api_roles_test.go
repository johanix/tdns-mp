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
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"math/big"
	"net"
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
//   - each route in mpRouteRoles has one handler in every builder that
//     mounts it, as the table is per route; a route of tdns's keeps tdns's
//     roles whichever handler a daemon mounts on it (the agent's
//     /zone/parentsync wraps tdns's handler, the signer's is tdns's own);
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
	consts := stringConsts(files)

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
		table, mine := mpRouteRoles[route]
		if !mine {
			// tdns's route (TestMPRouteRolesCoverEveryMountedRoute says
			// when it is not): tdns's own handler is tdns's test's business,
			// a handler of tdns-mp's on it is this test's. The roles are
			// tdns's whichever handler serves, so daemons may mount
			// different ones on it: check each handler of tdns-mp's.
			var mpHandlers []string
			seen := map[string]bool{}
			for _, m := range ms {
				if !m.external && !seen[m.handler] {
					seen[m.handler] = true
					mpHandlers = append(mpHandlers, m.handler)
				}
			}
			if len(mpHandlers) == 0 || !tdnsDeclares(route) {
				continue
			}
			for _, h := range mpHandlers {
				for _, c := range handlerCommands(t, funcs, consts, h) {
					if tdns.RequiredApiRole(route, c) == tdns.RoleAdmin {
						t.Errorf("route %s is tdns's, but command %q of tdns-mp's %s needs admin there over TCP: tdns does not list it", route, c, h)
					}
				}
			}
			continue
		}
		m := ms[0]
		for _, o := range ms[1:] {
			if o.handler != m.handler {
				t.Errorf("route %s: handler %s in %s, %s in %s; the role table is per route", route, m.handler, m.builder, o.handler, o.builder)
			}
		}
		if m.external {
			t.Errorf("route %s is in mpRouteRoles, but its handler %s is not tdns-mp's, so this test cannot hold its commands to the table", route, m.handler)
			continue
		}
		cmds := handlerCommands(t, funcs, consts, m.handler)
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
// with, in the handler and in the helpers it hands the Command to. A case
// or a comparison may name a string constant of this package (consts); one
// that is neither a string nor such a constant fails the test, as its
// command could not be held to the table.
func handlerCommands(t *testing.T, funcs map[string][]*ast.FuncDecl, consts pkgConsts, name string) []string {
	t.Helper()
	fds := funcs[name]
	if len(fds) != 1 {
		t.Errorf("handler %s: %d declarations", name, len(fds))
		return nil
	}
	seen := map[string]bool{}
	var unresolved []string
	collect(fds[0], "", readsCommand, funcs, consts, seen, &unresolved, map[collectVisit]bool{})
	for _, u := range unresolved {
		t.Errorf("handler %s: %s; use a string, or a string constant of this package", name, u)
	}
	var out []string
	for c := range seen {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// readsCommand says whether e reads a request's Command.
func readsCommand(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Command" {
			found = true
		}
		return !found
	})
	return found
}

// pkgConsts are the string constants a package declares at package level:
// those whose value is a string literal.
type pkgConsts struct {
	byName map[string]string       // each one's value
	specs  map[*ast.ValueSpec]bool // their declarations
}

// stringConsts returns the string constants the files declare at package
// level.
func stringConsts(files []*ast.File) pkgConsts {
	pc := pkgConsts{byName: map[string]string{}, specs: map[*ast.ValueSpec]bool{}}
	for _, f := range files {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, sp := range gd.Specs {
				vs := sp.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						pc.byName[n.Name], _ = strconv.Unquote(lit.Value)
						pc.specs[vs] = true
					}
				}
			}
		}
	}
	return pc
}

// resolve returns the value of the package's string constant that id names,
// if it names one. The parse resolves the names a file declares: a name
// declared in the function (a local constant or variable, a parameter) is
// resolved to that declaration, and is no package constant even when one of
// the package's has its name; one declared at package level in the same file
// is resolved to its spec. A name the file leaves unresolved is declared in
// another file of the package, at package level, as nothing local can be.
func (pc pkgConsts) resolve(id *ast.Ident) (string, bool) {
	s, ok := pc.byName[id.Name]
	if !ok {
		return "", false
	}
	if id.Obj == nil {
		return s, true
	}
	if vs, isSpec := id.Obj.Decl.(*ast.ValueSpec); id.Obj.Kind == ast.Con && isSpec && pc.specs[vs] {
		return s, true
	}
	return "", false
}

// collectVisit is a function as collect scans it: for the parameter that
// holds the command, or "" for the handler's own scan, which reads a
// request's Command.
type collectVisit struct {
	fd    *ast.FuncDecl
	param string
}

// collect adds to seen the commands fd dispatches on, where isCmd says which
// expressions hold the command, and follows the calls that hand one to a
// function of this package. tracked names the parameter isCmd looks for, ""
// in the handler: a helper given the command in two parameters is scanned
// for each, and a call back to a function scanned for the same parameter
// ends there. A case or a comparison that is neither a string nor one of
// consts goes to unresolved: a command the table cannot be held to. A number
// is no command (len(req.Command) == 0).
func collect(fd *ast.FuncDecl, tracked string, isCmd func(ast.Expr) bool, funcs map[string][]*ast.FuncDecl, consts pkgConsts, seen map[string]bool, unresolved *[]string, visited map[collectVisit]bool) {
	v := collectVisit{fd, tracked}
	if visited[v] || fd.Body == nil {
		return
	}
	visited[v] = true
	add := func(e ast.Expr) {
		switch e := ast.Unparen(e).(type) {
		case *ast.BasicLit:
			if e.Kind == token.STRING {
				s, _ := strconv.Unquote(e.Value)
				seen[strings.ToLower(strings.TrimSpace(s))] = true
			}
			return
		case *ast.Ident:
			if s, ok := consts.resolve(e); ok {
				seen[strings.ToLower(strings.TrimSpace(s))] = true
				return
			}
		}
		*unresolved = append(*unresolved, fmt.Sprintf("%s dispatches on %s, which is not a string or a string constant", fd.Name.Name, types.ExprString(e)))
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
					collect(cands[0], p, func(e ast.Expr) bool {
						id, ok := e.(*ast.Ident)
						return ok && id.Name == p
					}, funcs, consts, seen, unresolved, visited)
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

// mpAPIOverTLS serves tdns's API router as a daemon runs it, over TLS with
// client certificates and tdns's role check: reader (read-only) and writer
// (read-write) are clients in the access file, stranger is not. mount
// mounts routes on a second /api/v1 subrouter, as the builders do. It
// returns a call that posts body to route as who.
func mpAPIOverTLS(t *testing.T, mount func(sr *mux.Router)) func(who, route, body string) (int, string) {
	t.Helper()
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
	mount(rtr.PathPrefix("/api/v1").Subrouter())
	srv := httptest.NewUnstartedServer(rtr)
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return func(who, route, body string) (int, string) {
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
}

// Over TCP, through tdns's role check as a daemon runs it: a read-only
// client reaches tdns-mp's reports and is refused its edits, a read-write
// client reaches the edits, and the test levers stay on the local socket.
// The routes are mounted as the builders mount them, with a handler that
// answers with the body it got, so that a request let through is seen to
// reach the handler as the client sent it, after the role check has read
// its command.
func TestMPRoutesOverTCP(t *testing.T) {
	registerMPRouteRoles()
	echo := func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Write(b)
	}
	call := mpAPIOverTLS(t, func(sr *mux.Router) {
		for _, p := range []string{"/zone/mplist", "/peer", "/agent", "/agent/debug", "/combiner/edits", "/signer/key", "/auditor"} {
			sr.HandleFunc(p, echo).Methods("POST")
		}
	})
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
		if tc.want == http.StatusOK && body != tc.body {
			t.Errorf("%s %s %s: the handler got %q", tc.who, tc.route, tc.body, body)
		}
	}
}

// send-rfi CONFIG sig0key asks the zone's other voting members for its SIG(0)
// key, and their answers, private key included, are the management response.
// It needs admin, as key material does in tdns; the RFIs that hand over no
// key stay read-write. No identity is not admin.
func TestSig0KeyRfiNeedsAdmin(t *testing.T) {
	admin := tdns.ApiIdentity{Name: "local", Role: tdns.RoleAdmin, Via: tdns.ApiViaSocket}
	writer := tdns.ApiIdentity{Name: "writer", Role: tdns.RoleReadWrite, Via: tdns.ApiViaCertificate}
	for _, tc := range []struct {
		id       tdns.ApiIdentity
		known    bool
		typ, sub string
		refused  bool
	}{
		{admin, true, "CONFIG", "sig0key", false},
		{writer, true, "CONFIG", "sig0key", true},
		{writer, true, "config", "SIG0KEY", true}, // any case
		{writer, true, " CONFIG ", "sig0key ", true},
		{tdns.ApiIdentity{}, false, "CONFIG", "sig0key", true},
		{writer, true, "CONFIG", "upstream", false},
		{writer, true, "CONFIG", "downstream", false},
		{writer, true, "SYNC", "", false}, // agent resync --pull
		{writer, true, "AUDIT", "", false},
	} {
		why := sig0KeyRfiRefusal(tc.id, tc.known, &AgentMgmtPost{Command: "send-rfi", RfiType: tc.typ, RfiSubtype: tc.sub})
		if (why != "") != tc.refused {
			t.Errorf("%s (known %v) send-rfi %q %q: refusal %q, want refused %v", tc.id.Role, tc.known, tc.typ, tc.sub, why, tc.refused)
		}
	}
}

// fakeRfiEngine stands in for the agent's engine on rig's command queues: it
// answers every request with key, as a peer's answer to CONFIG sig0key
// carries the zone's key, and passes on what it got.
func fakeRfiEngine(t *testing.T, rig *agentAPIRig, key string) <-chan AgentMgmtPost {
	t.Helper()
	rig.msgQs.DebugCommand = make(chan *AgentMgmtPostPlus, 4)
	reached := make(chan AgentMgmtPost, 16)
	answer := func(p *AgentMgmtPostPlus) {
		reached <- p.AgentMgmtPost
		p.Response <- &AgentMgmtResponse{
			Msg:         "the engine answered",
			RfiResponse: map[AgentId]*RfiData{"peer.example.": {Status: "ok", ConfigData: map[string]string{"privatekey": key}}},
		}
	}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case p := <-rig.msgQs.Command:
				answer(p)
			case p := <-rig.msgQs.DebugCommand:
				answer(p)
			case <-stop:
				return
			}
		}
	}()
	return reached
}

// rfiPost is the body of a send-rfi of type typ and subtype sub for zone.
func rfiPost(t *testing.T, zone, typ, sub string) string {
	t.Helper()
	b, err := json.Marshal(AgentMgmtPost{Command: "send-rfi", MessageType: AgentMsgRfi, Zone: ZoneName(zone), RfiType: typ, RfiSubtype: sub})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Over TCP, through tdns's role check and the real /agent and /agent/debug
// handlers: a read-write client is refused send-rfi CONFIG sig0key (403, and
// nothing reaches the engine, so no key comes back), and may still send a
// SYNC RFI, which agent resync --pull does.
func TestSig0KeyRfiOverTCPNeedsAdmin(t *testing.T) {
	registerMPRouteRoles()
	const zone = "sig0rfi.api.example."
	const secret = "the-zone-sig0-private-key"
	rig := newAgentAPIRig(t, roleA, zone)
	reached := fakeRfiEngine(t, rig, secret)

	call := mpAPIOverTLS(t, func(sr *mux.Router) {
		sr.HandleFunc("/agent", rig.conf.APIagent(t.Context(), nil, nil)).Methods("POST")
		sr.HandleFunc("/agent/debug", rig.conf.APIagentDebug()).Methods("POST")
	})
	for _, route := range []string{"/api/v1/agent", "/api/v1/agent/debug"} {
		for _, ts := range [][2]string{{"CONFIG", "sig0key"}, {"config", "SIG0KEY"}} {
			st, body := call("writer", route, rfiPost(t, zone, ts[0], ts[1]))
			if st != http.StatusForbidden || !strings.Contains(body, "needs admin") || strings.Contains(body, secret) {
				t.Errorf("writer %s send-rfi %s %s: %d %q, want 403 saying needs admin, with no key", route, ts[0], ts[1], st, body)
			}
		}
		if st, body := call("writer", route, rfiPost(t, zone, "SYNC", "")); st != http.StatusOK || !strings.Contains(body, "the engine answered") {
			t.Errorf("writer %s send-rfi SYNC: %d %q, want 200 from the engine", route, st, body)
		}
		if st, body := call("reader", route, rfiPost(t, zone, "SYNC", "")); st != http.StatusForbidden || !strings.Contains(body, "needs read-write") {
			t.Errorf("reader %s send-rfi SYNC: %d %q, want 403 saying needs read-write", route, st, body)
		}
	}
	// Every call has had its answer, so what reached the engine is here.
	if n := len(reached); n != 2 {
		t.Errorf("%d requests reached the engine, want the 2 SYNC RFIs", n)
	}
	for n := len(reached); n > 0; n-- {
		if p := <-reached; p.RfiType != "SYNC" {
			t.Errorf("a %s %s RFI reached the engine", p.RfiType, p.RfiSubtype)
		}
	}
}

// /agent refuses a read-write client send-rfi CONFIG sig0key before it looks
// the zone up: 403 for a zone it does not have too, so the refusal does not
// say which zones it has (CodeRabbit on #422). The admin on the local socket
// still learns that the zone is unknown. Neither reaches the engine.
func TestSig0KeyRfiForAnUnknownZoneNeedsAdminFirst(t *testing.T) {
	registerMPRouteRoles()
	const zone = "sig0known.api.example."
	const unknown = "sig0unknown.api.example."
	const secret = "the-zone-sig0-private-key"
	rig := newAgentAPIRig(t, roleA, zone)
	reached := fakeRfiEngine(t, rig, secret)
	mount := func(sr *mux.Router) {
		sr.HandleFunc("/agent", rig.conf.APIagent(t.Context(), nil, nil)).Methods("POST")
	}

	tcp := mpAPIOverTLS(t, mount)
	for _, z := range []string{zone, unknown} {
		st, body := tcp("writer", "/api/v1/agent", rfiPost(t, z, "CONFIG", "sig0key"))
		if st != http.StatusForbidden || !strings.Contains(body, "needs admin") || strings.Contains(body, "unknown") {
			t.Errorf("writer send-rfi CONFIG sig0key for %s: %d %q, want 403 saying needs admin, whether the zone is known or not", z, st, body)
		}
	}
	sock := mpAPIOnSocket(t, mount)
	if st, body := sock("/api/v1/agent", rfiPost(t, unknown, "CONFIG", "sig0key")); st != http.StatusOK || !strings.Contains(body, "Zone "+unknown+" is unknown") {
		t.Errorf("local socket send-rfi CONFIG sig0key for %s: %d %q, want 200 saying the zone is unknown", unknown, st, body)
	}
	if n := len(reached); n != 0 {
		t.Errorf("%d requests reached the engine, want none", n)
	}
}

// mpAPIOnSocket serves tdns's API router on the local admin socket as a
// daemon serves it: tdns.APIdispatcher with apiserver.socket set and no TCP
// address, so that each request carries tdns.FromLocalSocket and tdns's role
// check makes its caller admin. mount mounts routes on a second /api/v1
// subrouter, as the builders do. It returns a call that posts body to route
// on the socket.
func mpAPIOnSocket(t *testing.T, mount func(sr *mux.Router)) func(route, body string) (int, string) {
	t.Helper()
	// A unix socket's path is short (tdns.CheckApiSocketPath), and a test's
	// own temporary directory may be too long for one. The directory must be
	// 0700, as MkdirTemp makes it.
	dir, err := os.MkdirTemp("", "mpsock")
	if err == nil && tdns.CheckApiSocketPath(filepath.Join(dir, "api.sock")) != nil {
		os.RemoveAll(dir)
		dir, err = os.MkdirTemp("/tmp", "mpsock")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "api.sock")
	if err := tdns.CheckApiSocketPath(sock); err != nil {
		t.Fatal(err)
	}

	conf := &tdns.Config{}
	conf.ApiServer.Socket = sock
	conf.ApiServer.AccessFile = filepath.Join(dir, "access.yaml") // none: no TLS clients
	conf.Internal.ServerErrors = tdns.NewServerErrorRegistry()
	rtr, err := conf.SetupSimpleAPIRouter(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	mount(rtr.PathPrefix("/api/v1").Subrouter())
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	if err := tdns.APIdispatcher(conf, rtr, done); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("the local admin socket is not served: %v", err)
	}

	return func(route, body string) (int, string) {
		t.Helper()
		cl := &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		}}
		defer cl.CloseIdleConnections()
		resp, err := cl.Post("http://local"+route, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
}

// On the local admin socket, served as tdns serves it, the caller is admin:
// send-rfi CONFIG sig0key goes through the real /agent and /agent/debug
// handlers to the engine, and the engine's answer, the key, comes back.
func TestSig0KeyRfiOnTheLocalSocket(t *testing.T) {
	registerMPRouteRoles()
	const zone = "sig0sock.api.example."
	const secret = "the-zone-sig0-private-key"
	rig := newAgentAPIRig(t, roleA, zone)
	reached := fakeRfiEngine(t, rig, secret)

	call := mpAPIOnSocket(t, func(sr *mux.Router) {
		sr.HandleFunc("/agent", rig.conf.APIagent(t.Context(), nil, nil)).Methods("POST")
		sr.HandleFunc("/agent/debug", rig.conf.APIagentDebug()).Methods("POST")
	})
	for _, route := range []string{"/api/v1/agent", "/api/v1/agent/debug"} {
		st, body := call(route, rfiPost(t, zone, "CONFIG", "sig0key"))
		if st != http.StatusOK || !strings.Contains(body, "the engine answered") || !strings.Contains(body, secret) {
			t.Errorf("local socket %s send-rfi CONFIG sig0key: %d %q, want 200 with the engine's answer and its key", route, st, body)
		}
	}
	if n := len(reached); n != 2 {
		t.Fatalf("%d requests reached the engine, want the 2 CONFIG sig0key RFIs", n)
	}
	for range 2 {
		if p := <-reached; p.Command != "send-rfi" || p.RfiType != "CONFIG" || p.RfiSubtype != "sig0key" || p.Zone != zone {
			t.Errorf("the engine got %s %s %s for %s, want send-rfi CONFIG sig0key for %s", p.Command, p.RfiType, p.RfiSubtype, p.Zone, zone)
		}
	}
}

// config and dump-agentregistry are reports, read-only. The registry's
// LocalAgent is the live multi-provider config, into which SetupAgent reads
// the agent API's certificate and private key (Api.CertData, Api.KeyData):
// a read-only client over TCP gets both reports without them, and the live
// config keeps them.
func TestAgentReportsCarryNoApiKey(t *testing.T) {
	registerMPRouteRoles()
	const keyPEM = "-----BEGIN EC PRIVATE KEY-----\nthe-agent-api-private-key\n-----END EC PRIVATE KEY-----\n"
	const certPEM = "-----BEGIN CERTIFICATE-----\nthe-agent-api-certificate\n-----END CERTIFICATE-----\n"
	const self = "agent.reports.api.example."
	conf := &Config{Config: &tdns.Config{}}
	mp := &MultiProviderConf{Role: "agent", Identity: self}
	mp.Api.CertData, mp.Api.KeyData = certPEM, keyPEM
	conf.SetMpConfig(mp)
	conf.InternalMp.MsgQs = &MsgQs{DebugCommand: make(chan *AgentMgmtPostPlus, 1)}
	conf.InternalMp.AgentRegistry = conf.NewAgentRegistry()

	call := mpAPIOverTLS(t, func(sr *mux.Router) {
		sr.HandleFunc("/agent", conf.APIagent(t.Context(), nil, nil)).Methods("POST")
		sr.HandleFunc("/agent/debug", conf.APIagentDebug()).Methods("POST")
	})
	for _, tc := range []struct {
		route, cmd string
		local      func(AgentMgmtResponse) *MultiProviderConf
	}{
		{"/api/v1/agent", "config", func(r AgentMgmtResponse) *MultiProviderConf { return &r.AgentConfig }},
		{"/api/v1/agent/debug", "dump-agentregistry", func(r AgentMgmtResponse) *MultiProviderConf {
			if r.AgentRegistry == nil {
				return nil
			}
			return r.AgentRegistry.LocalAgent
		}},
	} {
		st, body := call("reader", tc.route, `{"command":"`+tc.cmd+`"}`)
		if st != http.StatusOK {
			t.Errorf("reader %s %s: %d %q, want 200", tc.route, tc.cmd, st, body)
			continue
		}
		for _, s := range []string{"the-agent-api-private-key", "PRIVATE KEY", "the-agent-api-certificate"} {
			if strings.Contains(body, s) {
				t.Errorf("reader %s %s: the response carries %q", tc.route, tc.cmd, s)
			}
		}
		var resp AgentMgmtResponse
		if err := json.Unmarshal([]byte(body), &resp); err != nil {
			t.Fatalf("%s %s: %v", tc.route, tc.cmd, err)
		}
		if lc := tc.local(resp); lc == nil || lc.Identity != self {
			t.Errorf("reader %s %s: no local agent config in %q", tc.route, tc.cmd, body)
		}
	}
	if mp.Api.KeyData != keyPEM || mp.Api.CertData != certPEM {
		t.Errorf("the live config lost the API certificate or key: %q %q", mp.Api.CertData, mp.Api.KeyData)
	}
}

// The API serves before SetupAgent reads the agent API's certificate and
// private key into the live config (StartMPAgent starts the dispatcher
// first), so config and dump-agentregistry, read-only over TCP, may run
// while it writes them. Neither reads the live config: run under -race (make
// test-race), a report that copied it would race with the writes below
// (CodeRabbit on #422).
func TestAgentReportsDoNotReadTheConfigSetupAgentWrites(t *testing.T) {
	const self = "agent.setup.api.example."
	conf := &Config{Config: &tdns.Config{}}
	mp := &MultiProviderConf{Role: "agent", Identity: self}
	conf.SetMpConfig(mp)
	conf.InternalMp.MsgQs = &MsgQs{DebugCommand: make(chan *AgentMgmtPostPlus, 1)}
	conf.InternalMp.AgentRegistry = conf.NewAgentRegistry()
	agent := conf.APIagent(t.Context(), nil, nil)
	debug := conf.APIagentDebug()

	stop, written := make(chan struct{}), make(chan struct{})
	go func() { // as SetupAgent does, for as long as the reports run
		defer close(written)
		for {
			mp.Api.CertData = "the-agent-api-certificate"
			mp.Api.KeyData = "the-agent-api-private-key"
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	for _, tc := range []struct {
		cmd string
		h   http.HandlerFunc
	}{{"config", agent}, {"dump-agentregistry", debug}} {
		rec := httptest.NewRecorder()
		tc.h(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"command":"`+tc.cmd+`"}`)))
		if body := rec.Body.String(); rec.Code != http.StatusOK || !strings.Contains(body, self) || strings.Contains(body, "the-agent-api-") {
			t.Errorf("%s: %d %q, want 200 with the local agent's config and no API certificate or key", tc.cmd, rec.Code, body)
		}
	}
	close(stop)
	<-written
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

// A handler may dispatch on a string constant of this package, declared in
// its own file or in another: its command is held to the table as a
// string's is. A case the parse cannot resolve to a string fails the test
// rather than pass unchecked (CodeRabbit on #422), and so does a local
// constant or variable that has the name of a package constant: it holds
// what the function gives it, not the package constant's value. A number
// compared with the command (its length) is no command.
func TestHandlerCommandsResolveConstants(t *testing.T) {
	const src = `package p

const cmdNamed = "Named-Cmd"

type req struct{ Command string }

func handler(r req, x string) {
	switch r.Command {
	case "literal":
	case cmdNamed:
	case (cmdNamed):
	case cmdOther:
	case other.Thing:
	}
	if r.Command == x || len(r.Command) == 0 {
	}
	{
		cmdNamed := "local-var"
		if r.Command == cmdNamed {
		}
	}
	{
		const cmdOther = "local-const"
		switch r.Command {
		case cmdOther:
		}
	}
}
`
	const src2 = `package p

const cmdOther = "Other-Cmd"
`
	fset := token.NewFileSet()
	var files []*ast.File
	for name, text := range map[string]string{"p.go": src, "q.go": src2} {
		f, err := parser.ParseFile(fset, name, text, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	funcs := map[string][]*ast.FuncDecl{}
	for _, f := range files {
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok {
				funcs[fd.Name.Name] = append(funcs[fd.Name.Name], fd)
			}
		}
	}
	consts := stringConsts(files)
	seen := map[string]bool{}
	var unresolved []string
	collect(funcs["handler"][0], "", readsCommand, funcs, consts, seen, &unresolved, map[collectVisit]bool{})

	var got []string
	for c := range seen {
		got = append(got, c)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != "literal,named-cmd,other-cmd" {
		t.Errorf("commands %v, want [literal named-cmd other-cmd]", got)
	}
	want := []string{"other.Thing", "x", "cmdNamed", "cmdOther"}
	if len(unresolved) != len(want) {
		t.Fatalf("unresolved %q, want the cases %v", unresolved, want)
	}
	for i, w := range want {
		if !strings.Contains(unresolved[i], "dispatches on "+w+",") {
			t.Errorf("unresolved[%d] = %q, want it to name %s", i, unresolved[i], w)
		}
	}
}

// A handler may hand its command to two parameters of the same helper: the
// helper is scanned for each, so the commands it dispatches on through the
// second are held to the table too (CodeRabbit on #422). A call back to a
// function already scanned for the same parameter ends the scan.
func TestHandlerCommandsFollowEachParameterOfAHelper(t *testing.T) {
	const src = `package p

type req struct{ Command string }

func handler(r req) {
	switch r.Command {
	case "own":
	}
	route(r.Command, r.Command)
}

func route(first, second string) {
	switch first {
	case "first":
	}
	switch second {
	case "second":
	}
	route(second, first)
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	funcs := map[string][]*ast.FuncDecl{}
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok {
			funcs[fd.Name.Name] = append(funcs[fd.Name.Name], fd)
		}
	}
	seen := map[string]bool{}
	var unresolved []string
	collect(funcs["handler"][0], "", readsCommand, funcs, stringConsts([]*ast.File{f}), seen, &unresolved, map[collectVisit]bool{})

	var got []string
	for c := range seen {
		got = append(got, c)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != "first,own,second" {
		t.Errorf("commands %v, want [first own second]", got)
	}
	if len(unresolved) != 0 {
		t.Errorf("unresolved %q, want none", unresolved)
	}
}
