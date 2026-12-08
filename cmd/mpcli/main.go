/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	tdns "github.com/johanix/tdns/v2"
	_ "github.com/johanix/tdns/v2/core" // Import for RR type registration
)

// initGlobals identifies this binary to the tdns library. App.Type is
// load-bearing: left unset it is the zero value, which is no AppType at all,
// and every check keyed on AppTypeCli takes the wrong branch.
func initGlobals() {
	tdns.Globals.App.Name = appName
	tdns.Globals.App.Version = appVersion
	tdns.Globals.App.Date = appDate
	tdns.Globals.App.Type = tdns.AppTypeCli
}

func main() {
	initGlobals()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ExecuteContext(ctx)
}
