package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/sandialabs/abox/internal/config"
	"github.com/sandialabs/abox/internal/logging"
	"github.com/sandialabs/abox/internal/netroute"
	"github.com/sandialabs/abox/internal/profiling"
	"github.com/sandialabs/abox/internal/virsh"
	"github.com/sandialabs/abox/pkg/cmd/factory"
	"github.com/sandialabs/abox/pkg/cmd/root"
	"github.com/sandialabs/abox/pkg/cmdutil"
)

func main() {
	os.Exit(run())
}

func run() int {
	// Wire the host-route prober so subnet allocation skips /24s the host already
	// routes elsewhere (e.g. a VPN). Done here (binary only) so unit tests, which
	// never import main, keep the no-op default and don't shell out to ip/route.
	config.SetRouteProbe(netroute.SubnetRouted)

	// Wire the defined-network subnet prober so allocation also avoids /24s
	// claimed by any user's libvirt network that is defined but stopped (which the
	// route probe can't see). Fail-open: returns nil where virsh is absent.
	config.SetDefinedSubnetsProbe(virsh.ListNetworkSubnets)

	f := factory.New()
	defer f.Close()
	defer logging.CloseLogFile()

	// Opt-in, env-gated profiling (ABOX_CPUPROFILE / ABOX_TRACE); no-op otherwise.
	// Deferred so it also captures runs that end in an error.
	stopProfiling := profiling.Start()
	defer stopProfiling()

	rootCmd := root.NewCmdRoot(f)
	cmd, err := rootCmd.ExecuteC()
	if err != nil {
		return handleError(f, cmd, err)
	}
	return 0
}

func handleError(f *factory.Factory, cmd interface{ UsageString() string }, err error) int {
	if _, ok := errors.AsType[*cmdutil.ErrCancel](err); ok {
		return 0
	}

	if _, ok := errors.AsType[*cmdutil.ErrSilent](err); ok {
		return 1
	}

	if noResults, ok := errors.AsType[*cmdutil.NoResultsError](err); ok {
		if noResults.Message != "" {
			fmt.Fprintln(f.IO.ErrOut, noResults.Message)
		}
		return 0
	}

	if _, ok := errors.AsType[*cmdutil.ErrFlag](err); ok {
		fmt.Fprintln(f.IO.ErrOut, err)
		fmt.Fprintln(f.IO.ErrOut)
		fmt.Fprint(f.IO.ErrOut, cmd.UsageString())
		return 1
	}

	fmt.Fprintln(f.IO.ErrOut, err)

	if hint, ok := errors.AsType[*cmdutil.ErrHint](err); ok {
		fmt.Fprintln(f.IO.ErrOut)
		fmt.Fprintln(f.IO.ErrOut, hint.Hint)
	}

	return 1
}
