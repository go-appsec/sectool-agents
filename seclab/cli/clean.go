package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"time"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
)

func cmdClean(args []string) int {
	fs := flag.NewFlagSet("clean", flag.ContinueOnError)
	fs.SetOutput(osStderr)
	cacheDir := fs.String("cache-dir", "", "cache directory (default $SECLAB_CACHE or the user cache dir)")
	retention := fs.Duration("retention", 7*24*time.Hour, "remove run directories older than this")
	if err := fs.Parse(args); err != nil {
		// -h/--help prints usage through the flag package and exits zero.
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(osStderr, "seclab clean: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	dir, err := resolveCacheDir(*cacheDir)
	if err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab clean: %v\n", err)
		return 1
	}
	registry := box.NewRegistry(dir)
	result := registry.SweepAll(context.Background(), filepath.Join(dir, "tmp"), box.SweepStaleAfter)
	fmt.Printf("swept: scanned %d, live %d, killed %d, reused pids %d, reaped %d\n",
		result.Scanned, result.Live, result.Killed, result.ReusedPIDs, result.Reaped)
	for _, sweepErr := range result.Errors {
		_, _ = fmt.Fprintf(osStderr, "sweep error: %s\n", sweepErr)
	}
	removed, err := registry.CleanRuns(context.Background(), *retention)
	if err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab clean: %v\n", err)
		return 1
	}
	for _, id := range removed {
		fmt.Printf("removed run %s\n", id)
	}
	if len(result.Errors) > 0 {
		return 1
	}
	return 0
}
