package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
)

type bakeFlags struct {
	cacheDir string
	memoryMB int
	cpus     int
	probe    bool
}

func cmdBake(args []string) int {
	var f bakeFlags
	fs := flag.NewFlagSet("bake", flag.ContinueOnError)
	fs.SetOutput(osStderr)
	fs.StringVar(&f.cacheDir, "cache-dir", "", "cache directory (default $SECLAB_CACHE or the user cache dir)")
	fs.IntVar(&f.memoryMB, "memory", 2048, "memory for the bake VM, MiB")
	fs.IntVar(&f.cpus, "cpus", 2, "vCPUs for the bake VM")
	fs.BoolVar(&f.probe, "probe", true, "boot the golden image once to verify it reaches SSH with docker up")
	if err := fs.Parse(args); err != nil {
		// -h/--help prints usage through the flag package and exits zero.
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(osStderr, "seclab bake: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	cfg := box.BakeConfig{CacheDir: f.cacheDir, MemoryMB: f.memoryMB, CPUs: f.cpus, Progress: osStderr}
	golden, err := box.EnsureGoldenImage(ctx, cfg)
	if err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab bake: %v\n", err)
		return 1
	}
	if f.probe {
		if err := box.ProbeGoldenImage(ctx, cfg, golden); err != nil {
			_, _ = fmt.Fprintf(osStderr, "seclab bake: probe failed: %v\n", err)
			return 1
		}
		fmt.Println("golden image probe passed")
	}
	fmt.Printf("golden image: %s\nhost key: %s\n", golden.Path, golden.HostKeyPath)
	return 0
}
