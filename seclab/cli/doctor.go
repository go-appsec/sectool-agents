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

func cmdDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(osStderr)
	probe := fs.Bool("probe", false, "also boot the golden image once (expensive); skipped when the .probed marker for this image already exists")
	cacheDir := fs.String("cache-dir", "", "cache directory (default $SECLAB_CACHE or the user cache dir)")
	sectoolBin := fs.String("sectool-bin", "", "explicit path to the sectool binary (default: co-located with seclab or PATH)")
	interactshBin := fs.String("interactsh-bin", "", "explicit path to the interactsh-srv binary (default: co-located with sectool or PATH)")
	if err := fs.Parse(args); err != nil {
		// -h/--help prints usage through the flag package and exits zero.
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(osStderr, "seclab doctor: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	var failed int
	for _, result := range box.RunDoctor(box.DoctorOptions{SectoolBin: *sectoolBin, InteractshBin: *interactshBin}) {
		switch {
		case result.OK():
			fmt.Printf("ok      %s\n", result.Check)
		case result.Advisory:
			_, _ = fmt.Fprintf(osStderr, "warn    %s: %v\n", result.Check, result.Err)
		default:
			failed++
			_, _ = fmt.Fprintf(osStderr, "FAILED  %s: %v\n", result.Check, result.Err)
		}
	}
	if failed > 0 {
		return 1
	}

	cfg := box.BakeConfig{CacheDir: *cacheDir}
	golden, err := box.ResolveGoldenImage(cfg)
	switch {
	case err == nil:
		fmt.Printf("ok      golden-image (%s)\n", golden.Path)
		if *probe {
			if err := box.ProbeGoldenImage(ctx, cfg, golden); err != nil {
				_, _ = fmt.Fprintf(osStderr, "FAILED  golden-image-probe: %v\n", err)
				return 1
			}
			fmt.Println("ok      golden-image-probe")
		}
	case *probe:
		_, _ = fmt.Fprintln(osStderr, "FAILED  golden-image-probe: golden image not baked (run seclab bake first)")
		return 1
	default:
		fmt.Println("warn    golden-image not baked yet (run seclab bake)")
	}
	return 0
}
