// Package cli implements the seclab command surface.
package cli

import (
	"fmt"
)

// Version is set at build time via -ldflags.
var Version = "dev"

// Main dispatches a command and returns the process exit code.
// Arguments after -- are reserved and ignored.
func Main(args []string) int {
	for i, arg := range args {
		if arg == "--" {
			args = args[:i]
			break
		}
	}
	if len(args) == 0 {
		_, _ = fmt.Fprintln(osStderr, usage)
		return 2
	}
	switch args[0] {
	case "bake":
		return cmdBake(args[1:])
	case "run":
		return cmdRun(args[1:])
	case "init":
		return cmdInit(args[1:])
	case "doctor":
		return cmdDoctor(args[1:])
	case "clean":
		return cmdClean(args[1:])
	case "version":
		fmt.Println("seclab " + Version)
		return 0
	case "help", "-h", "--help":
		if len(args) > 1 {
			// Per-command usage through the command's own flag set.
			switch args[1] {
			case "bake", "run", "init", "doctor", "clean":
				return Main([]string{args[1], "-h"})
			default:
				_, _ = fmt.Fprintf(osStderr, "seclab: unknown command %q\n\n%s\n", args[1], usage)
				return 2
			}
		}
		fmt.Println(usage)
		return 0
	default:
		_, _ = fmt.Fprintf(osStderr, "seclab: unknown command %q\n\n%s\n", args[0], usage)
		return 2
	}
}

const usage = `seclab is a virtualized security testing harness.

Usage:
  seclab <command> [flags]

Commands:
  bake      Build or refresh the golden image
  run       Bring a lab up in a box; with --model, run the testing loop
  init      Author a lab definition interactively with an LLM
  doctor    Check host capabilities for running boxes
  clean     Sweep leaked VMs and remove old run directories
  version   Print the version

Arguments after -- are reserved and ignored.`
