// Command seclab drives the virtualized testing harness.
package main

import (
	"os"

	"github.com/go-appsec/sectool-agents/seclab/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
