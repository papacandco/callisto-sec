// Command callisto-sec is the Callisto remote IP blocking agent. It can block
// or unblock one IP address for a bounded time, on a command signed by
// Callisto, and nothing else.
package main

import (
	"fmt"
	"io"
	"os"
)

// version is set at build time with -ldflags "-X main.version=<v>".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintf(stdout, "callisto-sec %s\n", version)
		return 0
	}
	fmt.Fprintln(stderr, "usage: callisto-sec version")
	return 2
}
