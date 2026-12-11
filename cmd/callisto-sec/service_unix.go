//go:build unix

package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"
)

// logOutput: journald (systemd) and the LaunchDaemon's log file read stderr.
func logOutput(stderr io.Writer) io.Writer { return stderr }

// runService runs the agent until systemd or launchd sends SIGTERM (or
// SIGINT in a terminal). The exit code is the process's.
func runService(run func(ctx context.Context) int) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx)
}
