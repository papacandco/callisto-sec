//go:build windows

package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"strings"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

// serviceName is the Windows service and the event log source install.ps1
// registers.
const serviceName = "callisto-sec"

// logOutput: a service has no stderr, so its log goes to the Application
// event log (one JSON line per event); a console run keeps stderr.
func logOutput(stderr io.Writer) io.Writer {
	if isService, err := svc.IsWindowsService(); err != nil || !isService {
		return stderr
	}
	el, err := eventlog.Open(serviceName)
	if err != nil {
		return stderr
	}
	return eventWriter{el}
}

type eventWriter struct{ log *eventlog.Log }

func (w eventWriter) Write(p []byte) (int, error) {
	line := strings.TrimRight(string(p), "\r\n")
	var err error
	switch {
	case strings.Contains(line, `"level":"ERROR"`):
		err = w.log.Error(1, line)
	case strings.Contains(line, `"level":"WARN"`):
		err = w.log.Warning(1, line)
	default:
		err = w.log.Info(1, line)
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// runService runs the agent under the service control manager, or until
// Ctrl+C when started from a console.
func runService(run func(ctx context.Context) int) int {
	if isService, err := svc.IsWindowsService(); err != nil || !isService {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		return run(ctx)
	}
	h := &serviceHandler{run: run}
	if err := svc.Run(serviceName, h); err != nil {
		return 1
	}
	return h.code
}

type serviceHandler struct {
	run  func(ctx context.Context) int
	code int
}

// Execute reports a clean stop for 0 and for a revoked host (78), so the
// recovery actions (restart on failure) never restart a revoked agent, and
// a service-specific failure for anything else.
func (h *serviceHandler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- h.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
			}
		case code := <-done:
			h.code = code
			if code == 0 || code == exitRevoked {
				return false, 0
			}
			return true, uint32(code)
		}
	}
}
