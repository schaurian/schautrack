package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"time"
)

// newPprofServer returns the opt-in profiling server, or nil when addr is
// empty (the default: no profiling endpoint exists).
//
// It is deliberately NOT a route on the app router: a profile exposes memory
// contents, goroutine stacks and timing, so it must never be reachable through
// the public listener, the ingress or a misconfigured proxy. It gets its own
// listener on its own mux (the handlers are registered here, never on
// http.DefaultServeMux, so nothing else can serve them by accident), and addr
// must be a loopback address: reach it with `kubectl port-forward` or
// `docker exec … wget`, never through a Service. A non-loopback addr is an
// error rather than a warning, so a typo cannot publish it.
func newPprofServer(addr string) (*http.Server, error) {
	if addr == "" {
		return nil, nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("PPROF_ADDR %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("PPROF_ADDR %q: must be a loopback address such as 127.0.0.1:6060", addr)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}, nil
}

// startPprof starts the profiling server if PPROF_ADDR asks for one and stops
// it when ctx ends. A bad address is logged and profiling stays off: the app
// itself must not fail to start over a debugging aid.
func startPprof(ctx context.Context, addr string) {
	srv, err := newPprofServer(addr)
	if err != nil {
		slog.Error("pprof disabled", "error", err)
		return
	}
	if srv == nil {
		return
	}
	go func() {
		slog.Warn("pprof profiling endpoint enabled", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("pprof server error", "error", err)
		}
	}()
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
}
