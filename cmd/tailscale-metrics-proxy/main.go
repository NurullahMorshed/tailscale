// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

// The tailscale-metrics-proxy command serves the metrics of the tailscaled it
// runs beside on a port Prometheus can scrape: tailscaled's own user metrics,
// then the per-peer byte counters of util/peermetric (Inworld fork).
//
// It is what containerboot does for a proxy Pod's /metrics, for a tailscaled
// that containerboot does not run, such as the one on a Kubernetes node.
//
// The per-peer counters come from this fork's tailscaled, which counts them.
// Beside a stock tailscaled the page holds tailscaled's own metrics alone.
//
// It reads tailscaled over its LocalAPI socket. tailscaled lets every local
// user read and only root or the operator change anything, so run it as an
// unprivileged user.
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/kube/metrics"
	"tailscale.com/paths"
	"tailscale.com/util/peermetric"
)

func main() {
	listen := flag.String("listen", ":9102", "address to serve /metrics on")
	socket := flag.String("socket", paths.DefaultTailscaledSocket(), "path to tailscaled's socket")
	flag.Parse()

	srv := &http.Server{
		Addr:              *listen,
		Handler:           newHandler(&local.Client{Socket: *socket, UseSocketOnly: true}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("serving the metrics of the tailscaled at %s on %s/metrics", *socket, *listen)
	log.Fatal(srv.ListenAndServe())
}

// newHandler serves GET /metrics from the tailscaled lc talks to.
func newHandler(lc *local.Client) http.Handler {
	mux := http.NewServeMux()
	peers := new(peermetric.Collector)
	metrics.RegisterMetricsHandlers(mux, lc, "", peers.Writer(lc.Status, log.Printf))
	return mux
}
