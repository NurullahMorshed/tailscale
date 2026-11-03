// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"fmt"
	"io"
	"log"
)

// forwardedConnectionsMetric is the number of established TCP connections an
// ingress or egress proxy Pod forwards. HorizontalPodAutoscalers scale proxy
// groups on it through prometheus-adapter (Inworld fork).
const forwardedConnectionsMetric = "tailscale_proxy_forwarded_tcp_connections"

// countDNATedConnections counts the ESTABLISHED TCP entries in a conntrack
// table whose original destination differs from the reply source, i.e. the
// connections this network namespace forwards after rewriting the
// destination. An ingress proxy rewrites the Service VIP to the backend
// ClusterIP, an egress proxy its own Pod IP to the tailnet target; the Pod's
// own connections (health checks, tailscaled to control) are not rewritten
// and are not counted.
func countDNATedConnections(path string) (int, error) {
	entries, err := establishedTCP(path)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		if e.origDst.IsValid() && e.replySrc.IsValid() && e.origDst != e.replySrc {
			n++
		}
	}
	return n, nil
}

// forwardedConnectionsMetricWriter returns a /metrics extra that reports
// countDNATedConnections for the conntrack table at path.
func forwardedConnectionsMetricWriter(path string) func(io.Writer) {
	return func(w io.Writer) {
		n, err := countDNATedConnections(path)
		if err != nil {
			log.Printf("error counting forwarded connections for %s: %v", forwardedConnectionsMetric, err)
			return
		}
		fmt.Fprintf(w, "# HELP %s Established TCP connections this proxy forwards.\n", forwardedConnectionsMetric)
		fmt.Fprintf(w, "# TYPE %s gauge\n", forwardedConnectionsMetric)
		fmt.Fprintf(w, "%s %d\n", forwardedConnectionsMetric, n)
	}
}
