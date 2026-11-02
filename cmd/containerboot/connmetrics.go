// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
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
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// ipv4 2 tcp 6 431999 ESTABLISHED src=A dst=B sport=.. dport=.. src=C dst=D sport=.. dport=.. [ASSURED] ...
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 || fields[2] != "tcp" || fields[5] != "ESTABLISHED" {
			continue
		}
		var origDst, replySrc string
		srcs := 0
		for _, field := range fields[6:] {
			k, v, ok := strings.Cut(field, "=")
			if !ok {
				continue
			}
			switch {
			case k == "src":
				srcs++
				if srcs == 2 {
					replySrc = v
				}
			case k == "dst" && srcs == 1:
				origDst = v
			}
		}
		if origDst != "" && replySrc != "" && origDst != replySrc {
			n++
		}
	}
	return n, sc.Err()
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
