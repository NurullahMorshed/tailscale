// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCountDNATedConnections(t *testing.T) {
	table := `ipv4     2 tcp      6 431999 ESTABLISHED src=100.64.0.9 dst=100.100.0.1 sport=40000 dport=80 src=10.233.25.109 dst=100.64.0.9 sport=80 dport=40000 [ASSURED] mark=0 zone=0 use=2
ipv4     2 tcp      6 431999 ESTABLISHED src=10.4.0.7 dst=10.4.1.20 sport=51234 dport=8080 src=100.64.0.5 dst=10.4.1.20 sport=80 dport=51234 [ASSURED] mark=0 zone=0 use=2
ipv4     2 tcp      6 431999 ESTABLISHED src=10.4.0.1 dst=10.4.1.20 sport=51000 dport=9002 src=10.4.1.20 dst=10.4.0.1 sport=9002 dport=51000 [ASSURED] mark=0 zone=0 use=2
ipv4     2 tcp      6 117 TIME_WAIT src=100.64.0.9 dst=100.100.0.1 sport=40001 dport=80 src=10.233.25.109 dst=100.64.0.9 sport=80 dport=40001 [ASSURED] mark=0 zone=0 use=2
ipv4     2 udp      17 29 src=10.4.1.20 dst=10.4.0.10 sport=5353 dport=53 src=10.4.0.10 dst=10.4.1.20 sport=53 dport=5353 mark=0 zone=0 use=2
ipv6     10 tcp      6 431999 ESTABLISHED src=fd7a:115c:a1e0:0000:0000:0000:0000:0009 dst=fd7a:115c:a1e0:0000:0000:0000:1d2b:f387 sport=40002 dport=80 src=fd00:0000:0000:0000:0000:0000:0000:0001 dst=fd7a:115c:a1e0:0000:0000:0000:0000:0009 sport=80 dport=40002 [ASSURED] mark=0 zone=0 use=2
`
	path := filepath.Join(t.TempDir(), "nf_conntrack")
	if err := os.WriteFile(path, []byte(table), 0644); err != nil {
		t.Fatal(err)
	}
	// Counted: the ingress VIP->ClusterIP flow, the egress PodIP->tailnet
	// flow and the IPv6 ingress flow. Not counted: the health check (not
	// rewritten), TIME_WAIT and UDP.
	n, err := countDNATedConnections(path)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Errorf("countDNATedConnections = %d, want 3", n)
	}

	var buf bytes.Buffer
	forwardedConnectionsMetricWriter(path)(&buf)
	want := "# HELP tailscale_proxy_forwarded_tcp_connections Established TCP connections this proxy forwards.\n" +
		"# TYPE tailscale_proxy_forwarded_tcp_connections gauge\n" +
		"tailscale_proxy_forwarded_tcp_connections 3\n"
	if buf.String() != want {
		t.Errorf("metric text:\n%s\nwant:\n%s", buf.String(), want)
	}

	// No text table and no netlink dump either: nothing to report.
	defer func(f func() ([]ctEntry, error)) { conntrackDump = f }(conntrackDump)
	conntrackDump = func() ([]ctEntry, error) { return nil, errors.New("netlink unavailable") }
	buf.Reset()
	forwardedConnectionsMetricWriter(filepath.Join(t.TempDir(), "missing"))(&buf)
	if buf.Len() != 0 {
		t.Errorf("an unreadable table must emit nothing, got %q", buf.String())
	}
}
