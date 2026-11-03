// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"net/netip"
	"path/filepath"
	"testing"

	"tailscale.com/kube/ingressservices"
)

// With no /proc/net/nf_conntrack (kernels built without it), the counters read
// conntrack over netlink instead.
func TestConntrackNetlinkFallback(t *testing.T) {
	a := netip.MustParseAddr
	defer func(f func() ([]ctEntry, error)) { conntrackDump = f }(conntrackDump)
	conntrackDump = func() ([]ctEntry, error) {
		return []ctEntry{
			// egress: a client to this Pod, rewritten to a tailnet target
			{origSrc: a("10.4.0.7"), origDst: a("10.4.1.20"), replySrc: a("100.64.0.5"), replyDst: a("10.4.1.20")},
			// ingress: a tailnet client to a Service VIP, rewritten to its ClusterIP
			{origSrc: a("100.64.0.9"), origDst: a("100.64.1.1"), replySrc: a("10.96.0.10"), replyDst: a("100.64.0.9")},
			// the Pod's own connection, not rewritten
			{origSrc: a("10.4.0.1"), origDst: a("10.4.1.20"), replySrc: a("10.4.1.20"), replyDst: a("10.4.0.1")},
		}, nil
	}
	missing := filepath.Join(t.TempDir(), "nf_conntrack")

	n, err := countDNATedConnections(missing)
	if err != nil || n != 2 {
		t.Errorf("countDNATedConnections with no conntrack file = %d, %v; want 2 rewritten connections", n, err)
	}

	p := &ingressProxy{conntrackPath: missing}
	cfgs := &ingressservices.Configs{"svc:a": makeServiceConfig("100.64.1.1", "10.96.0.10", "", "")}
	p.configured.Store(cfgs)
	if n, err := p.forwardedConnections(); err != nil || n != 1 {
		t.Errorf("ingress forwardedConnections with no conntrack file = %d, %v; want 1", n, err)
	}
}
