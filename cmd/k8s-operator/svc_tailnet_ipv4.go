// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package main

// A fixed tailnet IPv4 for a ProxyGroup-backed Service (Inworld fork).
//
// Upstream lets the control server pick a Tailscale Service's addresses and
// keeps them only while the Tailscale Service exists. Deleting the Kubernetes
// Service, removing its proxy-group annotation, or changing its hostname
// deletes the Tailscale Service, and the one created after it gets a new
// address. Anything that names the old address (a DNS record, a client's
// cached egress target) then points at nothing.
//
// AnnotationTailnetIPv4 on the Service names the IPv4 to ask for when the
// Tailscale Service is created. The API treats it as a request ("will attempt
// to be used"), so the reconciler checks the address it got and records a
// Warning event when it differs. An existing Tailscale Service keeps its
// address: changing a live address is not attempted, because every client
// holding the old one would break at once. The event names the mismatch, and
// the fix is to free the address and recreate the Tailscale Service.
//
// IPv6 cannot be requested at creation, so only IPv4 is covered.
//
// The key sits in the tailscale.com/ namespace beside the upstream Service
// annotations, so a rebase must check upstream has not since defined
// tailscale.com/service-ipv4 with a different meaning. It is distinct from
// tailscale.com/tailnet-ip, which names an egress proxy's target.

import (
	"fmt"
	"net/netip"

	corev1 "k8s.io/api/core/v1"
	"tailscale.com/net/tsaddr"
)

const (
	// AnnotationTailnetIPv4 is the tailnet IPv4 to request for the Service's
	// Tailscale Service, e.g. "100.100.10.20".
	AnnotationTailnetIPv4 = "tailscale.com/service-ipv4"

	reasonTailnetIPv4Invalid  = "TailnetIPv4Invalid"
	reasonTailnetIPv4Mismatch = "TailnetIPv4Mismatch"
)

// requestedTailnetIPv4 returns the address AnnotationTailnetIPv4 asks for, or
// the zero Addr when the annotation is unset or empty.
func requestedTailnetIPv4(svc *corev1.Service) (netip.Addr, error) {
	v := svc.Annotations[AnnotationTailnetIPv4]
	if v == "" {
		return netip.Addr{}, nil
	}
	ip, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid value of annotation %s: %q is not an IP address: %w", AnnotationTailnetIPv4, v, err)
	}
	if !ip.Is4() || !tsaddr.IsTailscaleIPv4(ip) {
		return netip.Addr{}, fmt.Errorf("invalid value of annotation %s: %q is not a tailnet IPv4 address (%s)", AnnotationTailnetIPv4, v, tsaddr.CGNATRange())
	}
	return ip, nil
}

// tailnetIPv4Mismatch reports the IPv4 among addrs and whether it differs
// from want. A zero want never mismatches.
func tailnetIPv4Mismatch(want netip.Addr, addrs []string) (got string, mismatch bool) {
	if !want.IsValid() {
		return "", false
	}
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err == nil && ip.Is4() {
			return ip.String(), ip != want
		}
	}
	return "", true
}
