// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package main

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
	"tailscale.com/client/tailscale/v2"
	"tailscale.com/util/mak"
)

func TestRequestedTailnetIPv4(t *testing.T) {
	for _, tt := range []struct {
		name    string
		value   string
		want    netip.Addr
		wantErr bool
	}{
		{name: "unset"},
		{name: "tailnet IPv4", value: "100.100.10.20", want: netip.MustParseAddr("100.100.10.20")},
		{name: "not an address", value: "gateway", wantErr: true},
		{name: "private range", value: "10.1.4.10", wantErr: true},
		{name: "IPv6", value: "fd7a:115c:a1e0::1", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{}}}
			if tt.value != "" {
				svc.Annotations[AnnotationTailnetIPv4] = tt.value
			}
			got, err := requestedTailnetIPv4(svc)
			if (err != nil) != tt.wantErr {
				t.Fatalf("requestedTailnetIPv4() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("requestedTailnetIPv4() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestServicePGReconciler_RequestsTailnetIPv4OnCreate(t *testing.T) {
	svcPGR, stateSecret, fc, ft, _ := setupServiceTest(t)
	svc, _ := setupTestService(t, "test-svc", "", "1.2.3.4", fc, stateSecret)
	mustUpdate(t, fc, svc.Namespace, svc.Name, func(s *corev1.Service) {
		mak.Set(&s.Annotations, AnnotationTailnetIPv4, "100.100.10.20")
	})

	expectReconciled(t, svcPGR, "default", svc.Name)

	got := mustGetTailscaleService(t, ft, "svc:default-test-svc")
	if len(got.Addrs) != 1 || got.Addrs[0] != "100.100.10.20" {
		t.Errorf("Tailscale Service addresses = %v, want [100.100.10.20]", got.Addrs)
	}
	expectNoEvent(t, svcPGR, reasonTailnetIPv4Mismatch)
}

func TestServicePGReconciler_InvalidTailnetIPv4CreatesNothing(t *testing.T) {
	svcPGR, stateSecret, fc, ft, _ := setupServiceTest(t)
	svc, _ := setupTestService(t, "test-svc", "", "1.2.3.4", fc, stateSecret)
	mustUpdate(t, fc, svc.Namespace, svc.Name, func(s *corev1.Service) {
		mak.Set(&s.Annotations, AnnotationTailnetIPv4, "10.1.4.10")
	})

	expectReconciled(t, svcPGR, "default", svc.Name)

	if _, err := ft.VIPServices().Get(context.Background(), "svc:default-test-svc"); !tailscale.IsNotFound(err) {
		t.Fatalf("expected no Tailscale Service for an invalid address, got err=%v", err)
	}
	expectEvent(t, svcPGR, reasonTailnetIPv4Invalid)
}

func TestServicePGReconciler_KeepsLiveAddressOnMismatch(t *testing.T) {
	svcPGR, stateSecret, fc, ft, _ := setupServiceTest(t)
	svc, _ := setupTestService(t, "test-svc", "", "1.2.3.4", fc, stateSecret)

	// Created without the annotation, so the fake allocates vipTestIP.
	expectReconciled(t, svcPGR, "default", svc.Name)

	mustUpdate(t, fc, svc.Namespace, svc.Name, func(s *corev1.Service) {
		mak.Set(&s.Annotations, AnnotationTailnetIPv4, "100.100.10.20")
	})
	expectReconciled(t, svcPGR, "default", svc.Name)

	got := mustGetTailscaleService(t, ft, "svc:default-test-svc")
	if len(got.Addrs) != 1 || got.Addrs[0] != vipTestIP {
		t.Errorf("Tailscale Service addresses = %v, want the live [%s] kept", got.Addrs, vipTestIP)
	}
	expectEvent(t, svcPGR, reasonTailnetIPv4Mismatch)
}

func mustGetTailscaleService(t *testing.T, ft *fakeTSClient, name string) *tailscale.VIPService {
	t.Helper()
	got, err := ft.VIPServices().Get(context.Background(), name)
	if err != nil {
		t.Fatalf("getting Tailscale Service %s: %v", name, err)
	}
	return got
}

// drainEvents returns every event the reconciler's fake recorder holds.
func drainEvents(t *testing.T, r *HAServiceReconciler) []string {
	t.Helper()
	fr, ok := r.recorder.(*record.FakeRecorder)
	if !ok {
		t.Fatalf("recorder is %T, want *record.FakeRecorder", r.recorder)
	}
	var evs []string
	for {
		select {
		case e := <-fr.Events:
			evs = append(evs, e)
		default:
			return evs
		}
	}
}

func expectEvent(t *testing.T, r *HAServiceReconciler, reason string) {
	t.Helper()
	evs := drainEvents(t, r)
	for _, e := range evs {
		if strings.Contains(e, fmt.Sprintf("Warning %s ", reason)) {
			return
		}
	}
	t.Errorf("no Warning %s event; got %q", reason, evs)
}

func expectNoEvent(t *testing.T, r *HAServiceReconciler, reason string) {
	t.Helper()
	for _, e := range drainEvents(t, r) {
		if strings.Contains(e, reason) {
			t.Errorf("unexpected event %q", e)
		}
	}
}
