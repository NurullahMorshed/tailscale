// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/memnet"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

// fakeTailscaled serves the two LocalAPI calls the proxy makes. The one peer
// it reports is on a peer relay and has received *rx bytes through it.
func fakeTailscaled(t *testing.T, rx *atomic.Int64) *local.Client {
	t.Helper()
	lal := memnet.Listen("local-tailscaled.sock:80")
	peer := key.NewNode().Public()
	tags := views.SliceOf([]string{"tag:k8s"})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /localapi/v0/usermetrics", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("tailscaled_health_messages 0\n"))
	})
	mux.HandleFunc("GET /localapi/v0/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(&ipnstate.Status{Peer: map[key.NodePublic]*ipnstate.PeerStatus{
			peer: {
				DNSName:   "ingress-0.tail1234.ts.net.",
				Tags:      &tags,
				PeerRelay: "34.1.2.3:41641:vni:7",
				PathBytes: map[string]ipnstate.PathBytes{"peer_relay_ipv4": {Rx: rx.Load()}},
			},
		}})
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(lal)
	t.Cleanup(func() {
		srv.Shutdown(context.Background())
		lal.Close()
	})
	return &local.Client{Dial: lal.Dial}
}

// get fetches path from h over a real connection: unlike a recorder, that
// cuts a page off at a Content-Length it should not carry.
func get(t *testing.T, h http.Handler, path string) (int, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	return resp.StatusCode, string(body)
}

func TestMetricsPageIsTailscaledsPlusThePeerCounters(t *testing.T) {
	var rx atomic.Int64
	rx.Store(100)
	h := newHandler(fakeTailscaled(t, &rx))

	if code, _ := get(t, h, "/metrics"); code != http.StatusOK {
		t.Fatalf("first scrape: status %d", code)
	}
	rx.Store(400)
	code, body := get(t, h, "/metrics")
	if code != http.StatusOK {
		t.Fatalf("second scrape: status %d", code)
	}
	if !strings.HasPrefix(body, "tailscaled_health_messages 0\n") {
		t.Errorf("page does not start with tailscaled's own metrics:\n%s", body)
	}
	// The peer moved bytes between the two scrapes, so its series is there.
	// It starts at zero and carries them a minute later (util/peermetric).
	want := `tailscale_peer_inbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 0` + "\n"
	if !strings.Contains(body, want) {
		t.Errorf("page lacks %q:\n%s", want, body)
	}
}

func TestOnlyTheMetricsPageIsServed(t *testing.T) {
	var rx atomic.Int64
	h := newHandler(fakeTailscaled(t, &rx))
	for _, path := range []string{"/", "/localapi/v0/status", "/debug/metrics"} {
		if code, _ := get(t, h, path); code != http.StatusNotFound {
			t.Errorf("GET %s: status %d, want 404", path, code)
		}
	}
}
