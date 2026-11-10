// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package metrics

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"tailscale.com/client/local"
	"tailscale.com/net/memnet"
)

// A body this short leaves tailscaled with a Content-Length. Passing that
// header on would cut the page off before the extras.
func TestExtrasFollowAShortTailscaledBody(t *testing.T) {
	lal := memnet.Listen("local-tailscaled.sock:80")
	defer lal.Close()
	tailscaled := http.NewServeMux()
	tailscaled.HandleFunc("GET /localapi/v0/usermetrics", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "tailscaled_health_messages 0\n")
	})
	upstream := &http.Server{Handler: tailscaled}
	go upstream.Serve(lal)
	defer upstream.Shutdown(context.Background())

	mux := http.NewServeMux()
	RegisterMetricsHandlers(mux, &local.Client{Dial: lal.Dial}, "", func(w io.Writer) {
		io.WriteString(w, "tailscale_proxy_extra 1\n")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading the page: %v", err)
	}
	if want := "tailscaled_health_messages 0\ntailscale_proxy_extra 1\n"; string(body) != want {
		t.Errorf("page:\n%s\nwant:\n%s", body, want)
	}
}
