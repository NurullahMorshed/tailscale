// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/kube/ingressservices"
	"tailscale.com/kube/kubeapi"
	"tailscale.com/kube/kubeclient"
	klc "tailscale.com/kube/localclient"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
	"tailscale.com/util/linuxfw"
)

// fakePrefsClient is a prefsClient that applies the edits it receives, as
// tailscaled would, so that a later GetPrefs sees them.
type fakePrefsClient struct {
	prefs ipn.Prefs
	calls []*ipn.MaskedPrefs
}

var _ prefsClient = (*fakePrefsClient)(nil)
var _ prefsClient = (*klc.FakeLocalClient)(nil)

func (f *fakePrefsClient) GetPrefs(context.Context) (*ipn.Prefs, error) {
	return f.prefs.Clone(), nil
}

func (f *fakePrefsClient) EditPrefs(_ context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error) {
	f.calls = append(f.calls, mp)
	f.prefs.ApplyEdits(mp)
	return f.prefs.Clone(), nil
}

// writeTailscaledConfig writes a tailscaled config file advertising the given
// Services and returns its path.
func writeTailscaledConfig(t *testing.T, services ...string) string {
	t.Helper()
	conf := ipn.ConfigVAlpha{Version: "alpha0", AdvertiseServices: services}
	b, err := json.Marshal(conf)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cap-95.hujson")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReconcileAdvertisement(t *testing.T) {
	configuredA := &ingressservices.Configs{
		"svc:a": makeServiceConfig("100.64.0.1", "10.0.0.1", "", ""),
	}
	configuredAB := &ingressservices.Configs{
		"svc:a": makeServiceConfig("100.64.0.1", "10.0.0.1", "", ""),
		"svc:b": makeServiceConfig("100.64.0.2", "10.0.0.2", "", ""),
	}
	tests := []struct {
		name           string
		deferDisabled  bool
		rulesReady     bool
		configured     *ingressservices.Configs
		shuttingDown   bool
		advertised     []string // AdvertiseServices currently in prefs
		wantEdit       bool
		wantAdvertised []string // AdvertiseServices in the EditPrefs call
	}{
		{
			name:           "not_ready_withholds",
			advertised:     []string{"svc:a", "svc:b"},
			wantEdit:       true,
			wantAdvertised: nil,
		},
		{
			name:       "not_ready_nothing_advertised",
			advertised: nil,
			wantEdit:   false,
		},
		{
			name:           "ready_advertises_configured_subset",
			rulesReady:     true,
			configured:     configuredA,
			advertised:     nil,
			wantEdit:       true,
			wantAdvertised: []string{"svc:a"},
		},
		{
			name:           "ready_trims_unconfigured",
			rulesReady:     true,
			configured:     configuredA,
			advertised:     []string{"svc:a", "svc:b"},
			wantEdit:       true,
			wantAdvertised: []string{"svc:a"},
		},
		{
			name:           "ready_nothing_configured",
			rulesReady:     true,
			configured:     nil,
			advertised:     []string{"svc:a", "svc:b"},
			wantEdit:       true,
			wantAdvertised: nil,
		},
		{
			name:       "ready_prefs_already_equal",
			rulesReady: true,
			configured: configuredAB,
			advertised: []string{"svc:b", "svc:a"}, // order must not matter
			wantEdit:   false,
		},
		{
			name:         "shutting_down",
			rulesReady:   true,
			configured:   configuredA,
			shuttingDown: true,
			advertised:   []string{"svc:a", "svc:b"},
			wantEdit:     false,
		},
		{
			name:          "defer_disabled",
			deferDisabled: true,
			advertised:    []string{"svc:a", "svc:b"},
			wantEdit:      false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lc := &fakePrefsClient{prefs: ipn.Prefs{AdvertiseServices: tt.advertised}}
			p := &ingressProxy{
				deferAdvertise:    !tt.deferDisabled,
				lc:                lc,
				tailscaledCfgPath: writeTailscaledConfig(t, "svc:a", "svc:b"),
			}
			p.rulesReady.Store(tt.rulesReady)
			p.configured.Store(tt.configured)
			p.shuttingDown.Store(tt.shuttingDown)

			if err := p.reconcileAdvertisement(context.Background()); err != nil {
				t.Fatalf("reconcileAdvertisement: %v", err)
			}
			if !tt.wantEdit {
				if len(lc.calls) != 0 {
					t.Fatalf("got %d EditPrefs calls, want none: %+v", len(lc.calls), lc.calls)
				}
				return
			}
			if len(lc.calls) != 1 {
				t.Fatalf("got %d EditPrefs calls, want 1", len(lc.calls))
			}
			mp := lc.calls[0]
			if !mp.AdvertiseServicesSet {
				t.Error("EditPrefs call does not set AdvertiseServices")
			}
			if !reflect.DeepEqual(mp.AdvertiseServices, tt.wantAdvertised) {
				t.Errorf("EditPrefs AdvertiseServices = %v, want %v", mp.AdvertiseServices, tt.wantAdvertised)
			}
		})
	}
}

// TestSyncAdvertisesAfterRules runs a full sync against fake netfilter, kube
// and local clients and checks that the DNAT rules are installed first and the
// matching Services advertised after.
func TestSyncAdvertisesAfterRules(t *testing.T) {
	tests := []struct {
		name           string
		configs        *ingressservices.Configs // nil for no ingress config file
		wantAdvertised []string
	}{
		{
			name: "all_advertised_services_configured",
			configs: &ingressservices.Configs{
				"svc:a": makeServiceConfig("100.64.0.1", "10.0.0.1", "", ""),
				"svc:b": makeServiceConfig("100.64.0.2", "10.0.0.2", "", ""),
			},
			wantAdvertised: []string{"svc:a", "svc:b"},
		},
		{
			name: "subset_configured",
			configs: &ingressservices.Configs{
				"svc:a": makeServiceConfig("100.64.0.1", "10.0.0.1", "", ""),
			},
			wantAdvertised: []string{"svc:a"},
		},
		{
			name:           "no_ingress_config",
			configs:        nil,
			wantAdvertised: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, ingressservices.IngressConfigKey)
			if tt.configs != nil {
				b, err := json.Marshal(tt.configs)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cfgPath, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			secret := &kubeapi.Secret{Data: map[string][]byte{}}
			kc := &kubeclient.FakeClient{
				GetSecretImpl: func(context.Context, string) (*kubeapi.Secret, error) { return secret, nil },
				JSONPatchResourceImpl: func(context.Context, string, string, []kubeclient.JSONPatch) error {
					return nil
				},
			}
			nfr := linuxfw.NewFakeNetfilterRunner()
			// tailscaled has applied the config file's full list already.
			lc := &fakePrefsClient{prefs: ipn.Prefs{AdvertiseServices: []string{"svc:a", "svc:b"}}}
			p := &ingressProxy{}
			p.configure(ingressProxyOpts{
				cfgPath:           cfgPath,
				nfr:               nfr,
				kc:                kc,
				stateSecret:       "tailscale",
				podIPv4:           "10.0.0.2",
				deferAdvertise:    true,
				lc:                lc,
				tailscaledCfgPath: writeTailscaledConfig(t, "svc:a", "svc:b"),
			})

			// Before the first sync nothing may be advertised.
			if err := p.reconcileAdvertisement(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := p.sync(context.Background()); err != nil {
				t.Fatalf("sync: %v", err)
			}

			wantRules := 0
			if tt.configs != nil {
				wantRules = len(*tt.configs)
			}
			if got := len(nfr.GetServiceState()); got != wantRules {
				t.Errorf("got %d DNAT rules, want %d", got, wantRules)
			}
			if len(lc.calls) == 0 || len(lc.calls[0].AdvertiseServices) != 0 {
				t.Fatalf("first EditPrefs call must withhold everything, got calls %+v", lc.calls)
			}
			if tt.wantAdvertised == nil {
				// Nothing to advertise: the withholding edit is all there is.
				if len(lc.calls) != 1 {
					t.Fatalf("got %d EditPrefs calls, want 1: %+v", len(lc.calls), lc.calls)
				}
			} else if len(lc.calls) != 2 {
				t.Fatalf("got %d EditPrefs calls, want 2 (withhold, then advertise): %+v", len(lc.calls), lc.calls)
			}
			got := slices.Sorted(slices.Values(lc.prefs.AdvertiseServices))
			if !reflect.DeepEqual(got, tt.wantAdvertised) {
				t.Errorf("advertised %v after sync, want %v", got, tt.wantAdvertised)
			}
		})
	}
}

func TestSyncIngressConfigs(t *testing.T) {
	tests := []struct {
		name           string
		currentConfigs *ingressservices.Configs
		currentStatus  *ingressservices.Status
		wantServices   map[string]struct {
			TailscaleServiceIP netip.Addr
			ClusterIP          netip.Addr
		}
		wantClampedAddrs []netip.Addr // cluster IPs that should have MSS clamping applied
	}{
		{
			name: "add_new_rules_when_no_existing_config",
			currentConfigs: &ingressservices.Configs{
				"svc:foo": makeServiceConfig("100.64.0.1", "10.0.0.1", "", ""),
			},
			currentStatus: nil,
			wantServices: map[string]struct {
				TailscaleServiceIP netip.Addr
				ClusterIP          netip.Addr
			}{
				"svc:foo": makeWantService("100.64.0.1", "10.0.0.1"),
			},
			wantClampedAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.1")},
		},
		{
			name: "add_multiple_services",
			currentConfigs: &ingressservices.Configs{
				"svc:foo": makeServiceConfig("100.64.0.1", "10.0.0.1", "", ""),
				"svc:bar": makeServiceConfig("100.64.0.2", "10.0.0.2", "", ""),
				"svc:baz": makeServiceConfig("100.64.0.3", "10.0.0.3", "", ""),
			},
			currentStatus: nil,
			wantServices: map[string]struct {
				TailscaleServiceIP netip.Addr
				ClusterIP          netip.Addr
			}{
				"svc:foo": makeWantService("100.64.0.1", "10.0.0.1"),
				"svc:bar": makeWantService("100.64.0.2", "10.0.0.2"),
				"svc:baz": makeWantService("100.64.0.3", "10.0.0.3"),
			},
			wantClampedAddrs: []netip.Addr{
				netip.MustParseAddr("10.0.0.1"),
				netip.MustParseAddr("10.0.0.2"),
				netip.MustParseAddr("10.0.0.3"),
			},
		},
		{
			name: "add_both_ipv4_and_ipv6_rules",
			currentConfigs: &ingressservices.Configs{
				"svc:foo": makeServiceConfig("100.64.0.1", "10.0.0.1", "2001:db8::1", "2001:db8::2"),
			},
			currentStatus: nil,
			wantServices: map[string]struct {
				TailscaleServiceIP netip.Addr
				ClusterIP          netip.Addr
			}{
				"svc:foo": makeWantService("2001:db8::1", "2001:db8::2"),
			},
			wantClampedAddrs: []netip.Addr{
				netip.MustParseAddr("10.0.0.1"),
				netip.MustParseAddr("2001:db8::2"),
			},
		},
		{
			name: "add_ipv6_only_rules",
			currentConfigs: &ingressservices.Configs{
				"svc:ipv6": makeServiceConfig("", "", "2001:db8::10", "2001:db8::20"),
			},
			currentStatus: nil,
			wantServices: map[string]struct {
				TailscaleServiceIP netip.Addr
				ClusterIP          netip.Addr
			}{
				"svc:ipv6": makeWantService("2001:db8::10", "2001:db8::20"),
			},
			wantClampedAddrs: []netip.Addr{netip.MustParseAddr("2001:db8::20")},
		},
		{
			name:           "delete_all_rules_when_config_removed",
			currentConfigs: nil,
			currentStatus: &ingressservices.Status{
				Configs: ingressservices.Configs{
					"svc:foo": makeServiceConfig("100.64.0.1", "10.0.0.1", "", ""),
					"svc:bar": makeServiceConfig("100.64.0.2", "10.0.0.2", "", ""),
				},
				PodIPv4: "10.0.0.2",    // Current pod IPv4
				PodIPv6: "2001:db8::2", // Current pod IPv6
			},
			wantServices: map[string]struct {
				TailscaleServiceIP netip.Addr
				ClusterIP          netip.Addr
			}{},
			wantClampedAddrs: nil, // no rules added, no clamping
		},
		{
			name: "add_remove_modify",
			currentConfigs: &ingressservices.Configs{
				"svc:foo": makeServiceConfig("100.64.0.1", "10.0.0.2", "", ""), // Changed cluster IP
				"svc:new": makeServiceConfig("100.64.0.4", "10.0.0.4", "", ""),
			},
			currentStatus: &ingressservices.Status{
				Configs: ingressservices.Configs{
					"svc:foo": makeServiceConfig("100.64.0.1", "10.0.0.1", "", ""),
					"svc:bar": makeServiceConfig("100.64.0.2", "10.0.0.2", "", ""),
					"svc:baz": makeServiceConfig("100.64.0.3", "10.0.0.3", "", ""),
				},
				PodIPv4: "10.0.0.2",    // Current pod IPv4
				PodIPv6: "2001:db8::2", // Current pod IPv6
			},
			wantServices: map[string]struct {
				TailscaleServiceIP netip.Addr
				ClusterIP          netip.Addr
			}{
				"svc:foo": makeWantService("100.64.0.1", "10.0.0.2"),
				"svc:new": makeWantService("100.64.0.4", "10.0.0.4"),
			},
			wantClampedAddrs: []netip.Addr{
				netip.MustParseAddr("10.0.0.2"),
				netip.MustParseAddr("10.0.0.4"),
			},
		},
		{
			name: "update_with_outdated_status",
			currentConfigs: &ingressservices.Configs{
				"svc:web": makeServiceConfig("100.64.0.10", "10.0.0.10", "", ""),
				"svc:web-ipv6": {
					IPv6Mapping: &ingressservices.Mapping{
						TailscaleServiceIP: netip.MustParseAddr("2001:db8::10"),
						ClusterIP:          netip.MustParseAddr("2001:db8::20"),
					},
				},
				"svc:api": makeServiceConfig("100.64.0.20", "10.0.0.20", "", ""),
			},
			currentStatus: &ingressservices.Status{
				Configs: ingressservices.Configs{
					"svc:web": makeServiceConfig("100.64.0.10", "10.0.0.10", "", ""),
					"svc:web-ipv6": {
						IPv6Mapping: &ingressservices.Mapping{
							TailscaleServiceIP: netip.MustParseAddr("2001:db8::10"),
							ClusterIP:          netip.MustParseAddr("2001:db8::20"),
						},
					},
					"svc:old": makeServiceConfig("100.64.0.30", "10.0.0.30", "", ""),
				},
				PodIPv4: "10.0.0.1",    // Outdated pod IP
				PodIPv6: "2001:db8::1", // Outdated pod IP
			},
			wantServices: map[string]struct {
				TailscaleServiceIP netip.Addr
				ClusterIP          netip.Addr
			}{
				"svc:web":      makeWantService("100.64.0.10", "10.0.0.10"),
				"svc:web-ipv6": makeWantService("2001:db8::10", "2001:db8::20"),
				"svc:api":      makeWantService("100.64.0.20", "10.0.0.20"),
			},
			wantClampedAddrs: []netip.Addr{
				netip.MustParseAddr("10.0.0.10"),
				netip.MustParseAddr("10.0.0.20"),
				netip.MustParseAddr("2001:db8::20"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nfr := linuxfw.NewFakeNetfilterRunner()

			ep := &ingressProxy{
				nfr:     nfr,
				podIPv4: "10.0.0.2",    // Current pod IPv4
				podIPv6: "2001:db8::2", // Current pod IPv6
			}

			err := ep.syncIngressConfigs(tt.currentConfigs, tt.currentStatus)
			if err != nil {
				t.Fatalf("syncIngressConfigs failed: %v", err)
			}

			gotServices := nfr.GetServiceState()
			if len(gotServices) != len(tt.wantServices) {
				t.Errorf("got %d services, want %d", len(gotServices), len(tt.wantServices))
			}
			for svc, want := range tt.wantServices {
				got, ok := gotServices[svc]
				if !ok {
					t.Errorf("service %s not found", svc)
					continue
				}
				if got.TailscaleServiceIP != want.TailscaleServiceIP {
					t.Errorf("service %s: got TailscaleServiceIP %v, want %v", svc, got.TailscaleServiceIP, want.TailscaleServiceIP)
				}
				if got.ClusterIP != want.ClusterIP {
					t.Errorf("service %s: got ClusterIP %v, want %v", svc, got.ClusterIP, want.ClusterIP)
				}
			}

			gotClamped := nfr.GetClampedAddrs()
			slices.SortFunc(gotClamped, func(a, b netip.Addr) int { return a.Compare(b) })
			slices.SortFunc(tt.wantClampedAddrs, func(a, b netip.Addr) int { return a.Compare(b) })
			if len(gotClamped) != len(tt.wantClampedAddrs) {
				t.Errorf("ClampMSSToPMTU: got %v, want %v", gotClamped, tt.wantClampedAddrs)
			} else {
				for i := range gotClamped {
					if gotClamped[i] != tt.wantClampedAddrs[i] {
						t.Errorf("ClampMSSToPMTU: got %v, want %v", gotClamped, tt.wantClampedAddrs)
						break
					}
				}
			}
		})
	}
}

func makeServiceConfig(tsIP, clusterIP string, tsIP6, clusterIP6 string) ingressservices.Config {
	cfg := ingressservices.Config{}
	if tsIP != "" && clusterIP != "" {
		cfg.IPv4Mapping = &ingressservices.Mapping{
			TailscaleServiceIP: netip.MustParseAddr(tsIP),
			ClusterIP:          netip.MustParseAddr(clusterIP),
		}
	}
	if tsIP6 != "" && clusterIP6 != "" {
		cfg.IPv6Mapping = &ingressservices.Mapping{
			TailscaleServiceIP: netip.MustParseAddr(tsIP6),
			ClusterIP:          netip.MustParseAddr(clusterIP6),
		}
	}
	return cfg
}

func makeWantService(tsIP, clusterIP string) struct {
	TailscaleServiceIP netip.Addr
	ClusterIP          netip.Addr
} {
	return struct {
		TailscaleServiceIP netip.Addr
		ClusterIP          netip.Addr
	}{
		TailscaleServiceIP: netip.MustParseAddr(tsIP),
		ClusterIP:          netip.MustParseAddr(clusterIP),
	}
}

const (
	// ctFwdEstablished is a client connection to svc:a forwarded to its
	// ClusterIP 10.96.0.10.
	ctFwdEstablished = "ipv4     2 tcp      6 431999 ESTABLISHED src=100.105.185.110 dst=100.64.1.1 sport=40000 dport=80 src=10.96.0.10 dst=100.105.185.110 sport=80 dport=40000 [ASSURED] mark=0 zone=0 use=2"
	// ctFwdTimeWait is a finished connection to the same ClusterIP.
	ctFwdTimeWait = "ipv4     2 tcp      6 98 TIME_WAIT src=100.105.185.110 dst=100.64.1.1 sport=40001 dport=80 src=10.96.0.10 dst=100.105.185.110 sport=80 dport=40001 [ASSURED] mark=0 zone=0 use=2"
	// ctOther is an established connection that does not involve a ClusterIP.
	ctOther = "ipv4     2 tcp      6 431999 ESTABLISHED src=10.0.0.5 dst=10.233.0.1 sport=50000 dport=443 src=10.233.0.1 dst=10.0.0.5 sport=443 dport=50000 [ASSURED] mark=0 zone=0 use=2"
	// ctFwdUDP is a UDP flow to the ClusterIP.
	ctFwdUDP = "ipv4     2 udp      17 29 src=100.105.185.110 dst=100.64.1.1 sport=40002 dport=53 src=10.96.0.10 dst=100.105.185.110 sport=53 dport=40002 mark=0 zone=0 use=2"
	// ctFwdEstablished6 is a client connection forwarded to the IPv6
	// ClusterIP fd00::a, printed uncompressed as the kernel does.
	ctFwdEstablished6 = "ipv6     10 tcp      6 431999 ESTABLISHED src=fd7a:115c:a1e0:0000:0000:0000:0000:0001 dst=fd7a:115c:a1e0:0000:0000:0000:0000:0002 sport=40000 dport=80 src=fd00:0000:0000:0000:0000:0000:0000:000a dst=fd7a:115c:a1e0:0000:0000:0000:0000:0001 sport=80 dport=40000 [ASSURED] mark=0 zone=0 use=2"
	// ctOther6 is an IPv6 connection that does not involve a ClusterIP.
	ctOther6 = "ipv6     10 tcp      6 431999 ESTABLISHED src=fd00:0000:0000:0000:0000:0000:0000:0001 dst=fd00:0000:0000:0000:0000:0000:0000:0002 sport=40000 dport=80 src=fd00:0000:0000:0000:0000:0000:0000:0002 dst=fd00:0000:0000:0000:0000:0000:0000:0001 sport=80 dport=40000 [ASSURED] mark=0 zone=0 use=2"
)

func writeConntrack(t *testing.T, path string, lines ...string) {
	t.Helper()
	content := strings.Join(lines, "\n")
	if len(lines) > 0 {
		content += "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func newDrainTestProxy(t *testing.T, cfgs *ingressservices.Configs) *ingressProxy {
	t.Helper()
	p := &ingressProxy{
		conntrackPath: filepath.Join(t.TempDir(), "nf_conntrack"),
		drainPoll:     time.Millisecond,
	}
	p.configured.Store(cfgs)
	return p
}

// captureLog redirects the standard logger for the rest of the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buf
}

func TestForwardedConnections(t *testing.T) {
	v4 := &ingressservices.Configs{"svc:a": makeServiceConfig("100.64.1.1", "10.96.0.10", "", "")}
	dual := &ingressservices.Configs{"svc:a": makeServiceConfig("100.64.1.1", "10.96.0.10", "fd7a:115c:a1e0::2", "fd00::a")}
	tests := []struct {
		name  string
		cfgs  *ingressservices.Configs
		lines []string
		want  int
	}{
		{
			name: "empty_table",
			cfgs: v4,
			want: 0,
		},
		{
			name:  "counts_established_tcp_to_cluster_ip_only",
			cfgs:  v4,
			lines: []string{ctFwdEstablished, ctFwdEstablished, ctFwdTimeWait, ctOther, ctFwdUDP, ctFwdEstablished6, ctOther6},
			want:  2,
		},
		{
			name:  "ipv6_cluster_ip",
			cfgs:  dual,
			lines: []string{ctFwdEstablished, ctFwdEstablished6, ctOther6},
			want:  2,
		},
		{
			name:  "nothing_configured",
			cfgs:  nil,
			lines: []string{ctFwdEstablished},
			want:  0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newDrainTestProxy(t, tt.cfgs)
			writeConntrack(t, p.conntrackPath, tt.lines...)
			got, err := p.forwardedConnections()
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("forwardedConnections() = %d, want %d", got, tt.want)
			}
		})
	}

	t.Run("missing_table", func(t *testing.T) {
		// No text table and no netlink dump either: the count is unknown.
		defer func(f func() ([]ctEntry, error)) { conntrackDump = f }(conntrackDump)
		conntrackDump = func() ([]ctEntry, error) { return nil, errors.New("netlink unavailable") }
		p := newDrainTestProxy(t, v4)
		if _, err := p.forwardedConnections(); err == nil {
			t.Error("forwardedConnections() with no conntrack table: want error, got nil")
		}
	})
}

func TestDrain(t *testing.T) {
	cfgs := &ingressservices.Configs{"svc:a": makeServiceConfig("100.64.1.1", "10.96.0.10", "", "")}

	t.Run("reaches_zero", func(t *testing.T) {
		logs := captureLog(t)
		p := newDrainTestProxy(t, cfgs)
		p.drainPoll = 20 * time.Millisecond
		p.drainTimeout = 10 * time.Second
		writeConntrack(t, p.conntrackPath, ctFwdEstablished, ctFwdEstablished, ctOther)
		go func() {
			time.Sleep(50 * time.Millisecond)
			os.WriteFile(p.conntrackPath, []byte(ctFwdTimeWait+"\n"+ctOther+"\n"), 0644)
		}()
		start := time.Now()
		p.drain(context.Background())
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("drain took %v, want it to return once the connections are gone", d)
		}
		out := logs.String()
		for _, want := range []string{
			"ingress proxy: draining 2 forwarded connections (timeout 10s)",
			"ingress proxy: drained",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("log %q missing from output:\n%s", want, out)
			}
		}
	})

	t.Run("times_out", func(t *testing.T) {
		logs := captureLog(t)
		p := newDrainTestProxy(t, cfgs)
		p.drainTimeout = 50 * time.Millisecond
		writeConntrack(t, p.conntrackPath, ctFwdEstablished)
		p.drain(context.Background())
		out := logs.String()
		if want := "ingress proxy: drain timed out with 1 forwarded connections left"; !strings.Contains(out, want) {
			t.Errorf("log %q missing from output:\n%s", want, out)
		}
		if strings.Contains(out, "ingress proxy: drained") {
			t.Errorf("drain reported drained after timing out:\n%s", out)
		}
	})

	peers := func(allowed ...string) func(context.Context) (*ipnstate.Status, error) {
		return func(context.Context) (*ipnstate.Status, error) {
			var pfxs []netip.Prefix
			for _, a := range allowed {
				pfxs = append(pfxs, netip.MustParsePrefix(a))
			}
			v := views.SliceOf(pfxs)
			return &ipnstate.Status{Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				key.NewNode().Public(): {AllowedIPs: &v},
			}}, nil
		}
	}

	t.Run("no_other_replica_serves", func(t *testing.T) {
		logs := captureLog(t)
		p := newDrainTestProxy(t, cfgs)
		p.drainPoll = 10 * time.Millisecond
		p.orphanGrace = 50 * time.Millisecond
		p.drainTimeout = time.Hour
		p.peersFn = peers("100.64.2.2/32") // a peer, but not holding the Service
		writeConntrack(t, p.conntrackPath, ctFwdEstablished)
		start := time.Now()
		p.drain(context.Background())
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("drain took %v, want it to end once no other replica serves", d)
		}
		if want := "ingress proxy: no other replica has served these Services for 50ms; ending the drain with 1 forwarded connections left"; !strings.Contains(logs.String(), want) {
			t.Errorf("log %q missing from output:\n%s", want, logs.String())
		}
	})

	t.Run("sibling_serves", func(t *testing.T) {
		logs := captureLog(t)
		p := newDrainTestProxy(t, cfgs)
		p.drainPoll = 10 * time.Millisecond
		p.orphanGrace = 20 * time.Millisecond
		p.drainTimeout = 300 * time.Millisecond
		p.peersFn = peers("100.64.2.2/32", "100.64.1.1/32")
		writeConntrack(t, p.conntrackPath, ctFwdEstablished)
		p.drain(context.Background())
		if want := "ingress proxy: drain timed out with 1 forwarded connections left"; !strings.Contains(logs.String(), want) {
			t.Errorf("log %q missing from output:\n%s", want, logs.String())
		}
	})

	t.Run("status_error_keeps_draining", func(t *testing.T) {
		logs := captureLog(t)
		p := newDrainTestProxy(t, cfgs)
		p.drainPoll = 10 * time.Millisecond
		p.drainTimeout = 200 * time.Millisecond
		p.peersFn = func(context.Context) (*ipnstate.Status, error) { return nil, errors.New("boom") }
		writeConntrack(t, p.conntrackPath, ctFwdEstablished)
		p.drain(context.Background())
		if want := "ingress proxy: drain timed out"; !strings.Contains(logs.String(), want) {
			t.Errorf("log %q missing from output:\n%s", want, logs.String())
		}
	})

	t.Run("disabled", func(t *testing.T) {
		logs := captureLog(t)
		p := newDrainTestProxy(t, cfgs)
		writeConntrack(t, p.conntrackPath, ctFwdEstablished)
		p.drain(context.Background()) // drainTimeout 0; would block forever otherwise
		if out := logs.String(); out != "" {
			t.Errorf("drain with a 0 timeout logged:\n%s", out)
		}
	})

	t.Run("nothing_configured", func(t *testing.T) {
		logs := captureLog(t)
		p := newDrainTestProxy(t, nil)
		p.drainTimeout = time.Hour
		p.drain(context.Background())
		if out := logs.String(); out != "" {
			t.Errorf("drain with nothing configured logged:\n%s", out)
		}
	})
}

func TestResetForwardedConnections_Ingress(t *testing.T) {
	t.Run("resets", func(t *testing.T) {
		nfr := linuxfw.NewFakeNetfilterRunner()
		p := &ingressProxy{nfr: nfr, resetHold: time.Millisecond}
		p.resetForwardedConnections()
		if got, want := nfr.GetInboundTCPResetTuns(), []string{"tailscale0"}; !reflect.DeepEqual(got, want) {
			t.Errorf("AddInboundTCPResetRule called with %v, want %v", got, want)
		}
		if got := nfr.GetTCPResetTuns(); len(got) != 0 {
			t.Errorf("AddTCPResetRule called with %v, want no calls", got)
		}
	})
	t.Run("zero_hold_skips", func(t *testing.T) {
		nfr := linuxfw.NewFakeNetfilterRunner()
		p := &ingressProxy{nfr: nfr}
		p.resetForwardedConnections()
		if got := nfr.GetInboundTCPResetTuns(); len(got) != 0 {
			t.Errorf("AddInboundTCPResetRule called with %v, want no calls", got)
		}
	})
}

func TestIngressReady(t *testing.T) {
	hostOf := func(services ...string) *ipnstate.PeerStatus {
		m := tailcfg.ServiceIPMappings{}
		for _, s := range services {
			m[tailcfg.ServiceName(s)] = []netip.Addr{netip.MustParseAddr("100.100.0.1")}
		}
		j, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return &ipnstate.PeerStatus{CapMap: tailcfg.NodeCapMap{tailcfg.NodeAttrServiceHost: []tailcfg.RawMessage{tailcfg.RawMessage(j)}}}
	}
	configured := &ingressservices.Configs{"svc:a": {}, "svc:b": {}}
	for _, tc := range []struct {
		name         string
		rulesReady   bool
		shuttingDown bool
		cfgs         *ingressservices.Configs
		status       *ipnstate.Status
		statusErr    error
		want         bool
		why          string
	}{
		{name: "rules not installed", cfgs: configured, status: &ipnstate.Status{BackendState: "Running", Self: hostOf("svc:a", "svc:b")}, why: "forwarding rules"},
		{name: "not running", rulesReady: true, cfgs: configured, status: &ipnstate.Status{BackendState: "Starting"}, why: "Starting"},
		{name: "status error", rulesReady: true, cfgs: configured, statusErr: errors.New("boom"), why: "boom"},
		{name: "not yet a host of every Service", rulesReady: true, cfgs: configured, status: &ipnstate.Status{BackendState: "Running", Self: hostOf("svc:a")}, why: "svc:b"},
		{name: "serving", rulesReady: true, cfgs: configured, status: &ipnstate.Status{BackendState: "Running", Self: hostOf("svc:a", "svc:b")}, want: true},
		{name: "nothing configured", rulesReady: true, status: &ipnstate.Status{BackendState: "Running"}, want: true},
		{name: "shutting down", rulesReady: true, shuttingDown: true, cfgs: configured, status: &ipnstate.Status{BackendState: "Running", Self: hostOf("svc:a", "svc:b")}, why: "shutting down"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &ingressProxy{statusFn: func(context.Context) (*ipnstate.Status, error) { return tc.status, tc.statusErr }}
			p.rulesReady.Store(tc.rulesReady)
			p.shuttingDown.Store(tc.shuttingDown)
			p.configured.Store(tc.cfgs)
			got, why := p.ready(t.Context())
			if got != tc.want || !strings.Contains(why, tc.why) {
				t.Errorf("ready() = %v, %q; want %v and a reason containing %q", got, why, tc.want, tc.why)
			}

			rec := httptest.NewRecorder()
			p.serveReadyz(rec, httptest.NewRequest("GET", "/readyz", nil))
			if wantCode := map[bool]int{true: 200, false: 503}[tc.want]; rec.Code != wantCode {
				t.Errorf("/readyz status %d, want %d", rec.Code, wantCode)
			}
		})
	}
}
