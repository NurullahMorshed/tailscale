// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/conffile"
	"tailscale.com/kube/ingressservices"
	"tailscale.com/kube/kubeapi"
	"tailscale.com/kube/kubeclient"
	"tailscale.com/util/linuxfw"
)

// fakeConfigTailscaled serves the LocalAPI calls that containerboot's tailscaled
// config watcher and ingress proxy make, with tailscaled's semantics for the
// config file: at start and on every reload the file is the source of truth
// for AdvertiseServices, whatever the persisted prefs said (ipn.ConfigVAlpha.ToPrefs).
type fakeConfigTailscaled struct {
	cfgPath string

	mu      sync.Mutex
	prefs   ipn.Prefs
	loaded  []byte // the config file content tailscaled last applied
	reloads int
}

// startFakeTailscaled starts a fake tailscaled whose persisted prefs are
// persisted, and has it load the config file at cfgPath, as tailscaled does
// once when it starts.
func startFakeTailscaled(t *testing.T, cfgPath string, persisted ipn.Prefs) (*fakeConfigTailscaled, *local.Client) {
	t.Helper()
	f := &fakeConfigTailscaled{cfgPath: cfgPath, prefs: persisted}
	if err := f.applyConfig(); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /localapi/v0/reload-config", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		res := apitype.ReloadConfigResponse{Reloaded: true}
		if err := f.applyConfig(); err != nil {
			res = apitype.ReloadConfigResponse{Err: err.Error()}
		}
		f.reloads++
		json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("GET /localapi/v0/prefs", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		json.NewEncoder(w).Encode(f.prefs)
	})
	mux.HandleFunc("PATCH /localapi/v0/prefs", func(w http.ResponseWriter, r *http.Request) {
		var mp ipn.MaskedPrefs
		if err := json.NewDecoder(r.Body).Decode(&mp); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.prefs.ApplyEdits(&mp)
		json.NewEncoder(w).Encode(f.prefs)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return f, &local.Client{
		OmitAuth: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
		},
	}
}

// applyConfig applies the config file to the prefs. f.mu must be held, except
// while the fake is being set up.
func (f *fakeConfigTailscaled) applyConfig() error {
	conf, err := conffile.Load(f.cfgPath)
	if err != nil {
		return err
	}
	mp, err := conf.Parsed.ToPrefs()
	if err != nil {
		return err
	}
	f.prefs.ApplyEdits(&mp)
	f.loaded = conf.Raw
	return nil
}

func (f *fakeConfigTailscaled) advertised() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Sorted(slices.Values(f.prefs.AdvertiseServices))
}

func (f *fakeConfigTailscaled) reloadCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reloads
}

// kubeletMount is a directory populated the way kubelet populates a mounted
// Secret: the files are symlinks into ..data, which is a symlink to a
// timestamped directory, and an update swaps ..data atomically.
type kubeletMount struct {
	t   *testing.T
	dir string
	gen int
}

func newKubeletMount(t *testing.T, name string, content []byte) *kubeletMount {
	t.Helper()
	m := &kubeletMount{t: t, dir: t.TempDir()}
	m.write(name, content)
	if err := os.Symlink(filepath.Join("..data", name), filepath.Join(m.dir, name)); err != nil {
		t.Fatal(err)
	}
	return m
}

// write replaces the content of the file name, as kubelet does on a Secret update.
func (m *kubeletMount) write(name string, content []byte) {
	m.t.Helper()
	m.gen++
	gen := "..gen" + string(rune('a'+m.gen))
	if err := os.Mkdir(filepath.Join(m.dir, gen), 0o755); err != nil {
		m.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.dir, gen, name), content, 0o600); err != nil {
		m.t.Fatal(err)
	}
	tmp := filepath.Join(m.dir, "..data_tmp")
	if err := os.Symlink(gen, tmp); err != nil {
		m.t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(m.dir, "..data")); err != nil {
		m.t.Fatal(err)
	}
}

func tailscaledConfigJSON(t *testing.T, services ...string) []byte {
	t.Helper()
	b, err := json.Marshal(ipn.ConfigVAlpha{Version: "alpha0", AdvertiseServices: services})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// watchConfig runs the config watcher the way main does after tailscaled has
// started with the config file content startedWith, and stops it at the end of
// the test.
func watchConfig(t *testing.T, path string, startedWith []byte, lc *local.Client, onReload func(context.Context)) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	errCh := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		watchTailscaledConfigChanges(ctx, path, lc, errCh, onReload, startedWith)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		select {
		case err := <-errCh:
			t.Errorf("config watcher failed: %v", err)
		default:
		}
	})
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestConfigWatchReloadsUpdateMadeBeforeItStarted is the lost update behind an
// ingress proxy that never became Ready. tailscaled reads its config file
// once, when it starts; containerboot's watcher starts a few seconds later,
// after tailscaled has logged in. The operator rewrites the config Secret
// right after the Pod starts, and kubelet mounts the new file at once, so an
// update can land between the two. A watcher that takes the file it finds when
// it starts as the baseline never sees that update as a change, and tailscaled
// keeps running the config it started with.
func TestConfigWatchReloadsUpdateMadeBeforeItStarted(t *testing.T) {
	c0 := tailscaledConfigJSON(t)
	c1 := tailscaledConfigJSON(t, "svc:a")
	m := newKubeletMount(t, "cap-106.hujson", c0)
	path := filepath.Join(m.dir, "cap-106.hujson")
	f, lc := startFakeTailscaled(t, path, ipn.Prefs{})

	m.write("cap-106.hujson", c1) // lands before the watcher starts
	watchConfig(t, path, c0, lc, nil)

	waitFor(t, "tailscaled to load the config file as it is now", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return bytes.Equal(f.loaded, c1)
	})
}

func TestConfigWatchDoesNotReloadUnchangedConfig(t *testing.T) {
	c0 := tailscaledConfigJSON(t, "svc:a")
	m := newKubeletMount(t, "cap-106.hujson", c0)
	path := filepath.Join(m.dir, "cap-106.hujson")
	f, lc := startFakeTailscaled(t, path, ipn.Prefs{})

	watchConfig(t, path, c0, lc, nil)
	time.Sleep(200 * time.Millisecond)
	if n := f.reloadCount(); n != 0 {
		t.Fatalf("got %d reloads of a config file that did not change, want 0", n)
	}

	// An update afterwards is still picked up, once.
	c1 := tailscaledConfigJSON(t, "svc:a", "svc:b")
	m.write("cap-106.hujson", c1)
	waitFor(t, "the update to be reloaded", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return bytes.Equal(f.loaded, c1)
	})
	if n := f.reloadCount(); n != 1 {
		t.Fatalf("got %d reloads, want 1", n)
	}
}

// TestIngressProxyAdvertisesServiceAddedBeforeConfigWatchStarted replays the
// a production incident from the ingress proxy's side. The Pod
// restarts with the Tailscale Service still in its persisted prefs, but the
// config Secret does not list it (the operator took it out while the Service's
// backends were down), and tailscaled, for which the config file is the source
// of truth, starts without advertising it. Then the operator lists it again and
// kubelet mounts that before containerboot's config watcher has started.
func TestIngressProxyAdvertisesServiceAddedBeforeConfigWatchStarted(t *testing.T) {
	const svc = "svc:a"
	c0 := tailscaledConfigJSON(t)
	c1 := tailscaledConfigJSON(t, svc)
	m := newKubeletMount(t, "cap-106.hujson", c0)
	tsCfgPath := filepath.Join(m.dir, "cap-106.hujson")

	// The stale persisted prefs advertise the Service, the config file does not.
	f, lc := startFakeTailscaled(t, tsCfgPath, ipn.Prefs{AdvertiseServices: []string{svc}})
	if got := f.advertised(); len(got) != 0 {
		t.Fatalf("tailscaled advertises %v after start, the config file should have overridden the persisted prefs", got)
	}

	cfgs, err := json.Marshal(ingressservices.Configs{svc: makeServiceConfig("100.64.0.1", "10.0.0.1", "", "")})
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), ingressservices.IngressConfigKey)
	if err := os.WriteFile(cfgPath, cfgs, 0o600); err != nil {
		t.Fatal(err)
	}
	secret := &kubeapi.Secret{Data: map[string][]byte{}}
	p := &ingressProxy{}
	p.configure(ingressProxyOpts{
		cfgPath: cfgPath,
		nfr:     linuxfw.NewFakeNetfilterRunner(),
		kc: &kubeclient.FakeClient{
			GetSecretImpl: func(context.Context, string) (*kubeapi.Secret, error) { return secret, nil },
			JSONPatchResourceImpl: func(context.Context, string, string, []kubeclient.JSONPatch) error {
				return nil
			},
		},
		stateSecret:       "tailscale",
		podIPv4:           "10.0.0.2",
		deferAdvertise:    true,
		lc:                lc,
		tailscaledCfgPath: tsCfgPath,
	})

	// containerboot's start-up: withhold, then install the rules and advertise.
	// Neither finds the Service in the config file.
	if err := p.reconcileAdvertisement(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := p.sync(t.Context()); err != nil {
		t.Fatal(err)
	}

	m.write("cap-106.hujson", c1)
	watchConfig(t, tsCfgPath, c0, lc, func(ctx context.Context) {
		if err := p.reconcileAdvertisement(ctx); err != nil {
			t.Errorf("reconcileAdvertisement after reload: %v", err)
		}
	})

	waitFor(t, "the Service to be advertised", func() bool {
		return reflect.DeepEqual(f.advertised(), []string{svc})
	})
}
