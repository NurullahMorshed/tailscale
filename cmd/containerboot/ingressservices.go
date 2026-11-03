// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/conffile"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/kube/ingressservices"
	"tailscale.com/kube/kubeclient"
	"tailscale.com/tailcfg"
	"tailscale.com/util/linuxfw"
	"tailscale.com/util/mak"
)

// prefsClient is the subset of local.Client that the ingress proxy uses to
// control which Tailscale Services this node advertises.
type prefsClient interface {
	GetPrefs(ctx context.Context) (*ipn.Prefs, error)
	EditPrefs(ctx context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error)
}

var _ prefsClient = (*local.Client)(nil)

// ingressProxy corresponds to a Kubernetes Operator's network layer ingress
// proxy. It configures firewall rules (iptables or nftables) to proxy tailnet
// traffic to Kubernetes Services.  Currently this is only used for network
// layer proxies in HA mode.
type ingressProxy struct {
	cfgPath string // path to ingress configfile.

	// nfr is the netfilter runner used to configure firewall rules.
	// This is going to be either iptables or nftables based runner.
	// Never nil.
	nfr linuxfw.NetfilterRunner

	kc          kubeclient.Client // never nil
	stateSecret string            // Secret that holds Tailscale state

	// Pod's IP addresses are used as an identifier of this particular Pod.
	podIPv4 string // empty if Pod does not have IPv4 address
	podIPv6 string // empty if Pod does not have IPv6 address

	// deferAdvertise, when true, makes the proxy hold back the Tailscale
	// Service advertisement that tailscaled picks up from its config file
	// until the DNAT rules for those Services are in place, so that control
	// never routes clients to a replica that cannot forward for them yet.
	deferAdvertise bool
	// lc edits the AdvertiseServices pref. Never nil when deferAdvertise is set.
	lc prefsClient
	// tailscaledCfgPath is the tailscaled config file whose AdvertiseServices
	// is the full set of Services this node is meant to advertise.
	tailscaledCfgPath string
	// rulesReady is set once the first sync has installed the DNAT rules.
	rulesReady atomic.Bool
	// configured is the ingress config that the last successful sync
	// installed rules for, or nil if nothing is configured.
	configured atomic.Pointer[ingressservices.Configs]
	// statusFn reads tailscaled's status without peers, for readiness
	// (LocalClient.StatusWithoutPeers); nil reports the proxy not ready.
	statusFn func(context.Context) (*ipnstate.Status, error)
	// shuttingDown is set when the Pod starts to terminate, after which the
	// advertisement is never touched again (the shutdown path unadvertises).
	shuttingDown atomic.Bool
	// advertiseMu serialises reconcileAdvertisement, which is called from
	// the sync loop and from the tailscaled config watcher.
	advertiseMu sync.Mutex

	// drainTimeout is how long shutdown waits, after unadvertising, for the
	// connections forwarded through this Pod to finish. 0 disables the wait.
	drainTimeout time.Duration
	// drainPoll is how often drain re-counts the forwarded connections.
	drainPoll time.Duration
	// peersFn reads tailscaled's status with peers, so drain can tell
	// whether another replica still serves this proxy's Services; nil
	// skips that check.
	peersFn func(context.Context) (*ipnstate.Status, error)
	// orphanGrace is how long drain waits, with no other replica serving
	// any of the Services, before it gives up on draining.
	orphanGrace time.Duration
	// resetHold is how long shutdown keeps the Pod alive after making the
	// remaining forwarded connections reset, so that their clients receive
	// the RST. 0 disables the reset.
	resetHold time.Duration
	// tcpResetMode turns on tailscaled's TCP reset mode for the reset step,
	// which reaches clients that are only receiving; nil skips it.
	tcpResetMode func(context.Context) error
	// conntrackPath is the conntrack table that forwarded connections are
	// counted in.
	conntrackPath string
}

// run starts the ingress proxy and ensures that firewall rules are set on start
// and refreshed as ingress config changes. The proxy must have been configured
// via configure first.
func (p *ingressProxy) run(ctx context.Context) error {
	log.Printf("starting ingress proxy...")
	var tickChan <-chan time.Time
	var eventChan <-chan fsnotify.Event
	if w, err := fsnotify.NewWatcher(); err != nil {
		log.Printf("failed to create fsnotify watcher, timer-only mode: %v", err)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		tickChan = ticker.C
	} else {
		defer w.Close()
		dir := filepath.Dir(p.cfgPath)
		if err := w.Add(dir); err != nil {
			return fmt.Errorf("failed to add fsnotify watch for %v: %w", dir, err)
		}
		eventChan = w.Events
	}

	if err := p.sync(ctx); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tickChan:
			log.Printf("periodic sync, ensuring firewall config is up to date...")
		case <-eventChan:
			log.Printf("config file change detected, ensuring firewall config is up to date...")
		}
		if err := p.sync(ctx); err != nil {
			return fmt.Errorf("error syncing ingress service config: %w", err)
		}
	}
}

// sync reconciles proxy's firewall rules (iptables or nftables) on ingress config changes:
// - ensures that new firewall rules are added
// - ensures that old firewall rules are deleted
// - updates ingress proxy's status in the state Secret
func (p *ingressProxy) sync(ctx context.Context) error {
	// 1. Get the desired firewall configuration
	cfgs, err := p.getConfigs()
	if err != nil {
		return fmt.Errorf("ingress proxy: error retrieving configs: %w", err)
	}

	// 2. Get the recorded firewall status
	status, err := p.getStatus(ctx)
	if err != nil {
		return fmt.Errorf("ingress proxy: error retrieving current status: %w", err)
	}

	// 3. Ensure that firewall configuration is up to date
	if err := p.syncIngressConfigs(cfgs, status); err != nil {
		return fmt.Errorf("ingress proxy: error syncing configs: %w", err)
	}
	p.configured.Store(cfgs)
	p.rulesReady.Store(true)
	var existingConfigs *ingressservices.Configs
	if status != nil {
		existingConfigs = &status.Configs
	}

	// 4. Update the recorded firewall status
	if !(ingressServicesStatusIsEqual(cfgs, existingConfigs) && p.isCurrentStatus(status)) {
		if err := p.recordStatus(ctx, cfgs); err != nil {
			return fmt.Errorf("ingress proxy: error setting status: %w", err)
		}
	}

	// 5. Now that the rules match the config, let the node advertise the
	// Services it can actually forward for.
	if err := p.reconcileAdvertisement(ctx); err != nil {
		return fmt.Errorf("ingress proxy: error reconciling Tailscale Service advertisement: %w", err)
	}
	return nil
}

// reconcileAdvertisement sets the AdvertiseServices pref to the Services this
// node can currently forward for: none until the first sync has installed the
// DNAT rules, and afterwards the Services listed in the tailscaled config file
// that also have a DNAT rule. It is a no-op unless deferAdvertise is set, and
// once the Pod is shutting down (the shutdown path unadvertises everything and
// nothing must re-advertise behind its back).
//
// tailscaled applies the config file's full AdvertiseServices list itself, both
// at start and on every config reload, which is why this runs at start, after
// every sync and after every reload. Without it the node advertises the
// Services as soon as it connects, control fails back to it within seconds, and
// until the rules exist every new connection to the Service black-holes.
func (p *ingressProxy) reconcileAdvertisement(ctx context.Context) error {
	if !p.deferAdvertise || p.shuttingDown.Load() {
		return nil
	}
	p.advertiseMu.Lock()
	defer p.advertiseMu.Unlock()
	if p.shuttingDown.Load() {
		return nil
	}

	var want []string
	ready := p.rulesReady.Load()
	if ready {
		conf, err := conffile.Load(p.tailscaledCfgPath)
		if err != nil {
			return fmt.Errorf("error loading tailscaled config %q: %w", p.tailscaledCfgPath, err)
		}
		configured := p.configured.Load()
		for _, svc := range conf.Parsed.AdvertiseServices {
			if configured.GetConfig(svc) == nil {
				log.Printf("ingress proxy: [warning] tailscaled config advertises Tailscale Service %s, but the ingress config has no DNAT rule for it; not advertising it", svc)
				continue
			}
			want = append(want, svc)
		}
	}

	prefs, err := p.lc.GetPrefs(ctx)
	if err != nil {
		return fmt.Errorf("error getting prefs: %w", err)
	}
	if slices.Equal(slices.Sorted(slices.Values(prefs.AdvertiseServices)), slices.Sorted(slices.Values(want))) {
		return nil
	}
	if ready {
		log.Printf("ingress proxy: DNAT rules in place, advertising Tailscale Services %v", want)
	} else {
		log.Printf("ingress proxy: withholding Tailscale Service advertisement until DNAT rules are installed")
	}
	if _, err := p.lc.EditPrefs(ctx, &ipn.MaskedPrefs{
		AdvertiseServicesSet: true,
		Prefs:                ipn.Prefs{AdvertiseServices: want},
	}); err != nil {
		return fmt.Errorf("error setting prefs AdvertiseServices: %w", err)
	}
	return nil
}

// markShuttingDown stops reconcileAdvertisement from touching the advertised
// Services from now on. It waits for a reconcile that is already in progress,
// so that once it returns the shutdown path can unadvertise without being
// raced.
func (p *ingressProxy) markShuttingDown() {
	p.shuttingDown.Store(true)
	p.advertiseMu.Lock()
	p.advertiseMu.Unlock()
}

// forwardedConnections returns the number of established TCP connections in
// the conntrack table that this proxy forwards to one of the configured
// Kubernetes Service ClusterIPs. A forwarded connection's reply tuple has the
// ClusterIP as its source, so any src= or dst= field with a ClusterIP counts.
func (p *ingressProxy) forwardedConnections() (int, error) {
	clusterIPs := make(map[netip.Addr]bool)
	if cfgs := p.configured.Load(); cfgs != nil {
		for _, cfg := range *cfgs {
			if cfg.IPv4Mapping != nil {
				clusterIPs[cfg.IPv4Mapping.ClusterIP] = true
			}
			if cfg.IPv6Mapping != nil {
				clusterIPs[cfg.IPv6Mapping.ClusterIP] = true
			}
		}
	}
	if len(clusterIPs) == 0 {
		return 0, nil
	}
	f, err := os.Open(p.conntrackPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// ipv4 2 tcp 6 431999 ESTABLISHED src=... dst=... sport=... dport=... src=... dst=... ...
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 || fields[2] != "tcp" || fields[5] != "ESTABLISHED" {
			continue
		}
		for _, field := range fields[6:] {
			k, v, ok := strings.Cut(field, "=")
			if !ok || (k != "src" && k != "dst") {
				continue
			}
			// The kernel prints IPv6 addresses uncompressed, which
			// ParseAddr accepts.
			if a, err := netip.ParseAddr(v); err == nil && clusterIPs[a.Unmap()] {
				n++
				break
			}
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return n, nil
}

// drain waits, for at most drainTimeout, until no established connection is
// forwarded through this Pod any more. It runs at shutdown, after the Services
// have been unadvertised: clients that pin their flows to this replica keep
// sending their open connections to it, and those connections still work
// here, so they are given the chance to finish before the Pod goes away.
func (p *ingressProxy) drain(ctx context.Context) {
	if p.drainTimeout == 0 {
		return
	}
	if cfgs := p.configured.Load(); cfgs == nil || len(*cfgs) == 0 {
		return
	}
	n, err := p.forwardedConnections()
	if err != nil {
		log.Printf("ingress proxy: error counting forwarded connections, not draining: %v", err)
		return
	}
	log.Printf("ingress proxy: draining %d forwarded connections (timeout %s)", n, p.drainTimeout)
	ctx, cancel := context.WithTimeout(ctx, p.drainTimeout)
	defer cancel()
	poll := cmp.Or(p.drainPoll, time.Second)
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	var orphanSince time.Time
	for n > 0 {
		select {
		case <-ctx.Done():
			log.Printf("ingress proxy: drain timed out with %d forwarded connections left", n)
			return
		case <-ticker.C:
		}
		// Draining only helps while another replica serves the Services.
		// When none does (every replica is shutting down at once, or this
		// is the only one), the Services are down until this Pod's
		// replacement comes up, and clients have already dropped the
		// flows pinned here: waiting out the drain only delays that.
		if served, err := p.servedElsewhere(ctx); err == nil && !served {
			if orphanSince.IsZero() {
				orphanSince = time.Now()
			} else if time.Since(orphanSince) >= p.orphanGrace {
				log.Printf("ingress proxy: no other replica has served these Services for %s; ending the drain with %d forwarded connections left", p.orphanGrace, n)
				return
			}
		} else {
			orphanSince = time.Time{}
		}
		if n, err = p.forwardedConnections(); err != nil {
			log.Printf("ingress proxy: error counting forwarded connections, stopping drain: %v", err)
			return
		}
	}
	log.Printf("ingress proxy: drained")
}

// servedElsewhere reports whether a peer holds the address of any of the
// configured Services, that is, whether control has given one of them to
// another replica. It reports an error when it cannot tell.
func (p *ingressProxy) servedElsewhere(ctx context.Context) (bool, error) {
	if p.peersFn == nil {
		return false, errors.New("no status source")
	}
	cfgs := p.configured.Load()
	if cfgs == nil {
		return false, errors.New("nothing configured")
	}
	vips := map[netip.Addr]bool{}
	for _, c := range *cfgs {
		for _, m := range []*ingressservices.Mapping{c.IPv4Mapping, c.IPv6Mapping} {
			if m != nil && m.TailscaleServiceIP.IsValid() {
				vips[m.TailscaleServiceIP] = true
			}
		}
	}
	st, err := p.peersFn(ctx)
	if err != nil {
		return false, err
	}
	for _, ps := range st.Peer {
		if ps.AllowedIPs == nil {
			continue
		}
		for _, pfx := range ps.AllowedIPs.All() {
			if pfx.IsSingleIP() && vips[pfx.Addr()] {
				return true, nil
			}
		}
	}
	return false, nil
}

// resetForwardedConnections makes the kernel answer every TCP segment that a
// tailnet client still sends on an established connection through this Pod
// with a RST, then holds for resetHold so that clients which are mid-request
// or retransmitting receive it before the Pod's network namespace goes away.
// Without it such a client's connection hangs until its own timeout. Only the
// client's direction is reset; see linuxfw.NetfilterRunner.AddInboundTCPResetRule.
// The rule is never removed: the Pod is exiting.
func (p *ingressProxy) resetForwardedConnections() {
	if p.resetHold == 0 || p.nfr == nil {
		return
	}
	log.Printf("ingress proxy: resetting established TCP connections forwarded from %s (hold %s)", tailscaleTunInterface, p.resetHold)
	if err := p.nfr.AddInboundTCPResetRule(tailscaleTunInterface); err != nil {
		log.Printf("ingress proxy: error adding TCP reset rule, in-flight connections will time out on the client side instead: %v", err)
		return
	}
	// The rule answers what clients send; reset mode also reaches clients
	// that are only receiving (a stream from the backend).
	if p.tcpResetMode != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := p.tcpResetMode(ctx); err != nil {
			log.Printf("ingress proxy: error turning on TCP reset mode, clients that are only receiving may hang: %v", err)
		}
		cancel()
	}
	time.Sleep(p.resetHold)
}

// getConfigs returns the desired ingress service configuration from the mounted
// configfile.
func (p *ingressProxy) getConfigs() (*ingressservices.Configs, error) {
	j, err := os.ReadFile(p.cfgPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(j) == 0 || string(j) == "" {
		return nil, nil
	}
	cfg := &ingressservices.Configs{}
	if err := json.Unmarshal(j, &cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// getStatus gets the recorded status of the configured firewall. The status is
// stored in the proxy's state Secret.  Note that the recorded status might not
// be the current status of the firewall if it belongs to a previous Pod- we
// take that into account further down the line when determining if the desired
// rules are actually present.
func (p *ingressProxy) getStatus(ctx context.Context) (*ingressservices.Status, error) {
	secret, err := p.kc.GetSecret(ctx, p.stateSecret)
	if err != nil {
		return nil, fmt.Errorf("error retrieving state Secret: %w", err)
	}
	status := &ingressservices.Status{}
	raw, ok := secret.Data[ingressservices.IngressConfigKey]
	if !ok {
		return nil, nil
	}
	if err := json.Unmarshal([]byte(raw), status); err != nil {
		return nil, fmt.Errorf("error unmarshalling previous config: %w", err)
	}
	return status, nil
}

// syncIngressConfigs takes the desired firewall configuration and the recorded
// status and ensures that any missing rules are added and no longer needed
// rules are deleted.
func (p *ingressProxy) syncIngressConfigs(cfgs *ingressservices.Configs, status *ingressservices.Status) error {
	rulesToAdd := p.getRulesToAdd(cfgs, status)
	rulesToDelete := p.getRulesToDelete(cfgs, status)

	if err := ensureIngressRulesDeleted(rulesToDelete, p.nfr); err != nil {
		return fmt.Errorf("error deleting ingress rules: %w", err)
	}
	if err := ensureIngressRulesAdded(rulesToAdd, p.nfr); err != nil {
		return fmt.Errorf("error adding ingress rules: %w", err)
	}
	return nil
}

// recordStatus writes the configured firewall status to the proxy's state
// Secret. This allows the Kubernetes Operator to determine whether this proxy
// Pod has setup firewall rules to route traffic for an ingress service.
func (p *ingressProxy) recordStatus(ctx context.Context, newCfg *ingressservices.Configs) error {
	status := &ingressservices.Status{}
	if newCfg != nil {
		status.Configs = *newCfg
	}
	// Pod IPs are used to determine if recorded status applies to THIS proxy Pod.
	status.PodIPv4 = p.podIPv4
	status.PodIPv6 = p.podIPv6
	secret, err := p.kc.GetSecret(ctx, p.stateSecret)
	if err != nil {
		return fmt.Errorf("error retrieving state Secret: %w", err)
	}
	bs, err := json.Marshal(status)
	if err != nil {
		return fmt.Errorf("error marshalling status: %w", err)
	}
	secret.Data[ingressservices.IngressConfigKey] = bs
	patch := kubeclient.JSONPatch{
		Op:    "replace",
		Path:  fmt.Sprintf("/data/%s", ingressservices.IngressConfigKey),
		Value: bs,
	}
	if err := p.kc.JSONPatchResource(ctx, p.stateSecret, kubeclient.TypeSecrets, []kubeclient.JSONPatch{patch}); err != nil {
		return fmt.Errorf("error patching state Secret: %w", err)
	}
	return nil
}

// getRulesToAdd takes the desired firewall configuration and the recorded
// firewall status and returns a map of missing Tailscale Services and rules.
func (p *ingressProxy) getRulesToAdd(cfgs *ingressservices.Configs, status *ingressservices.Status) map[string]ingressservices.Config {
	if cfgs == nil {
		return nil
	}
	var rulesToAdd map[string]ingressservices.Config
	for tsSvc, wantsCfg := range *cfgs {
		if status == nil || !p.isCurrentStatus(status) {
			mak.Set(&rulesToAdd, tsSvc, wantsCfg)
			continue
		}
		gotCfg := status.Configs.GetConfig(tsSvc)
		if gotCfg == nil || !reflect.DeepEqual(wantsCfg, *gotCfg) {
			mak.Set(&rulesToAdd, tsSvc, wantsCfg)
		}
	}
	return rulesToAdd
}

// getRulesToDelete takes the desired firewall configuration and the recorded
// status and returns a map of Tailscale Services and rules that need to be deleted.
func (p *ingressProxy) getRulesToDelete(cfgs *ingressservices.Configs, status *ingressservices.Status) map[string]ingressservices.Config {
	if status == nil || !p.isCurrentStatus(status) {
		return nil
	}
	var rulesToDelete map[string]ingressservices.Config
	for tsSvc, gotCfg := range status.Configs {
		if cfgs == nil {
			mak.Set(&rulesToDelete, tsSvc, gotCfg)
			continue
		}
		wantsCfg := cfgs.GetConfig(tsSvc)
		if wantsCfg != nil && reflect.DeepEqual(*wantsCfg, gotCfg) {
			continue
		}
		mak.Set(&rulesToDelete, tsSvc, gotCfg)
	}
	return rulesToDelete
}

// ensureIngressRulesAdded takes a map of Tailscale Services and rules and ensures that the firewall rules are added.
func ensureIngressRulesAdded(cfgs map[string]ingressservices.Config, nfr linuxfw.NetfilterRunner) error {
	for serviceName, cfg := range cfgs {
		if cfg.IPv4Mapping != nil {
			if err := addDNATRuleForSvc(nfr, serviceName, cfg.IPv4Mapping.TailscaleServiceIP, cfg.IPv4Mapping.ClusterIP); err != nil {
				return fmt.Errorf("error adding ingress rule for %s: %w", serviceName, err)
			}
		}
		if cfg.IPv6Mapping != nil {
			if err := addDNATRuleForSvc(nfr, serviceName, cfg.IPv6Mapping.TailscaleServiceIP, cfg.IPv6Mapping.ClusterIP); err != nil {
				return fmt.Errorf("error adding ingress rule for %s: %w", serviceName, err)
			}
		}
	}
	return nil
}

func addDNATRuleForSvc(nfr linuxfw.NetfilterRunner, serviceName string, tsIP, clusterIP netip.Addr) error {
	log.Printf("adding DNAT rule for Tailscale Service %s with IP %s to Kubernetes Service IP %s", serviceName, tsIP, clusterIP)
	if err := nfr.EnsureDNATRuleForSvc(serviceName, tsIP, clusterIP); err != nil {
		return err
	}
	if err := nfr.ClampMSSToPMTU(tailscaleTunInterface, clusterIP); err != nil {
		return fmt.Errorf("error clamping MSS to PMTU: %w", err)
	}
	return nil
}

// ensureIngressRulesDeleted takes a map of Tailscale Services and rules and ensures that the firewall rules are deleted.
func ensureIngressRulesDeleted(cfgs map[string]ingressservices.Config, nfr linuxfw.NetfilterRunner) error {
	for serviceName, cfg := range cfgs {
		if cfg.IPv4Mapping != nil {
			if err := deleteDNATRuleForSvc(nfr, serviceName, cfg.IPv4Mapping.TailscaleServiceIP, cfg.IPv4Mapping.ClusterIP); err != nil {
				return fmt.Errorf("error deleting ingress rule for %s: %w", serviceName, err)
			}
		}
		if cfg.IPv6Mapping != nil {
			if err := deleteDNATRuleForSvc(nfr, serviceName, cfg.IPv6Mapping.TailscaleServiceIP, cfg.IPv6Mapping.ClusterIP); err != nil {
				return fmt.Errorf("error deleting ingress rule for %s: %w", serviceName, err)
			}
		}
	}
	return nil
}

func deleteDNATRuleForSvc(nfr linuxfw.NetfilterRunner, serviceName string, tsIP, clusterIP netip.Addr) error {
	log.Printf("deleting DNAT rule for Tailscale Service %s with IP %s to Kubernetes Service IP %s", serviceName, tsIP, clusterIP)
	return nfr.DeleteDNATRuleForSvc(serviceName, tsIP, clusterIP)
}

// isCurrentStatus returns true if the status of an ingress proxy as read from
// the proxy's state Secret is the status of the current proxy Pod.  We use
// Pod's IP addresses to determine that the status is for this Pod.
func (p *ingressProxy) isCurrentStatus(status *ingressservices.Status) bool {
	if status == nil {
		return true
	}
	return status.PodIPv4 == p.podIPv4 && status.PodIPv6 == p.podIPv6
}

type ingressProxyOpts struct {
	cfgPath     string
	nfr         linuxfw.NetfilterRunner // never nil
	kc          kubeclient.Client       // never nil
	stateSecret string
	podIPv4     string
	podIPv6     string
	// deferAdvertise, lc and tailscaledCfgPath control the deferred Tailscale
	// Service advertisement, see ingressProxy.reconcileAdvertisement.
	deferAdvertise    bool
	lc                prefsClient // never nil if deferAdvertise is set
	tailscaledCfgPath string      // never empty if deferAdvertise is set
	// drainTimeout, resetHold and conntrackPath control what happens to the
	// connections forwarded through this Pod at shutdown, see
	// ingressProxy.drain and ingressProxy.resetForwardedConnections.
	drainTimeout time.Duration
	resetHold    time.Duration
	// tcpResetMode turns on tailscaled's TCP reset mode for the reset step.
	tcpResetMode  func(context.Context) error
	conntrackPath string // defaults to /proc/net/nf_conntrack
	// statusFn reads tailscaled's status for the readiness endpoint.
	statusFn func(context.Context) (*ipnstate.Status, error)
	// peersFn reads tailscaled's status with peers for the drain.
	peersFn func(context.Context) (*ipnstate.Status, error)
}

// configure sets the ingress proxy's configuration. It is called once on start
// so we don't care about concurrent access to fields.
func (p *ingressProxy) configure(opts ingressProxyOpts) {
	p.cfgPath = opts.cfgPath
	p.nfr = opts.nfr
	p.kc = opts.kc
	p.stateSecret = opts.stateSecret
	p.podIPv4 = opts.podIPv4
	p.podIPv6 = opts.podIPv6
	p.deferAdvertise = opts.deferAdvertise
	p.lc = opts.lc
	p.tailscaledCfgPath = opts.tailscaledCfgPath
	p.drainTimeout = opts.drainTimeout
	p.drainPoll = time.Second
	p.resetHold = opts.resetHold
	p.tcpResetMode = opts.tcpResetMode
	p.statusFn = opts.statusFn
	p.peersFn = opts.peersFn
	p.orphanGrace = 10 * time.Second
	p.conntrackPath = cmp.Or(opts.conntrackPath, "/proc/net/nf_conntrack")
	if d, err := time.ParseDuration(testSleepDuration); err == nil && d > 0 {
		p.drainPoll = d
		p.orphanGrace = d
		if p.resetHold > 0 {
			p.resetHold = d
		}
	}
}

func ingressServicesStatusIsEqual(st, st1 *ingressservices.Configs) bool {
	if st == nil && st1 == nil {
		return true
	}
	if st == nil || st1 == nil {
		return false
	}
	return reflect.DeepEqual(*st, *st1)
}

// serveReadyz is the Pod's readiness endpoint (Inworld fork): 200 once the
// proxy serves every Service it is configured for, 503 with the reason
// otherwise. The operator points the ingress ProxyGroup readiness probe at
// it, so a Ready Pod is one tailnet clients can be sent to: a rollout
// (our rollout script, a StatefulSet) moves on only once the replacement serves.
// Whether a given client can already reach it is the client's to find out
// (tailscaled's VIP flow pinning pings a replica before spreading to it).
func (p *ingressProxy) serveReadyz(w http.ResponseWriter, r *http.Request) {
	if ok, why := p.ready(r.Context()); !ok {
		http.Error(w, why, http.StatusServiceUnavailable)
		return
	}
	io.WriteString(w, "ok")
}

// ready reports whether the proxy serves its Services: it is not shutting
// down, the DNAT rules for its configuration are installed, tailscaled is
// running, and control has made this node a host of every configured
// Service (the ServiceHost capability, which is also what lets the packet
// filter accept their traffic). With nothing configured it is ready once
// tailscaled runs.
func (p *ingressProxy) ready(ctx context.Context) (bool, string) {
	if p.shuttingDown.Load() {
		return false, "shutting down"
	}
	if !p.rulesReady.Load() {
		return false, "forwarding rules not installed yet"
	}
	if p.statusFn == nil {
		return false, "no tailscaled status"
	}
	st, err := p.statusFn(ctx)
	if err != nil {
		return false, fmt.Sprintf("reading tailscaled status: %v", err)
	}
	if st.BackendState != ipn.Running.String() {
		return false, "tailscaled is " + st.BackendState
	}
	cfgs := p.configured.Load()
	if cfgs == nil || len(*cfgs) == 0 {
		return true, ""
	}
	hosted := map[tailcfg.ServiceName]bool{}
	if st.Self != nil {
		if sms, err := tailcfg.UnmarshalNodeCapJSON[tailcfg.ServiceIPMappings](st.Self.CapMap, tailcfg.NodeAttrServiceHost); err == nil {
			for _, sm := range sms {
				for name := range sm {
					hosted[name] = true
				}
			}
		}
	}
	for name := range *cfgs {
		if !hosted[tailcfg.ServiceName(name)] {
			return false, fmt.Sprintf("control has not made this node a host of %s yet", name)
		}
	}
	return true, ""
}
