// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"go4.org/netipx"
	"net/netip"
	"slices"
	"sync"
	"tailscale.com/control/controlclient"
	"tailscale.com/envknob"
	"tailscale.com/tailcfg/nodecap"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/util/eventbus/eventbustest"
)

func TestVIPReplicaPrefix(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"ts-ingress-example-0", "ts-ingress-example", true},
		{"ts-ingress-example-12", "ts-ingress-example", true},
		{"gateway", "", false},
		{"gateway-", "", false},
		{"gateway-a1", "", false},
		{"-0", "", false},
		{"", "", false},
	} {
		got, ok := vipReplicaPrefix(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("vipReplicaPrefix(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseVIPPeersEnv(t *testing.T) {
	got := parseVIPPeersEnv(" 100.100.0.1 = Ts-Ingress-0, ts-ingress-1 ; svc.tail.ts.net.=host-a;bad;=x")
	want := map[string][]string{
		"100.100.0.1":    {"ts-ingress-0", "ts-ingress-1"},
		"svc.tail.ts.net": {"host-a"},
		"":                  {"x"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if !slices.Equal(got[k], v) {
			t.Errorf("key %q: got %v, want %v", k, got[k], v)
		}
	}
	if parseVIPPeersEnv("") != nil {
		t.Error("empty env should parse to nil")
	}
}

// vipTestSource is a vipPeerSource over a static list of nodes.
type vipTestSource struct {
	peers []tailcfg.NodeView
	dns   map[string]netip.Addr
}

func (s *vipTestSource) Peers() []tailcfg.NodeView { return slices.Clone(s.peers) }
func (s *vipTestSource) NodeByName(hostname string) (tailcfg.NodeID, bool) {
	for _, p := range s.peers {
		if p.Hostinfo().Hostname() == hostname {
			return p.ID(), true
		}
	}
	return 0, false
}
func (s *vipTestSource) ExtraDNSByName(hostname string) (netip.Addr, bool) {
	ip, ok := s.dns[hostname]
	return ip, ok
}

type vipTestNode struct {
	id       tailcfg.NodeID
	key      key.NodePublic
	hostname string
	app      string
	tags     []string
	addr     netip.Addr
	vips     []netip.Addr // control-mapped VIPs (in AllowedIPs)
	offline  bool
	disco    key.DiscoPublic
}

func (n vipTestNode) view() tailcfg.NodeView {
	online := !n.offline
	node := &tailcfg.Node{
		ID:        n.id,
		Key:       n.key,
		Name:      n.hostname + ".example.ts.net.",
		Hostinfo:  (&tailcfg.Hostinfo{Hostname: n.hostname, App: n.app}).View(),
		Tags:      n.tags,
		Addresses: []netip.Prefix{netip.PrefixFrom(n.addr, 32)},
		Online:    &online,
		DiscoKey:  n.disco,
	}
	node.AllowedIPs = append(node.AllowedIPs, netip.PrefixFrom(n.addr, 32))
	for _, v := range n.vips {
		node.AllowedIPs = append(node.AllowedIPs, netip.PrefixFrom(v, 32))
	}
	return node.View()
}

var (
	vipTestVIP   = netip.MustParseAddr("100.100.0.1")
	vipTestOther = netip.MustParseAddr("100.107.232.254")
)

const vipTestServiceSet = "1234abcd"

func newVIPTestNodes() (replica0, replica1, replica2, other, client vipTestNode) {
	mk := func(id tailcfg.NodeID, host, app string, tags []string, addr string) vipTestNode {
		return vipTestNode{id: id, key: key.NewNode().Public(), hostname: host, app: app, tags: tags, addr: netip.MustParseAddr(addr)}
	}
	tags := []string{"tag:k8s-example"}
	// Replicas of one group serve the same Services, so they announce the same set.
	serving := vipMarkedApp("k8s-operator-proxygroup-ingress", vipTestServiceSet, false)
	replica0 = mk(1, "ts-ingress-example-0", serving, tags, "100.64.0.1")
	replica1 = mk(2, "ts-ingress-example-1", serving, tags, "100.64.0.2")
	replica2 = mk(3, "ts-ingress-example-2", serving, tags, "100.64.0.3")
	other = mk(4, "ts-ingress-other-0", vipMarkedApp("k8s-operator-proxygroup-ingress", "0badf00d", false), tags, "100.64.0.4")
	client = mk(5, "laptop-0", "", nil, "100.64.0.9")
	return
}

func TestVIPFlowRebuildCandidates(t *testing.T) {
	r0, r1, r2, other, client := newVIPTestNodes()
	r0.vips = []netip.Addr{vipTestVIP}
	r2.offline = true
	src := &vipTestSource{peers: []tailcfg.NodeView{r0.view(), r1.view(), r2.view(), other.view(), client.view()}}

	tbl := newVIPFlowTable(logger.Discard, time.Now)
	changed := tbl.rebuild(src)
	snap := tbl.snap.Load()
	c := snap.byVIP[vipTestVIP]
	if c == nil {
		t.Fatal("VIP not discovered")
	}
	if c.owner != r0.key {
		t.Errorf("owner = %v, want replica0", snap.names[c.owner])
	}
	wantPeers := []key.NodePublic{r0.key, r1.key}
	slices.SortFunc(wantPeers, func(a, b key.NodePublic) int { return a.Compare(b) })
	if !slices.Equal(c.peers, wantPeers) {
		t.Errorf("candidates = %v, want replica0+replica1 (offline replica2 and the -gpu group excluded)", c.peers)
	}
	vipPfx := netip.PrefixFrom(vipTestVIP, 32)
	for _, k := range wantPeers {
		if !slices.Contains(snap.peerVIPs[k], vipPfx) {
			t.Errorf("peer %v missing VIP in extra allowed IPs", snap.names[k])
		}
	}
	if _, ok := snap.peerVIPs[r2.key]; ok {
		t.Error("offline replica2 must not be allowed to source the VIP")
	}
	if len(changed) != 2 {
		t.Errorf("changed peers = %d, want 2", len(changed))
	}

	// Control fails the VIP over to replica1: replica0 stays a candidate
	// as a seen owner, and no peer's extra prefixes change.
	r0.vips, r1.vips = nil, []netip.Addr{vipTestVIP}
	src.peers = []tailcfg.NodeView{r0.view(), r1.view(), r2.view(), other.view(), client.view()}
	changed = tbl.rebuild(src)
	snap = tbl.snap.Load()
	c = snap.byVIP[vipTestVIP]
	if c.owner != r1.key || !slices.Equal(c.peers, wantPeers) {
		t.Errorf("after failover: owner %v candidates %v", snap.names[c.owner], c.peers)
	}
	if len(changed) != 0 {
		t.Errorf("after failover changed = %v, want none", changed)
	}

	// replica0 goes offline: it leaves the candidates and its extra prefix is withdrawn.
	r0.offline = true
	src.peers = []tailcfg.NodeView{r0.view(), r1.view(), r2.view(), other.view(), client.view()}
	changed = tbl.rebuild(src)
	snap = tbl.snap.Load()
	c = snap.byVIP[vipTestVIP]
	if !slices.Equal(c.peers, []key.NodePublic{r1.key}) {
		t.Errorf("after replica0 offline: candidates %v, want replica1 only", c.peers)
	}
	if !slices.Contains(changed, r0.key) {
		t.Errorf("replica0 should be reported changed, got %v", changed)
	}

	// The static override adds the -gpu group's pod by hostname, keyed by VIP or by DNS name.
	tbl2 := newVIPFlowTable(logger.Discard, time.Now)
	tbl2.static = map[string][]string{"svc.example.ts.net": {"ts-ingress-other-0"}}
	src.dns = map[string]netip.Addr{"svc.example.ts.net": vipTestVIP}
	tbl2.rebuild(src)
	if c := tbl2.snap.Load().byVIP[vipTestVIP]; !slices.Contains(c.peers, other.key) {
		t.Errorf("static override not applied: candidates %v", c.peers)
	}
}

// tcp4 builds a minimal IPv4+TCP packet; Decode does not verify checksums.
func tcp4(src, dst netip.Addr, sport, dport uint16, flags packet.TCPFlag) []byte {
	b := make([]byte, 40)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], 40)
	b[8] = 64
	b[9] = 6
	s, d := src.As4(), dst.As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[20:], sport)
	binary.BigEndian.PutUint16(b[22:], dport)
	b[32] = 5 << 4
	b[33] = byte(flags)
	return b
}

func TestVIPFlowLookupPinsAndSpreads(t *testing.T) {
	r0, r1, _, _, client := newVIPTestNodes()
	r0.vips = []netip.Addr{vipTestVIP}
	src := &vipTestSource{peers: []tailcfg.NodeView{r0.view(), r1.view(), client.view()}}
	now := time.Unix(1_700_000_000, 0)
	tbl := newVIPFlowTable(logger.Discard, func() time.Time { return now })
	tbl.rebuild(src)

	// Unknown destination: not a VIP this table knows.
	if _, ok := tbl.lookup(vipTestOther, tcp4(client.addr, vipTestOther, 40000, 80, packet.TCPSyn)); ok {
		t.Fatal("unknown VIP should not be claimed")
	}

	// New SYNs spread across both replicas.
	seen := map[key.NodePublic]int{}
	for port := uint16(40000); port < 40064; port++ {
		k, ok := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPSyn))
		if !ok {
			t.Fatalf("port %d: VIP not claimed", port)
		}
		seen[k]++
	}
	if seen[r0.key] == 0 || seen[r1.key] == 0 || len(seen) != 2 {
		t.Fatalf("spread = %v, want both replicas", seen)
	}
	if n := tbl.nflows.Load(); n != 64 {
		t.Fatalf("pins = %d, want 64", n)
	}

	// Spreading is deterministic for a tuple.
	a, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, 40000, 80, packet.TCPAck))
	b, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, 40000, 80, packet.TCPAck))
	if a != b {
		t.Fatal("same tuple resolved to different peers")
	}

	// Find a flow pinned to replica1 (the non-owner), then fail the VIP over
	// to replica1 and back: the pins must not move.
	var pinnedTo1 uint16
	for port := uint16(40000); port < 40064; port++ {
		if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPAck)); k == r1.key {
			pinnedTo1 = port
			break
		}
	}
	var pinnedTo0 uint16
	for port := uint16(40000); port < 40064; port++ {
		if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPAck)); k == r0.key {
			pinnedTo0 = port
			break
		}
	}
	r0.vips, r1.vips = nil, []netip.Addr{vipTestVIP}
	src.peers = []tailcfg.NodeView{r0.view(), r1.view(), client.view()}
	tbl.rebuild(src)
	if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, pinnedTo0, 80, packet.TCPAck)); k != r0.key {
		t.Error("flow pinned to replica0 moved after failover")
	}
	if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, pinnedTo1, 80, packet.TCPAck)); k != r1.key {
		t.Error("flow pinned to replica1 moved after failover")
	}

	// A non-SYN packet of an unknown flow goes to the current owner and is pinned there.
	if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, 50000, 80, packet.TCPAck)); k != r1.key {
		t.Error("unknown mid-flow packet should go to the current owner")
	}

	// RST evicts the pin and is still delivered to the pinned peer.
	before := tbl.nflows.Load()
	if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, pinnedTo0, 80, packet.TCPRst|packet.TCPAck)); k != r0.key {
		t.Error("RST not delivered to the pinned peer")
	}
	if tbl.nflows.Load() != before-1 {
		t.Error("RST did not evict the pin")
	}

	// The pinned peer goes offline: the flow falls back to the owner and the
	// pin is dropped.
	r0.offline = true
	src.peers = []tailcfg.NodeView{r0.view(), r1.view(), client.view()}
	tbl.rebuild(src)
	k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, pinnedTo0, 80, packet.TCPAck))
	if k != r1.key {
		t.Errorf("flow to an offline peer should fall back to the owner, got %v", k)
	}

	// Sweep: idle pins expire, a closing pin expires sooner. Pick a flow
	// still pinned to the live replica, other than pinnedTo1.
	var fin uint16
	for port := uint16(40000); port < 40064; port++ {
		if port == pinnedTo1 {
			continue
		}
		if v, ok := tbl.flows.Load(flowTupleFor(client.addr, port)); ok && v.(*vipFlowPin).peer == r1.key {
			fin = port
			break
		}
	}
	tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, fin, 80, packet.TCPFin|packet.TCPAck))
	now = now.Add(vipFlowClosingTTL + time.Second)
	tbl.sweep()
	if _, ok := tbl.flows.Load(flowTupleFor(client.addr, fin)); ok {
		t.Error("closing pin survived its TTL")
	}
	if _, ok := tbl.flows.Load(flowTupleFor(client.addr, pinnedTo1)); !ok {
		t.Error("active pin evicted before its idle TTL")
	}
	now = now.Add(vipFlowIdleTTL + time.Second)
	tbl.sweep()
	if n := tbl.nflows.Load(); n != 0 {
		t.Errorf("pins after idle TTL = %d, want 0", n)
	}
}

func flowTupleFor(src netip.Addr, sport uint16) any {
	var p packet.Parsed
	p.Decode(tcp4(src, vipTestVIP, sport, 80, packet.TCPAck))
	return tupleOf(p)
}

func TestVIPFlowDrainingReplicaTakesNoNewFlows(t *testing.T) {
	r0, r1, _, _, client := newVIPTestNodes()
	r0.vips = []netip.Addr{vipTestVIP}
	src := &vipTestSource{peers: []tailcfg.NodeView{r0.view(), r1.view(), client.view()}}
	now := time.Unix(1_700_000_000, 0)
	tbl := newVIPFlowTable(logger.Discard, func() time.Time { return now })
	tbl.rebuild(src)

	// Pin some flows to replica1 while it is serving.
	var pinnedTo1 []uint16
	for port := uint16(40000); port < 40064; port++ {
		if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPSyn)); k == r1.key {
			pinnedTo1 = append(pinnedTo1, port)
		}
	}
	if len(pinnedTo1) == 0 {
		t.Fatal("no flow spread to replica1")
	}

	// replica1 starts draining: its App carries the marker.
	r1.app += vipDrainingAppSuffix
	src.peers = []tailcfg.NodeView{r0.view(), r1.view(), client.view()}
	tbl.rebuild(src)
	snap := tbl.snap.Load()
	if c := snap.byVIP[vipTestVIP]; !slices.Equal(c.peers, []key.NodePublic{r0.key}) {
		t.Errorf("new-flow candidates while replica1 drains = %v, want replica0 only", c.peers)
	}
	if !slices.Contains(snap.peerVIPs[r1.key], netip.PrefixFrom(vipTestVIP, 32)) {
		t.Error("a draining replica must stay allowed to source the VIP, or its pinned flows' return packets are dropped")
	}
	for port := uint16(50000); port < 50064; port++ {
		if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPSyn)); k != r0.key {
			t.Fatalf("new flow went to the draining replica (port %d)", port)
		}
	}
	for _, port := range pinnedTo1 {
		if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPAck)); k != r1.key {
			t.Fatalf("flow pinned to the draining replica moved (port %d)", port)
		}
	}

	// The draining replica also drains when it is the owner: new flows go to
	// the other replica, and only fall back to the owner when nothing else is left.
	r0.vips, r1.vips = nil, []netip.Addr{vipTestVIP}
	src.peers = []tailcfg.NodeView{r0.view(), r1.view(), client.view()}
	tbl.rebuild(src)
	if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, 60000, 80, packet.TCPSyn)); k != r0.key {
		t.Errorf("new flow while the draining replica is owner went to %v, want replica0", k)
	}
	r0.offline = true
	src.peers = []tailcfg.NodeView{r0.view(), r1.view(), client.view()}
	tbl.rebuild(src)
	if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, 60001, 80, packet.TCPSyn)); k != r1.key {
		t.Errorf("with no other replica, a new flow should fall back to the draining owner, got %v", k)
	}
}

func TestStickyServiceIPs(t *testing.T) {
	selfWith := func(ips ...string) tailcfg.NodeView {
		m := tailcfg.ServiceIPMappings{}
		for _, ip := range ips {
			m["svc:a"] = append(m["svc:a"], netip.MustParseAddr(ip))
		}
		j, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return (&tailcfg.Node{CapMap: tailcfg.NodeCapMap{nodecap.ServiceHost: []tailcfg.RawMessage{tailcfg.RawMessage(j)}}}).View()
	}
	local := func(b *LocalBackend, self tailcfg.NodeView) *netipx.IPSet {
		var sb netipx.IPSetBuilder
		b.addStickyServiceIPsLocked(&sb, self)
		s, _ := sb.IPSet()
		return s
	}
	vip := netip.MustParseAddr("100.100.0.1")

	b := &LocalBackend{logf: t.Logf}
	if local(b, selfWith("100.100.0.1")).Contains(vip) {
		t.Fatal("without TS_SERVICE_IP_STICKY nothing is added")
	}

	envknob.SetenvForTest(t, "TS_SERVICE_IP_STICKY", "1")
	b = &LocalBackend{logf: t.Logf}
	if !local(b, selfWith("100.100.0.1")).Contains(vip) {
		t.Fatal("a hosted Service IP should be local")
	}
	// Control drops the Service from this node (it stopped advertising):
	// the IP stays local until the process exits.
	if !local(b, selfWith()).Contains(vip) {
		t.Fatal("a Service IP hosted earlier must stay local after the node stops hosting it")
	}
}

func TestVIPAppMarkers(t *testing.T) {
	for _, tc := range []struct {
		app      string
		base     string
		set      string
		draining bool
	}{
		{"k8s-operator-proxygroup-ingress", "k8s-operator-proxygroup-ingress", "", false},
		{"k8s-operator-proxygroup-ingress+draining", "k8s-operator-proxygroup-ingress", "", true},
		{"k8s-operator-proxygroup-ingress+svc.1234abcd", "k8s-operator-proxygroup-ingress", "1234abcd", false},
		{"k8s-operator-proxygroup-ingress+svc.1234abcd+draining", "k8s-operator-proxygroup-ingress", "1234abcd", true},
		{"", "", "", false},
	} {
		base, set, draining := vipAppMarkers(tc.app)
		if base != tc.base || set != tc.set || draining != tc.draining {
			t.Errorf("vipAppMarkers(%q) = %q, %q, %v; want %q, %q, %v", tc.app, base, set, draining, tc.base, tc.set, tc.draining)
		}
		if got := vipMarkedApp(base, set, draining); got != tc.app {
			t.Errorf("vipMarkedApp round trip of %q = %q", tc.app, got)
		}
	}
}

func TestVIPServiceSetOf(t *testing.T) {
	if got := vipServiceSetOf(nil); got != "" {
		t.Errorf("not advertising: got %q, want empty", got)
	}
	ab := vipServiceSetOf([]string{"svc:b", "svc:a"})
	if ab == "" || ab != vipServiceSetOf([]string{"svc:a", "svc:b"}) {
		t.Errorf("set must not depend on order: %q", ab)
	}
	if a := vipServiceSetOf([]string{"svc:a"}); a == "" || a == ab {
		t.Errorf("a replica advertising fewer Services must announce a different set: %q vs %q", a, ab)
	}
}

func TestVIPFlowNewFlowsOnlyToServingReplicas(t *testing.T) {
	r0, r1, _, _, client := newVIPTestNodes()
	r0.vips = []netip.Addr{vipTestVIP}
	base := vipBaseApp(r0.app)
	src := &vipTestSource{}
	tbl := newVIPFlowTable(logger.Discard, time.Now)
	candidates := func() []key.NodePublic {
		src.peers = []tailcfg.NodeView{r0.view(), r1.view(), client.view()}
		tbl.rebuild(src)
		snap := tbl.snap.Load()
		if !slices.Contains(snap.peerVIPs[r1.key], netip.PrefixFrom(vipTestVIP, 32)) {
			t.Error("replica1 must stay allowed to source the VIP, or flows pinned to it break")
		}
		return snap.byVIP[vipTestVIP].peers
	}
	both := []key.NodePublic{r0.key, r1.key}
	slices.SortFunc(both, func(a, b key.NodePublic) int { return a.Compare(b) })

	// replica1 is online but not serving yet (starting, rules not installed).
	r1.app = base
	if got := candidates(); !slices.Equal(got, []key.NodePublic{r0.key}) {
		t.Errorf("replica1 without the marker: candidates %v, want the owner only", got)
	}
	for port := uint16(40000); port < 40064; port++ {
		if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPSyn)); k != r0.key {
			t.Fatalf("new flow went to a replica that is not serving yet (port %d)", port)
		}
	}

	// replica1 serves a different set (behind on a newly added Service).
	r1.app = vipMarkedApp(base, "0badf00d", false)
	if got := candidates(); !slices.Equal(got, []key.NodePublic{r0.key}) {
		t.Errorf("replica1 serving another set: candidates %v, want the owner only", got)
	}

	// replica1 serves what the owner serves.
	r1.app = vipMarkedApp(base, vipTestServiceSet, false)
	if got := candidates(); !slices.Equal(got, both) {
		t.Errorf("replica1 serving the owner's set: candidates %v, want both", got)
	}

	// A stock owner announces nothing: no flows are spread to its siblings.
	r0.app = base
	if got := candidates(); !slices.Equal(got, []key.NodePublic{r0.key}) {
		t.Errorf("owner without the marker: candidates %v, want the owner only", got)
	}

	// A draining owner keeps its set, so its serving sibling takes the new flows.
	r0.app = vipMarkedApp(base, vipTestServiceSet, true)
	if got := candidates(); !slices.Equal(got, []key.NodePublic{r1.key}) {
		t.Errorf("owner draining: candidates %v, want replica1", got)
	}
}

// reconnectingControl records ReconnectControl calls on top of the mock client.
type reconnectingControl struct {
	*mockControl
	reconnects int
}

func (c *reconnectingControl) ReconnectControl() { c.reconnects++ }

// newMarkerTestBackend is a LocalBackend with just enough to publish VIP
// markers: a control client and a node backend, with or without a netmap.
func newMarkerTestBackend(t *testing.T, connected bool) (*LocalBackend, *reconnectingControl) {
	cc := &reconnectingControl{mockControl: newClient(t, controlclient.Options{Logf: t.Logf})}
	b := &LocalBackend{logf: t.Logf, cc: cc, hostinfo: &tailcfg.Hostinfo{App: "k8s-operator-proxygroup-ingress"}}
	nb := newNodeBackend(t.Context(), t.Logf, eventbustest.NewBus(t))
	nb.ready()
	if connected {
		nb.SetNetMap(&netmap.NetworkMap{})
	}
	b.currentNodeAtomic.Store(nb)
	return b, cc
}

func TestUpdateVIPServiceSetKeptWhileDraining(t *testing.T) {
	advertising := (&ipn.Prefs{AdvertiseServices: []string{"svc:a"}}).View()
	unadvertised := (&ipn.Prefs{}).View()
	b, _ := newMarkerTestBackend(t, true)

	b.mu.Lock()
	b.updateVIPServiceSetLocked(advertising)
	set := b.vipServiceSet
	b.mu.Unlock()
	if set == "" {
		t.Fatal("an advertised Service should produce a set")
	}
	b.SetVIPDraining(true)
	b.mu.Lock()
	b.updateVIPServiceSetLocked(unadvertised)
	b.mu.Unlock()
	if b.vipServiceSet != set {
		t.Errorf("draining replica dropped its set: %q, want %q", b.vipServiceSet, set)
	}
	b.SetVIPDraining(false)
	b.mu.Lock()
	b.updateVIPServiceSetLocked(unadvertised)
	b.mu.Unlock()
	if b.vipServiceSet != "" {
		t.Errorf("unadvertised replica that is not draining kept its set %q", b.vipServiceSet)
	}
}

func TestVIPMarkersReconnectOnceConnected(t *testing.T) {
	advertising := (&ipn.Prefs{AdvertiseServices: []string{"svc:a"}}).View()

	// Before the first netmap (an ingress proxy advertising ahead of its
	// first login) the set only goes into the Hostinfo: the first
	// connection carries it.
	b, cc := newMarkerTestBackend(t, false)
	b.mu.Lock()
	b.updateVIPServiceSetLocked(advertising)
	b.mu.Unlock()
	if cc.reconnects != 0 {
		t.Errorf("reconnected %d times before the node was connected", cc.reconnects)
	}
	if _, set, _ := vipAppMarkers(cc.hi.App); set == "" || set != b.vipServiceSet {
		t.Errorf("Hostinfo sent with App %q, want the service set %q", cc.hi.App, b.vipServiceSet)
	}

	// Once connected, a change reconnects so control publishes it.
	b, cc = newMarkerTestBackend(t, true)
	b.mu.Lock()
	b.updateVIPServiceSetLocked(advertising)
	b.updateVIPServiceSetLocked(advertising) // unchanged: nothing more
	b.mu.Unlock()
	if cc.reconnects != 1 {
		t.Fatalf("a new service set reconnected %d times, want 1", cc.reconnects)
	}
	b.SetVIPDraining(true)
	if cc.reconnects != 2 {
		t.Errorf("draining reconnected %d times in total, want 2", cc.reconnects)
	}
	if _, _, draining := vipAppMarkers(cc.hi.App); !draining {
		t.Errorf("Hostinfo sent while draining has App %q, want the draining marker", cc.hi.App)
	}
}

// tcp4Ack is tcp4 with an acknowledgment number.
func tcp4Ack(src, dst netip.Addr, sport, dport uint16, flags packet.TCPFlag, ack uint32) []byte {
	b := tcp4(src, dst, sport, dport, flags)
	binary.BigEndian.PutUint32(b[28:], ack)
	return b
}

func TestVIPFlowResetsFlowsOfLostReplica(t *testing.T) {
	r0, r1, _, _, client := newVIPTestNodes()
	r0.vips = []netip.Addr{vipTestVIP}
	r0.disco, r1.disco = key.NewDisco().Public(), key.NewDisco().Public()
	src := &vipTestSource{peers: []tailcfg.NodeView{r0.view(), r1.view(), client.view()}}
	tbl := newVIPFlowTable(logger.Discard, time.Now)
	var injected [][]byte
	tbl.inject = func(b []byte) error { injected = append(injected, b); return nil }
	tbl.rebuild(src)

	// Open flows and let the client acknowledge some data on each.
	on := map[key.NodePublic][]uint16{}
	for port := uint16(40000); port < 40032; port++ {
		k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPSyn))
		tbl.lookup(vipTestVIP, tcp4Ack(client.addr, vipTestVIP, port, 80, packet.TCPAck, uint32(port)*1000))
		on[k] = append(on[k], port)
	}
	if len(on[r0.key]) == 0 || len(on[r1.key]) == 0 {
		t.Fatalf("flows not spread: %v", on)
	}

	// Nothing changed: no resets.
	tbl.rebuild(src)
	if len(injected) != 0 {
		t.Fatalf("an unchanged netmap injected %d resets", len(injected))
	}

	// replica1 restarts: same node key, new disco key.
	r1.disco = key.NewDisco().Public()
	src.peers = []tailcfg.NodeView{r0.view(), r1.view(), client.view()}
	tbl.rebuild(src)
	if len(injected) != len(on[r1.key]) {
		t.Fatalf("injected %d resets, want one per flow on the restarted replica (%d)", len(injected), len(on[r1.key]))
	}
	seen := map[uint16]bool{}
	for _, b := range injected {
		var r packet.Parsed
		r.Decode(b)
		port := r.Dst.Port()
		seen[port] = true
		if got := binary.BigEndian.Uint32(b[24:28]); got != uint32(port)*1000 {
			t.Errorf("port %d: reset seq %d, want the flow's last ACK %d", port, got, uint32(port)*1000)
		}
	}
	for _, port := range on[r1.key] {
		if !seen[port] {
			t.Errorf("flow on port %d (restarted replica) not reset", port)
		}
		if _, ok := tbl.flows.Load(flowTupleFor(client.addr, port)); ok {
			t.Errorf("flow on port %d still pinned to the restarted replica", port)
		}
	}
	for _, port := range on[r0.key] {
		if seen[port] {
			t.Errorf("flow on port %d (healthy replica) was reset", port)
		}
	}

	// replica0 goes offline: its flows are reset too.
	injected = nil
	r0.offline = true
	src.peers = []tailcfg.NodeView{r0.view(), r1.view(), client.view()}
	tbl.rebuild(src)
	if len(injected) != len(on[r0.key]) {
		t.Errorf("offline replica: injected %d resets, want %d", len(injected), len(on[r0.key]))
	}
}

func TestVIPFlowSpreadsOnlyToReachedReplicas(t *testing.T) {
	r0, r1, _, _, client := newVIPTestNodes()
	r0.vips = []netip.Addr{vipTestVIP}
	r0.disco, r1.disco = key.NewDisco().Public(), key.NewDisco().Public()
	src := &vipTestSource{peers: []tailcfg.NodeView{r0.view(), r1.view(), client.view()}}
	tbl := newVIPFlowTable(logger.Discard, time.Now)

	defer tbl.forgetReach(nil)

	// replica1 answers pings only once answer[it] is set.
	var mu sync.Mutex
	answer := map[netip.Addr]bool{r0.addr: true}
	pings := map[netip.Addr]int{}
	tbl.ping = func(ctx context.Context, ip netip.Addr) error {
		mu.Lock()
		defer mu.Unlock()
		pings[ip]++
		if answer[ip] {
			return nil
		}
		return errors.New("no pong")
	}
	setAnswer := func(ip netip.Addr, v bool) {
		mu.Lock()
		defer mu.Unlock()
		answer[ip] = v
	}
	spreadTo := func(base uint16) map[key.NodePublic]int {
		seen := map[key.NodePublic]int{}
		for port := base; port < base+64; port++ {
			k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPSyn))
			seen[k]++
		}
		return seen
	}
	waitReachable := func(k key.NodePublic) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !tbl.reachable(k); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("replica never became reachable")
			}
		}
	}

	tbl.rebuild(src)
	// Not answering yet: every new flow stays on the owner.
	if got := spreadTo(40000); got[r1.key] != 0 || got[r0.key] != 64 {
		t.Fatalf("before replica1 answers: %v, want every new flow on the owner", got)
	}
	// Once it answers, new flows spread to it.
	setAnswer(r1.addr, true)
	waitReachable(r1.key)
	if got := spreadTo(41000); got[r1.key] == 0 || got[r0.key] == 0 {
		t.Fatalf("after replica1 answers: %v, want both replicas", got)
	}
	// An unchanged rebuild keeps it reachable without probing again.
	mu.Lock()
	before := pings[r1.addr]
	mu.Unlock()
	tbl.rebuild(src)
	mu.Lock()
	after := pings[r1.addr]
	mu.Unlock()
	if !tbl.reachable(r1.key) || after != before {
		t.Errorf("unchanged rebuild: reachable %v, pings %d -> %d; want reachable and no new ping", tbl.reachable(r1.key), before, after)
	}

	// replica1 restarts (new disco key) and does not answer yet: no new
	// flows until it does.
	setAnswer(r1.addr, false)
	r1.disco = key.NewDisco().Public()
	src.peers = []tailcfg.NodeView{r0.view(), r1.view(), client.view()}
	tbl.rebuild(src)
	if got := spreadTo(42000); got[r1.key] != 0 {
		t.Fatalf("restarted replica1 not reached yet: %v, want no new flows on it", got)
	}
	setAnswer(r1.addr, true)
	waitReachable(r1.key)
	if got := spreadTo(43000); got[r1.key] == 0 {
		t.Fatalf("restarted replica1 reached: %v, want it taking flows", got)
	}

	// The owner is held to reachability too: control fails the VIP over to
	// a restarted replica this client has not reached, and new flows keep
	// going to the replica it has reached.
	setAnswer(r1.addr, false)
	r1.disco = key.NewDisco().Public()
	r0.vips, r1.vips = nil, []netip.Addr{vipTestVIP}
	src.peers = []tailcfg.NodeView{r0.view(), r1.view(), client.view()}
	tbl.rebuild(src)
	if got := spreadTo(44000); got[r1.key] != 0 || got[r0.key] != 64 {
		t.Fatalf("owner not reached yet: %v, want every new flow on the reached replica0", got)
	}
	// With no candidate reached at all, the owner is the fallback.
	setAnswer(r0.addr, false)
	r0.disco = key.NewDisco().Public()
	src.peers = []tailcfg.NodeView{r0.view(), r1.view(), client.view()}
	tbl.rebuild(src)
	if got := spreadTo(45000); got[r1.key] != 64 {
		t.Fatalf("nothing reached: %v, want every new flow on the owner", got)
	}
	setAnswer(r0.addr, true)
	waitReachable(r0.key)

	// A replica that leaves the candidates (offline, and control has moved
	// the VIP back) is no longer probed.
	r0.vips, r1.vips = []netip.Addr{vipTestVIP}, nil
	r1.offline = true
	src.peers = []tailcfg.NodeView{r0.view(), r1.view(), client.view()}
	tbl.rebuild(src)
	if _, ok := tbl.reach.Load(r1.key); ok {
		t.Error("an offline replica is still being probed")
	}
}

// A replica that stops answering pings, while control still calls it online
// (its node went silent, or only its data path broke), takes no new flows,
// and the flows pinned to it are reset; once it answers again it takes new
// flows again.
func TestVIPFlowReplicaThatStopsAnswering(t *testing.T) {
	r0, r1, _, _, client := newVIPTestNodes()
	r0.vips = []netip.Addr{vipTestVIP}
	r0.disco, r1.disco = key.NewDisco().Public(), key.NewDisco().Public()
	src := &vipTestSource{peers: []tailcfg.NodeView{r0.view(), r1.view(), client.view()}}
	tbl := newVIPFlowTable(logger.Discard, time.Now)
	tbl.timings = vipReachTimings{pingTimeout: 50 * time.Millisecond, retry: 5 * time.Millisecond, interval: 5 * time.Millisecond}
	var mu sync.Mutex
	answer := map[netip.Addr]bool{r0.addr: true, r1.addr: true}
	var injected [][]byte
	tbl.ping = func(ctx context.Context, ip netip.Addr) error {
		mu.Lock()
		defer mu.Unlock()
		if answer[ip] {
			return nil
		}
		return errors.New("no pong")
	}
	tbl.inject = func(b []byte) error {
		mu.Lock()
		defer mu.Unlock()
		injected = append(injected, b)
		return nil
	}
	setAnswer := func(ip netip.Addr, v bool) {
		mu.Lock()
		defer mu.Unlock()
		answer[ip] = v
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting until %s", what)
			}
		}
	}
	defer tbl.forgetReach(nil)

	tbl.rebuild(src)
	waitFor("both replicas are reached", func() bool { return tbl.reachable(r0.key) && tbl.reachable(r1.key) })
	on := map[key.NodePublic][]uint16{}
	for port := uint16(40000); port < 40032; port++ {
		k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPSyn))
		tbl.lookup(vipTestVIP, tcp4Ack(client.addr, vipTestVIP, port, 80, packet.TCPAck, uint32(port)*1000))
		on[k] = append(on[k], port)
	}
	if len(on[r1.key]) == 0 {
		t.Fatalf("no flow on replica1: %v", on)
	}

	// replica1 goes silent; the netmap does not change.
	setAnswer(r1.addr, false)
	waitFor("replica1 is unreachable", func() bool { return !tbl.reachable(r1.key) })
	waitFor("its flows are reset", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(injected) == len(on[r1.key])
	})
	for _, port := range on[r1.key] {
		if _, ok := tbl.flows.Load(flowTupleFor(client.addr, port)); ok {
			t.Errorf("flow on port %d still pinned to the silent replica", port)
		}
	}
	for _, port := range on[r0.key] {
		if _, ok := tbl.flows.Load(flowTupleFor(client.addr, port)); !ok {
			t.Errorf("flow on port %d (healthy replica) lost its pin", port)
		}
	}
	for port := uint16(41000); port < 41064; port++ {
		if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPSyn)); k != r0.key {
			t.Fatalf("new flow on port %d went to the silent replica", port)
		}
	}

	// It answers again: new flows spread to it once more.
	setAnswer(r1.addr, true)
	waitFor("replica1 answers again", func() bool { return tbl.reachable(r1.key) })
	seen := map[key.NodePublic]int{}
	for port := uint16(42000); port < 42064; port++ {
		k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPSyn))
		seen[k]++
	}
	if seen[r1.key] == 0 {
		t.Errorf("after replica1 answers again: %v, want new flows on it", seen)
	}
}

// A flow idle for longer than the old 15-minute limit keeps its pin, so its
// next packet still goes to its replica rather than to the owner.
func TestVIPFlowLongIdleFlowKeepsItsPin(t *testing.T) {
	r0, r1, _, _, client := newVIPTestNodes()
	r0.vips = []netip.Addr{vipTestVIP}
	src := &vipTestSource{peers: []tailcfg.NodeView{r0.view(), r1.view(), client.view()}}
	now := time.Now()
	tbl := newVIPFlowTable(logger.Discard, func() time.Time { return now })
	tbl.rebuild(src)
	var port uint16
	for port = 40000; ; port++ {
		if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPSyn)); k == r1.key {
			break
		}
	}
	now = now.Add(2 * time.Hour)
	tbl.sweep()
	if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPAck)); k != r1.key {
		t.Errorf("after 2h idle the flow went to %v, want its replica", k)
	}
	now = now.Add(vipFlowIdleTTL + time.Second)
	tbl.sweep()
	if _, ok := tbl.flows.Load(flowTupleFor(client.addr, port)); ok {
		t.Error("a pin idle past vipFlowIdleTTL was kept")
	}
}

func TestVIPFlowNewConnectionIgnoresStalePin(t *testing.T) {
	r0, r1, _, _, client := newVIPTestNodes()
	r0.vips = []netip.Addr{vipTestVIP}
	src := &vipTestSource{peers: []tailcfg.NodeView{r0.view(), r1.view(), client.view()}}
	tbl := newVIPFlowTable(logger.Discard, time.Now)
	tbl.rebuild(src)

	// A connection pinned to replica1 closes; its pin lingers.
	var port uint16
	for port = 40000; port < 40064; port++ {
		if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPSyn)); k == r1.key {
			break
		}
	}
	tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPFin|packet.TCPAck))

	// replica1 starts draining. Its pinned flows keep going to it...
	r1.app = vipMarkedApp(vipBaseApp(r1.app), vipTestServiceSet, true)
	src.peers = []tailcfg.NodeView{r0.view(), r1.view(), client.view()}
	tbl.rebuild(src)
	if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPAck)); k != r1.key {
		t.Fatal("a packet of the pinned flow left the draining replica")
	}
	// ...but a new connection reusing the same tuple is placed afresh.
	if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPSyn)); k != r0.key {
		t.Errorf("a new connection on a reused tuple followed the stale pin to the draining replica")
	}
	if k, _ := tbl.lookup(vipTestVIP, tcp4(client.addr, vipTestVIP, port, 80, packet.TCPAck)); k != r0.key {
		t.Errorf("the new connection's next packet left the replica it was placed on")
	}
}
