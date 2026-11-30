// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

// VIP flow pinning.
//
// A Tailscale Service VIP is advertised by several replicas, but the control
// plane maps it to exactly one of them in every client's netmap (the primary)
// and tells clients nothing about the others. When the primary changes, every
// client moves the VIP route at once: packets of open TCP flows go to the new
// primary, which has no state for them, and the old primary's return packets
// are dropped by WireGuard's per-peer source check. Open flows hang until
// something times them out, even though the old replica is alive and would
// keep forwarding them.
//
// With TS_VIP_FLOW_PIN set, outbound TCP flows to a VIP are pinned to the peer
// they started on for as long as that peer is online, and new flows are spread
// across every replica we can identify as serving the VIP. Return packets from
// a non-primary replica are accepted by adding the VIP to that peer's allowed
// source prefixes (see [LocalBackend.peerConfig]).
//
// Replicas are discovered from what a client can see: the owner of the VIP
// route, its sibling replicas (same hostname prefix before the trailing
// ordinal, same Hostinfo.App, same tags; the Kubernetes operator names
// ProxyGroup replicas <group>-<ordinal>), every peer that has owned the VIP
// since this process started, and the TS_VIP_PEERS override
// ("<vip-or-name>=<hostname>,<hostname>;..."). A candidate is only used while
// it is online.
//
// A replica that serves Services marks its Hostinfo.App with
// vipServiceSetAppMarker and a hash of the Services it both advertises and
// hosts according to control (updateVIPServiceSetLocked). A replica other than
// the owner takes new flows only while its hash equals the owner's, so a
// replica that is online but not yet forwarding (still starting, its rules
// not installed, or behind on a newly added Service) gets no new flows. A
// replica without the marker (a stock image) is never sent new flows unless it
// is the owner, so pinning against a stock group only keeps flows in place.
//
// A replica that is shutting down also marks its Hostinfo.App with
// vipDrainingAppSuffix (SetVIPDraining). Clients then send it no new flows but
// keep its existing ones and keep accepting its return packets, so it can
// drain. The Hostinfo.App of peers is the one replica-level signal control
// passes to clients: it strips the Service advertisement of non-primary peers.
//
// When a replica that flows are pinned to goes offline or restarts (its disco
// key changes), those flows are dead: the new process has no state for them,
// and the server keeps sending to the old one. A client that only receives
// sends nothing that could draw a reset, so it would hang until its own
// timeout. The table remembers each pinned flow's latest outbound ACK number
// and injects a TCP RST towards the local client for every flow pinned to a
// lost replica, so applications fail fast and retry.
//
// On the replica itself, TS_SERVICE_IP_STICKY keeps every Service IP this
// process has hosted in the packet filter's local set, so traffic pinned to it
// is still accepted after it stops advertising (see addStickyServiceIPsLocked).

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go4.org/netipx"
	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/net/flowtrack"
	"tailscale.com/net/packet"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/util/clientmetric"
)

var (
	vipFlowPinEnabled  = envknob.RegisterBool("TS_VIP_FLOW_PIN")
	vipFlowPeersEnv    = envknob.RegisterString("TS_VIP_PEERS")
	serviceIPStickyEnv = envknob.RegisterBool("TS_SERVICE_IP_STICKY")
)

// vipDrainingAppSuffix marks the Hostinfo.App of a Service host that is
// draining: clients stop sending it new flows (see SetVIPDraining).
const vipDrainingAppSuffix = "+draining"

// vipServiceSetAppMarker precedes the hash of the Services a replica serves in
// its Hostinfo.App: "<app>+svc.<hash>[+draining]".
const vipServiceSetAppMarker = "+svc."

const (
	// vipFlowIdleTTL is how long a pin outlives the last packet seen on
	// its flow. Once it is gone, the flow's next packet goes to the owner,
	// which does not know the connection and resets it, so the pin has to
	// outlive any idle period a client keeps a connection open through
	// (database and gRPC pools without TCP keepalive). The kernel keeps
	// such a connection in conntrack for days; a pin costs about 100 bytes.
	vipFlowIdleTTL = 24 * time.Hour
	// vipFlowTrimAge is the idle age above which pins are dropped early
	// once the table is nearly full, so that new flows can still be pinned.
	vipFlowTrimAge = 15 * time.Minute
	// vipFlowClosingTTL bounds a pin after a FIN was seen on its flow,
	// long enough for the closing handshake's final segments.
	vipFlowClosingTTL = 30 * time.Second
	// vipFlowMaxEntries bounds the table; above it new flows are routed
	// but not pinned until the sweeper makes room.
	vipFlowMaxEntries  = 65536
	vipFlowSweepPeriod = 30 * time.Second
	// A replica takes new flows only once a TSMP ping to it (carried over
	// WireGuard, like the flows) has been answered since it last became a
	// candidate or restarted. When a replica restarts, this client learns
	// its new disco key from the netmap before magicsock can reach it: in one
	// test the netmap update came 5s before magicsock took the key and 8s
	// before it had a path, and new connections spread to the replica in
	// that window timed out. A disco ping is not
	// enough: magicsock keeps the old disco key until it hears from the
	// peer, so a restarted replica that no flow reaches went unanswered for
	// over a minute. A TSMP ping makes magicsock contact the
	// replica, which is what updates the key and finds a path.
	vipReachMaxMisses   = 3
	vipReachPingTimeout = 3 * time.Second
	vipReachRetry       = 2 * time.Second
	// Once reached, every replica is pinged every vipReachInterval for as
	// long as it may hold flows. After vipReachMaxMisses unanswered pings in
	// a row (about 15s) it takes no new flows and the flows pinned to it are
	// reset, until it answers again. Control's own verdict is far slower or
	// never comes: a replica whose node went silent stayed Online for about
	// 100s, and one whose data path broke while its control connection held
	// stayed Online throughout.
	vipReachInterval = 5 * time.Second
)

// vipReachTimings are a table's probe timings, the constants above unless a
// test shortens them.
type vipReachTimings struct {
	pingTimeout, retry, interval time.Duration
}

var (
	metricVIPFlowPinned      = clientmetric.NewCounter("localbackend_vipflow_pinned")
	metricVIPFlowSpread      = clientmetric.NewCounter("localbackend_vipflow_spread_to_non_owner")
	metricVIPFlowEvictedRST  = clientmetric.NewCounter("localbackend_vipflow_evicted_rst")
	metricVIPFlowEvictedDead = clientmetric.NewCounter("localbackend_vipflow_evicted_peer_gone")
	metricVIPFlowEvictedIdle = clientmetric.NewCounter("localbackend_vipflow_evicted_idle")
	metricVIPFlowResetLost   = clientmetric.NewCounter("localbackend_vipflow_reset_replica_lost")
)

// vipFlowPin is one pinned flow.
type vipFlowPin struct {
	peer     key.NodePublic
	lastSeen atomic.Int64 // unix nanoseconds of the last outbound packet
	closing  atomic.Bool  // a FIN was seen; the pin expires on vipFlowClosingTTL
	// rstSeq is 1<<32 | the ACK number of the client's latest outbound ACK,
	// the sequence number a RST must carry for the client to accept it;
	// 0 until an ACK was seen.
	rstSeq atomic.Uint64
}

// noteAck records the ACK number of an outbound TCP packet of this flow.
func (pin *vipFlowPin) noteAck(p *packet.Parsed) {
	if p.TCPFlags&packet.TCPAck == 0 {
		return
	}
	if _, ack, ok := p.TCPSeqAck(); ok {
		pin.rstSeq.Store(1<<32 | uint64(ack))
	}
}

// vipCandidates is the set of peers that may receive a new flow for one VIP.
type vipCandidates struct {
	owner key.NodePublic   // the peer control currently maps the VIP to
	peers []key.NodePublic // replicas that take new flows: online, serving the owner's Services, not draining, sorted
}

// pick chooses the candidate for a new flow by hashing its tuple, among the
// replicas this client has confirmed it can reach (see reachable). The
// owner is held to that too: control fails a Service back to a replica as
// soon as it returns, before this client can reach it (in one test the
// replica was owner 9s before this client reached it, and a new flow sent
// to it in between was lost). With no candidate reached yet it falls back to the owner, as
// it does when no replica takes new flows (every one draining).
func (t *vipFlowTable) pick(c *vipCandidates, tuple flowtrack.Tuple) key.NodePublic {
	peers := make([]key.NodePublic, 0, len(c.peers))
	for _, k := range c.peers {
		if t.reachable(k) {
			peers = append(peers, k)
		}
	}
	if len(peers) == 0 {
		return c.owner
	}
	if len(peers) == 1 {
		return peers[0]
	}
	h := fnv.New32a()
	src := tuple.SrcAddr().As16()
	h.Write(src[:])
	var ports [4]byte
	ports[0], ports[1] = byte(tuple.SrcPort()>>8), byte(tuple.SrcPort())
	ports[2], ports[3] = byte(tuple.DstPort()>>8), byte(tuple.DstPort())
	h.Write(ports[:])
	return peers[int(h.Sum32()%uint32(len(peers)))]
}

// vipSnapshot is the immutable per-netmap view the packet path reads.
type vipSnapshot struct {
	byVIP    map[netip.Addr]*vipCandidates
	peerVIPs map[key.NodePublic][]netip.Prefix  // VIP prefixes each candidate must be allowed to source
	names    map[key.NodePublic]string          // hostnames, for logs and debugging
	disco    map[key.NodePublic]key.DiscoPublic // online candidates' disco keys; a change means a new process
}

// vipFlowTable holds the pins and the current snapshot.
type vipFlowTable struct {
	logf logger.Logf
	now  func() time.Time

	snap   atomic.Pointer[vipSnapshot]
	flows  sync.Map // flowtrack.Tuple -> *vipFlowPin
	nflows atomic.Int64

	mu         sync.Mutex
	seenOwners map[netip.Addr]map[key.NodePublic]bool
	static     map[string][]string // TS_VIP_PEERS: VIP address or name -> hostnames

	// inject delivers a packet to the local network stack as if it came from
	// the tailnet (tstun.Wrapper.InjectInboundCopy); nil disables resets.
	inject func([]byte) error

	// ping sends a TSMP ping to a peer address and reports whether it was
	// answered (LocalBackend.Ping); nil treats every replica as reachable.
	ping    func(ctx context.Context, ip netip.Addr) error
	timings vipReachTimings
	// reach is per replica (key.NodePublic) a *vipReach: whether this
	// client has reached it since it last became a candidate.
	reach sync.Map
}

// vipReach is one replica's reachability probe.
type vipReach struct {
	disco  key.DiscoPublic
	ok     atomic.Bool
	cancel context.CancelFunc
}

// reachable reports whether replica k answers: a ping to it has been
// answered since it last became a candidate or restarted, and it has not
// missed vipReachMaxMisses pings in a row since.
func (t *vipFlowTable) reachable(k key.NodePublic) bool {
	if t.ping == nil {
		return true
	}
	v, ok := t.reach.Load(k)
	return ok && v.(*vipReach).ok.Load()
}

// probeReach makes sure replica p is being probed, and starts a probe when it
// is new or restarted (its disco key changed).
func (t *vipFlowTable) probeReach(p tailcfg.NodeView) {
	if t.ping == nil || p.Addresses().Len() == 0 {
		return
	}
	k, disco := p.Key(), p.DiscoKey()
	if v, ok := t.reach.Load(k); ok {
		if v.(*vipReach).disco == disco {
			return
		}
		v.(*vipReach).cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &vipReach{disco: disco, cancel: cancel}
	t.reach.Store(k, r)
	ip, name, start := p.Addresses().At(0).Addr(), p.Hostinfo().Hostname(), t.now()
	go t.watchReach(ctx, r, k, ip, name, start, t.timings)
}

// watchReach pings replica k until ctx is done: every vipReachRetry until it
// first answers, then every vipReachInterval. It marks the replica
// unreachable after vipReachMaxMisses misses in a row, resetting the flows
// pinned to it, and reachable again on the next answer.
func (t *vipFlowTable) watchReach(ctx context.Context, r *vipReach, k key.NodePublic, ip netip.Addr, name string, start time.Time, tm vipReachTimings) {
	reached, misses := false, 0
	for ctx.Err() == nil {
		pctx, pcancel := context.WithTimeout(ctx, tm.pingTimeout)
		err := t.ping(pctx, ip)
		pcancel()
		if ctx.Err() != nil {
			return
		}
		wait := tm.retry
		switch {
		case err == nil:
			misses = 0
			if !r.ok.Swap(true) {
				if reached {
					t.logf("replica %s answers again; it takes new flows", name)
				} else {
					t.logf("replica %s reachable after %v; it takes new flows", name, t.now().Sub(start).Round(time.Millisecond))
				}
			}
			reached = true
			wait = tm.interval
		case reached:
			misses++
			if misses == vipReachMaxMisses && r.ok.Swap(false) {
				t.logf("replica %s missed %d pings in a row; it takes no new flows until it answers", name, misses)
				t.resetPinned(map[key.NodePublic]bool{k: true}, map[key.NodePublic]string{k: name})
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// forgetReach stops probing replicas that are no longer candidates.
func (t *vipFlowTable) forgetReach(keep map[key.NodePublic]bool) {
	t.reach.Range(func(k, v any) bool {
		if !keep[k.(key.NodePublic)] {
			v.(*vipReach).cancel()
			t.reach.Delete(k)
		}
		return true
	})
}

func newVIPFlowTable(logf logger.Logf, now func() time.Time) *vipFlowTable {
	t := &vipFlowTable{logf: logger.WithPrefix(logf, "vipflow: "), now: now}
	t.timings = vipReachTimings{pingTimeout: vipReachPingTimeout, retry: vipReachRetry, interval: vipReachInterval}
	t.static = parseVIPPeersEnv(vipFlowPeersEnv())
	if len(t.static) > 0 {
		t.logf("static candidates: %v", t.static)
	}
	return t
}

// parseVIPPeersEnv parses "<vip>=<host>,<host>;<vip>=<host>".
func parseVIPPeersEnv(s string) map[string][]string {
	out := map[string][]string{}
	for entry := range strings.SplitSeq(s, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		vip, hosts, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		vip = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(vip), "."))
		for h := range strings.SplitSeq(hosts, ",") {
			if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
				out[vip] = append(out[vip], h)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// lookup returns the peer an outbound packet to the VIP dst should go to, and
// whether dst is a VIP this table knows. It runs on the packet path.
func (t *vipFlowTable) lookup(dst netip.Addr, pkt []byte) (key.NodePublic, bool) {
	snap := t.snap.Load()
	if snap == nil {
		return key.NodePublic{}, false
	}
	c := snap.byVIP[dst]
	if c == nil {
		return key.NodePublic{}, false
	}
	var p packet.Parsed
	p.Decode(pkt)
	if p.IPProto != ipproto.TCP {
		return c.owner, true
	}
	tuple := tupleOf(p)
	now := t.now()
	isSyn := p.TCPFlags&packet.TCPSynAck == packet.TCPSyn
	v, ok := t.flows.Load(tuple)
	if ok && isSyn {
		// A new connection that reuses the tuple of an earlier one whose
		// pin has not expired yet (closing pins live on for
		// vipFlowClosingTTL): place it afresh. Following the old pin sent
		// it to a replica that had since stopped taking new flows, which
		// refused the SYN ("rejected due to acl").
		// A retransmitted SYN of the same connection is placed the same way
		// again by the hash.
		t.evict(tuple)
		ok = false
	}
	if ok {
		pin := v.(*vipFlowPin)
		if p.TCPFlags&packet.TCPRst != 0 {
			t.evict(tuple)
			metricVIPFlowEvictedRST.Add(1)
			return pin.peer, true
		}
		if _, live := snap.peerVIPs[pin.peer]; live {
			pin.lastSeen.Store(now.UnixNano())
			pin.noteAck(&p)
			if p.TCPFlags&packet.TCPFin != 0 {
				pin.closing.Store(true)
			}
			return pin.peer, true
		}
		// The pinned peer is gone or offline. The flow is dead either way;
		// let it fall through to a fresh choice so a retransmitted SYN
		// still lands somewhere useful.
		t.evict(tuple)
		metricVIPFlowEvictedDead.Add(1)
	}
	peer := c.owner
	if isSyn {
		peer = t.pick(c, tuple)
		if peer != c.owner {
			metricVIPFlowSpread.Add(1)
		}
	}
	if t.nflows.Load() < vipFlowMaxEntries {
		pin := &vipFlowPin{peer: peer}
		pin.lastSeen.Store(now.UnixNano())
		pin.noteAck(&p)
		// A first-seen packet that already carries FIN (a flow that
		// predates us, or one whose pin was just dropped) only needs
		// the closing handshake to finish.
		pin.closing.Store(p.TCPFlags&packet.TCPFin != 0)
		if _, loaded := t.flows.LoadOrStore(tuple, pin); !loaded {
			t.nflows.Add(1)
			metricVIPFlowPinned.Add(1)
		}
	}
	return peer, true
}

// resetPinned evicts every pin to a lost replica and, where the flow's
// latest ACK number is known, injects a TCP RST towards the local client.
func (t *vipFlowTable) resetPinned(lost map[key.NodePublic]bool, names map[key.NodePublic]string) {
	if len(lost) == 0 {
		return
	}
	reset, dropped := 0, 0
	t.flows.Range(func(k, v any) bool {
		pin := v.(*vipFlowPin)
		if !lost[pin.peer] {
			return true
		}
		tuple := k.(flowtrack.Tuple)
		t.evict(tuple)
		dropped++
		seq := pin.rstSeq.Load()
		if t.inject == nil || seq == 0 {
			return true
		}
		// From the VIP side back to the client, at the client's next expected byte.
		rst := packet.GenerateTCP(netip.AddrPortFrom(tuple.DstAddr(), tuple.DstPort()), netip.AddrPortFrom(tuple.SrcAddr(), tuple.SrcPort()), uint32(seq), 0, packet.TCPRst)
		if pkt := rst; pkt != nil {
			if err := t.inject(pkt); err != nil {
				t.logf("injecting a reset for %v: %v", tuple, err)
			} else {
				reset++
			}
		}
		return true
	})
	if dropped == 0 {
		return
	}
	metricVIPFlowEvictedDead.Add(int64(dropped))
	metricVIPFlowResetLost.Add(int64(reset))
	var who []string
	for k := range lost {
		who = append(who, cmp.Or(names[k], k.ShortString()))
	}
	slices.Sort(who)
	t.logf("replica(s) %v went away: dropped %d pinned flows, reset %d", who, dropped, reset)
}

func (t *vipFlowTable) evict(tuple flowtrack.Tuple) {
	if _, loaded := t.flows.LoadAndDelete(tuple); loaded {
		t.nflows.Add(-1)
	}
}

// extraAllowedIPs returns the VIP prefixes peer k must be allowed to source
// in addition to what control gave it.
func (t *vipFlowTable) extraAllowedIPs(k key.NodePublic) []netip.Prefix {
	snap := t.snap.Load()
	if snap == nil {
		return nil
	}
	return snap.peerVIPs[k]
}

// sweep evicts idle, closed and dead pins, and trims the table when it is
// over capacity. It returns the number of pins evicted.
func (t *vipFlowTable) sweep() (evicted int) {
	snap := t.snap.Load()
	now := t.now().UnixNano()
	over := t.nflows.Load() > vipFlowMaxEntries*9/10
	t.flows.Range(func(k, v any) bool {
		pin := v.(*vipFlowPin)
		age := time.Duration(now - pin.lastSeen.Load())
		drop := age > vipFlowIdleTTL ||
			(pin.closing.Load() && age > vipFlowClosingTTL) ||
			(over && age > vipFlowTrimAge)
		if !drop && snap != nil {
			if _, live := snap.peerVIPs[pin.peer]; !live {
				drop = true
			}
		}
		if drop {
			t.evict(k.(flowtrack.Tuple))
			evicted++
		}
		return true
	})
	if evicted > 0 {
		metricVIPFlowEvictedIdle.Add(int64(evicted))
	}
	return evicted
}

// run sweeps periodically until ctx is done.
func (t *vipFlowTable) run(done <-chan struct{}) {
	tick := time.NewTicker(vipFlowSweepPeriod)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			if n := t.sweep(); n > 0 {
				t.logf("evicted %d pins, %d remain", n, t.nflows.Load())
			}
		}
	}
}

// vipPeerSource is what rebuild needs from the netmap: the peers, and name
// lookups for the static override.
type vipPeerSource interface {
	Peers() []tailcfg.NodeView
	NodeByName(hostname string) (tailcfg.NodeID, bool)
	ExtraDNSByName(hostname string) (netip.Addr, bool)
}

// rebuild recomputes the snapshot from the current peers and returns the
// peers whose extra allowed prefixes changed, so the caller can sync them
// into the WireGuard device.
func (t *vipFlowTable) rebuild(src vipPeerSource) (changed []key.NodePublic) {
	peers := src.Peers()
	byID := make(map[tailcfg.NodeID]tailcfg.NodeView, len(peers))
	for _, p := range peers {
		byID[p.ID()] = p
	}
	online := func(p tailcfg.NodeView) bool {
		o := p.Online()
		return !o.Valid() || o.Get()
	}

	// Owners: every single tailscale address in a peer's AllowedIPs that is
	// not one of its own addresses is a VIP control mapped to that peer.
	owners := map[netip.Addr]tailcfg.NodeView{}
	for _, p := range peers {
		for _, pfx := range p.AllowedIPs().All() {
			if !pfx.IsSingleIP() || !tsaddr.IsTailscaleIP(pfx.Addr()) {
				continue
			}
			if slices.ContainsFunc(p.Addresses().AsSlice(), func(a netip.Prefix) bool { return a.Addr() == pfx.Addr() }) {
				continue
			}
			owners[pfx.Addr()] = p
		}
	}

	t.mu.Lock()
	if t.seenOwners == nil {
		t.seenOwners = map[netip.Addr]map[key.NodePublic]bool{}
	}
	for vip, p := range owners {
		if t.seenOwners[vip] == nil {
			t.seenOwners[vip] = map[key.NodePublic]bool{}
		}
		t.seenOwners[vip][p.Key()] = true
	}
	seen := make(map[netip.Addr]map[key.NodePublic]bool, len(t.seenOwners))
	for vip, m := range t.seenOwners {
		seen[vip] = m
	}
	static := t.static
	t.mu.Unlock()

	snap := &vipSnapshot{
		byVIP:    make(map[netip.Addr]*vipCandidates, len(owners)),
		peerVIPs: map[key.NodePublic][]netip.Prefix{},
		names:    map[key.NodePublic]string{},
		disco:    map[key.NodePublic]key.DiscoPublic{},
	}
	probing := map[key.NodePublic]bool{}
	for vip, owner := range owners {
		cands := map[key.NodePublic]tailcfg.NodeView{owner.Key(): owner}
		for _, p := range vipSiblings(owner, peers) {
			cands[p.Key()] = p
		}
		for k := range seen[vip] {
			for _, p := range peers {
				if p.Key() == k && online(p) {
					cands[k] = p
				}
			}
		}
		fromStatic := map[key.NodePublic]bool{}
		for _, name := range static[vip.String()] {
			if nid, ok := src.NodeByName(name); ok {
				if p, ok := byID[nid]; ok && online(p) {
					cands[p.Key()] = p
					fromStatic[p.Key()] = true
				}
			}
		}
		for name, hosts := range static {
			if ip, ok := src.ExtraDNSByName(name); !ok || ip != vip {
				continue
			}
			for _, h := range hosts {
				if nid, ok := src.NodeByName(h); ok {
					if p, ok := byID[nid]; ok && online(p) {
						cands[p.Key()] = p
						fromStatic[p.Key()] = true
					}
				}
			}
		}
		_, ownerSet, _ := vipAppMarkers(owner.Hostinfo().App())
		c := &vipCandidates{owner: owner.Key()}
		pfx := netip.PrefixFrom(vip, vip.BitLen())
		for k, p := range cands {
			// Every replica may source the VIP, so return packets of flows
			// pinned to a draining or not-yet-serving one are still
			// accepted. Only replicas that are not draining take new flows,
			// and besides the owner and the static override only those
			// that announce serving the same Services as the owner.
			snap.peerVIPs[k] = append(snap.peerVIPs[k], pfx)
			snap.names[k] = p.Hostinfo().Hostname()
			if online(p) {
				// Only an online replica can still hold the flows pinned
				// to it; one that drops out of here, even as the owner
				// control has not moved the VIP away from yet, is lost.
				snap.disco[k] = p.DiscoKey()
				// Every online replica is watched, a draining one too:
				// flows pinned to one whose node goes silent are reset
				// once it stops answering, long before control calls it
				// offline.
				t.probeReach(p)
				probing[k] = true
			}
			_, set, draining := vipAppMarkers(p.Hostinfo().App())
			if draining {
				continue
			}
			if k == owner.Key() || fromStatic[k] || (set != "" && set == ownerSet) {
				// The owner too: it may stop being one and stay a candidate.
				c.peers = append(c.peers, k)
			}
		}
		slices.SortFunc(c.peers, func(a, b key.NodePublic) int { return a.Compare(b) })
		snap.byVIP[vip] = c
	}
	for k := range snap.peerVIPs {
		slices.SortFunc(snap.peerVIPs[k], func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	}

	t.forgetReach(probing)
	old := t.snap.Swap(snap)
	var oldPeerVIPs map[key.NodePublic][]netip.Prefix
	if old != nil {
		oldPeerVIPs = old.peerVIPs
		// A replica that left the candidates (offline, removed) or came
		// back as a new process (new disco key) holds none of the flows
		// pinned to it any more.
		lost := map[key.NodePublic]bool{}
		for k, d := range old.disco {
			if nd, ok := snap.disco[k]; !ok || nd != d {
				lost[k] = true
			}
		}
		t.resetPinned(lost, old.names)
	}
	for k, pfxs := range snap.peerVIPs {
		if !slices.Equal(oldPeerVIPs[k], pfxs) {
			changed = append(changed, k)
		}
	}
	for k := range oldPeerVIPs {
		if _, ok := snap.peerVIPs[k]; !ok {
			changed = append(changed, k)
		}
	}
	for vip, c := range snap.byVIP {
		if old != nil {
			if oc := old.byVIP[vip]; oc != nil && oc.owner == c.owner && slices.Equal(oc.peers, c.peers) {
				continue
			}
		}
		names := make([]string, 0, len(c.peers))
		for _, k := range c.peers {
			names = append(names, snap.names[k])
		}
		t.logf("VIP %v: owner %s, candidates %v", vip, snap.names[c.owner], names)
	}
	return changed
}

// vipSiblings returns the online peers that look like replicas of owner:
// same hostname prefix before a trailing "-<ordinal>", same app and tags.
func vipSiblings(owner tailcfg.NodeView, peers []tailcfg.NodeView) (out []tailcfg.NodeView) {
	prefix, ok := vipReplicaPrefix(owner.Hostinfo().Hostname())
	if !ok {
		return nil
	}
	app := vipBaseApp(owner.Hostinfo().App())
	tags := owner.Tags().AsSlice()
	for _, p := range peers {
		if p.Key() == owner.Key() {
			continue
		}
		if o := p.Online(); o.Valid() && !o.Get() {
			continue
		}
		if pp, ok := vipReplicaPrefix(p.Hostinfo().Hostname()); !ok || pp != prefix {
			continue
		}
		if vipBaseApp(p.Hostinfo().App()) != app || !slices.Equal(p.Tags().AsSlice(), tags) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// vipReplicaPrefix strips a trailing "-<digits>" from a hostname.
func vipReplicaPrefix(hostname string) (string, bool) {
	i := strings.LastIndexByte(hostname, '-')
	if i <= 0 || i == len(hostname)-1 {
		return "", false
	}
	for _, c := range hostname[i+1:] {
		if c < '0' || c > '9' {
			return "", false
		}
	}
	return hostname[:i], true
}

// VIPFlowDebug is the localapi debug-vip-flows payload.
type VIPFlowDebug struct {
	Enabled bool
	VIPs    map[string]VIPFlowDebugVIP `json:",omitempty"`
	Flows   int64
	PerPeer map[string]int `json:",omitempty"`
}

type VIPFlowDebugVIP struct {
	Owner      string
	Candidates []string
}

// VIPFlowDebugState reports the pin table for debugging.
func (b *LocalBackend) VIPFlowDebugState() VIPFlowDebug {
	t := b.vipFlows
	if t == nil {
		return VIPFlowDebug{}
	}
	d := VIPFlowDebug{Enabled: true, Flows: t.nflows.Load(), VIPs: map[string]VIPFlowDebugVIP{}, PerPeer: map[string]int{}}
	snap := t.snap.Load()
	name := func(k key.NodePublic) string {
		if snap != nil {
			if n := snap.names[k]; n != "" {
				return n
			}
		}
		return k.ShortString()
	}
	if snap != nil {
		for vip, c := range snap.byVIP {
			v := VIPFlowDebugVIP{Owner: name(c.owner)}
			for _, k := range c.peers {
				v.Candidates = append(v.Candidates, name(k))
			}
			d.VIPs[vip.String()] = v
		}
	}
	t.flows.Range(func(_, v any) bool {
		d.PerPeer[name(v.(*vipFlowPin).peer)]++
		return true
	})
	return d
}

// vipFlowsNetmapChanged rebuilds the VIP snapshot after a netmap change and
// syncs the WireGuard device for peers whose allowed source prefixes
// changed. b.mu must be held.
func (b *LocalBackend) vipFlowsNetmapChanged() {
	t := b.vipFlows
	if t == nil {
		return
	}
	for _, k := range t.rebuild(b.currentNode()) {
		b.e.SyncDevicePeer(k)
	}
}

// tupleOf is the flow key for a parsed TCP packet.
func tupleOf(p packet.Parsed) flowtrack.Tuple {
	return flowtrack.MakeTuple(ipproto.TCP, p.Src, p.Dst)
}

// vipAppMarkers splits a Hostinfo.App into the app the host was started
// with, the hash of the Services it serves (empty without the marker), and
// whether it is draining.
func vipAppMarkers(app string) (base, serviceSet string, draining bool) {
	app, draining = strings.CutSuffix(app, vipDrainingAppSuffix)
	if i := strings.LastIndex(app, vipServiceSetAppMarker); i >= 0 {
		return app[:i], app[i+len(vipServiceSetAppMarker):], draining
	}
	return app, "", draining
}

// vipMarkedApp is the inverse of vipAppMarkers.
func vipMarkedApp(base, serviceSet string, draining bool) string {
	if serviceSet != "" {
		base += vipServiceSetAppMarker + serviceSet
	}
	if draining {
		base += vipDrainingAppSuffix
	}
	return base
}

// vipBaseApp strips the markers, so a replica still matches its siblings
// whatever it is serving and whether or not it is draining.
func vipBaseApp(app string) string {
	base, _, _ := vipAppMarkers(app)
	return base
}

// vipServiceSetOf hashes the names of the Services this node advertises. It
// is empty when there are none. An ingress proxy withholds its advertisement
// until its forwarding rules exist (containerboot's
// TS_INGRESS_DEFER_ADVERTISE), so a non-empty set means the node forwards
// those Services. It deliberately does not wait for control to make the node
// a host of them (the ServiceHost capability): the advertisement is set
// before the proxy first logs in, so the set rides in the Hostinfo of the
// first connection, which control does pass on to peers (see
// publishVIPMarkersLocked). Traffic that arrives in the second or so before
// the capability does is dropped by the packet filter and retried.
func vipServiceSetOf(advertised []string) string {
	if len(advertised) == 0 {
		return ""
	}
	names := slices.Clone(advertised)
	slices.Sort(names)
	names = slices.Compact(names)
	h := fnv.New32a()
	h.Write([]byte(strings.Join(names, ",")))
	return fmt.Sprintf("%08x", h.Sum32())
}

// updateVIPServiceSetLocked recomputes the Services this node serves after a
// prefs or netmap change and sends control a new Hostinfo when the set
// changed. While draining the last set is kept: the replica unadvertises as
// part of draining, and its siblings must still match the owner's set to take
// the new flows it no longer gets.
//
// b.mu must be held.
func (b *LocalBackend) updateVIPServiceSetLocked(prefs ipn.PrefsView) {
	var advertised []string
	if prefs.Valid() {
		advertised = prefs.AdvertiseServices().AsSlice()
	}
	set := vipServiceSetOf(advertised)
	if set == "" && b.vipDraining.Load() {
		return
	}
	if set == b.vipServiceSet {
		return
	}
	b.logf("VIP service set: %q -> %q", b.vipServiceSet, set)
	b.vipServiceSet = set
	b.publishVIPMarkersLocked()
}

// controlReconnecter is controlclient.Auto.ReconnectControl.
type controlReconnecter interface {
	ReconnectControl()
}

// publishVIPMarkersLocked sends control the Hostinfo carrying the current
// VIP markers (service set, draining) and makes control pass it on to peers.
// Control applies a Hostinfo-only update to this node but not to what peers
// see of it: a restarted ingress pod's service set
// stayed invisible to every peer for minutes, which left its group with no
// spread, and a draining standby kept receiving new flows; restarting the map
// stream did not help, dropping the control connection published it within
// seconds. So once the node is connected (it has a netmap) the control
// connection is dropped and re-established. Before that there is nothing to
// do: the first connection already carries the Hostinfo, which is why the
// service set is derived from the advertised Services alone and is in place
// before an ingress proxy first logs in.
//
// b.mu must be held.
func (b *LocalBackend) publishVIPMarkersLocked() {
	b.doSetHostinfoFilterServicesLocked()
	if b.currentNode().NetMap() == nil {
		return
	}
	if r, ok := b.cc.(controlReconnecter); ok {
		b.logf("VIP markers changed; reconnecting to control so peers see them")
		r.ReconnectControl()
	}
}

// SetVIPDraining marks (or unmarks) this node as a draining Tailscale Service
// host by suffixing its Hostinfo.App with vipDrainingAppSuffix and sending the
// new Hostinfo to control. Clients running VIP flow pinning stop sending it
// new flows and keep its existing ones. An ingress proxy calls it as it starts
// to shut down, before it unadvertises its Services.
func (b *LocalBackend) SetVIPDraining(draining bool) {
	if b.vipDraining.Swap(draining) == draining {
		return
	}
	b.logf("VIP draining: %v", draining)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.publishVIPMarkersLocked()
}

// addStickyServiceIPsLocked adds to localNetsB every Service IP this process
// has hosted, when TS_SERVICE_IP_STICKY is set. A Service host that stops
// advertising may lose the Service from its ServiceHost capability, which
// would make the packet filter drop the traffic still pinned to it while it
// drains. Keeping the IPs until the process exits keeps that traffic flowing;
// a Service whose forwarding rules are gone gets no further than the host.
//
// b.mu must be held.
func (b *LocalBackend) addStickyServiceIPsLocked(localNetsB *netipx.IPSetBuilder, selfNode tailcfg.NodeView) {
	if !serviceIPStickyEnv() || !selfNode.Valid() {
		return
	}
	serviceMap, err := tailcfg.UnmarshalNodeCapViewJSON[tailcfg.ServiceIPMappings](selfNode.CapMap(), nodecap.ServiceHost)
	if err != nil {
		return
	}
	for _, sm := range serviceMap {
		for _, addrs := range sm {
			for _, addr := range addrs {
				if b.stickyServiceIPs == nil {
					b.stickyServiceIPs = map[netip.Addr]bool{}
				}
				if !b.stickyServiceIPs[addr] {
					b.logf("Service IP %v sticky until exit (TS_SERVICE_IP_STICKY)", addr)
				}
				b.stickyServiceIPs[addr] = true
			}
		}
	}
	for addr := range b.stickyServiceIPs {
		localNetsB.Add(addr)
	}
}

// SetTCPResetMode turns the tun device's TCP reset mode on or off
// (tstun.Wrapper.SetTCPResetMode). A forwarding proxy turns it on as it shuts
// down so that clients which only receive learn of it at once.
func (b *LocalBackend) SetTCPResetMode(on bool) error {
	tunWrap, ok := b.sys.Tun.GetOK()
	if !ok {
		return errors.New("no tun device")
	}
	b.logf("TCP reset mode: %v", on)
	tunWrap.SetTCPResetMode(on)
	return nil
}
