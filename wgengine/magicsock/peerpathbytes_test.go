// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"encoding/binary"
	"expvar"
	"fmt"
	"net/netip"
	"testing"
	"time"

	wgconn "github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/packet"
	"tailscale.com/tstest"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
)

// udpPaths is one address per kind of UDP path.
func udpPaths() map[Path]epAddr {
	relayed := func(addr string) epAddr {
		a := epAddr{ap: netip.MustParseAddrPort(addr)}
		a.vni.Set(7)
		return a
	}
	return map[Path]epAddr{
		PathDirectIPv4:    {ap: netip.MustParseAddrPort("127.0.0.1:7777")},
		PathDirectIPv6:    {ap: netip.MustParseAddrPort("[::1]:7777")},
		PathPeerRelayIPv4: relayed("127.0.0.1:7777"),
		PathPeerRelayIPv6: relayed("[::1]:7777"),
	}
}

func TestUDPPathKind(t *testing.T) {
	for want, addr := range udpPaths() {
		if got := pathOfKind[udpPathKind(addr)]; got != want {
			t.Errorf("udpPathKind(%v) = %q, want %q", addr, got, want)
		}
	}
	// As the node's own counters have it: not IPv4.
	mapped := epAddr{ap: netip.MustParseAddrPort("[::ffff:10.0.0.9]:41641")}
	if got := pathOfKind[udpPathKind(mapped)]; got != PathDirectIPv6 {
		t.Errorf("udpPathKind(%v) = %q, want %q", mapped, got, PathDirectIPv6)
	}
}

func TestPathBytesStatusLeavesOutUnusedPaths(t *testing.T) {
	var rx, tx pathByteCounters
	if got := pathBytesStatus(&rx, &tx); got != nil {
		t.Errorf("no bytes counted: status = %v, want nil", got)
	}
	rx[pathKindPeerRelayIPv4].Add(10)
	tx[pathKindDERP].Add(3)
	wantPathBytes(t, pathBytesStatus(&rx, &tx), map[string]ipnstate.PathBytes{
		"peer_relay_ipv4": {Rx: 10},
		"derp":            {Tx: 3},
	})
}

func wantPathBytes(t *testing.T, got, want map[string]ipnstate.PathBytes) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("path bytes = %v, want %v", got, want)
		return
	}
	for path, w := range want {
		if got[path] != w {
			t.Errorf("path bytes = %v, want %v", got, want)
			return
		}
	}
}

// status returns what the endpoint reports in a peer status.
func (de *endpoint) pathBytesForTest() map[string]ipnstate.PathBytes {
	return pathBytesStatus(&de.pathRxBytes, &de.pathTxBytes)
}

func TestReceiveIPCountsThePeersBytesByPath(t *testing.T) {
	naked := make([]byte, device.MessageInitiationSize)
	binary.LittleEndian.PutUint32(naked, device.MessageInitiationType)

	for path, src := range udpPaths() {
		t.Run(string(path), func(t *testing.T) {
			b := naked
			if src.vni.IsSet() {
				b = make([]byte, packet.GeneveFixedHeaderLength+len(naked))
				gh := packet.GeneveHeader{Protocol: packet.GeneveProtocolWireGuard, VNI: src.vni}
				if err := gh.Encode(b); err != nil {
					t.Fatal(err)
				}
				copy(b[packet.GeneveFixedHeaderLength:], naked)
			}
			c := &Conn{
				logf:       t.Logf,
				privateKey: key.NewNode(),
				netChecker: &netcheck.Client{},
				peerMap:    newPeerMap(),
			}
			c.havePrivateKey.Store(true)
			ep := &endpoint{c: c, nodeID: 1, publicKey: key.NewNode().Public()}
			ep.updateDiscoKey(key.NewDisco().Public())
			c.peerMap.upsertEndpoint(ep, key.DiscoPublic{}, false)
			c.peerMap.setNodeKeyForEpAddr(src, ep.publicKey)

			slab := append([]byte(nil), b...)
			rp := wgconn.ReceivedPacket{Size: len(b)}
			if _, ok := c.receiveIP(rp.Bytes(slab), src.ap, &epAddrEndpointCache{}, &rp); !ok {
				t.Fatal("receiveIP did not pass the packet on")
			}
			wantPathBytes(t, ep.pathBytesForTest(), map[string]ipnstate.PathBytes{string(path): {Rx: int64(len(b))}})
		})
	}
}

// The node's own counter for the path must move by as much as the peer's: the
// two tell the path apart separately.
func TestSendCountsThePeersBytesByPath(t *testing.T) {
	const offset, size = 16, 100
	for path, dst := range udpPaths() {
		t.Run(string(path), func(t *testing.T) {
			c, _ := newTestConnAndRegistry(t)
			ep := &endpoint{
				c:                  c,
				nodeID:             1,
				publicKey:          key.NewNode().Public(),
				heartbeatDisabled:  true,
				bestAddr:           addrQuality{epAddr: dst},
				trustBestAddrUntil: mono.Now().Add(time.Hour),
			}
			ep.updateDiscoKey(key.NewDisco().Public())
			own := map[Path]*expvar.Int{
				PathDirectIPv4:    &c.metrics.outboundBytesIPv4Total,
				PathDirectIPv6:    &c.metrics.outboundBytesIPv6Total,
				PathPeerRelayIPv4: &c.metrics.outboundBytesPeerRelayIPv4Total,
				PathPeerRelayIPv6: &c.metrics.outboundBytesPeerRelayIPv6Total,
			}[path]
			before := own.Value()

			// Whether the packet leaves does not matter here: the node counts
			// what it tried to send.
			ep.send([][]byte{make([]byte, offset+size)}, offset)

			wantPathBytes(t, ep.pathBytesForTest(), map[string]ipnstate.PathBytes{string(path): {Tx: size}})
			if got := own.Value() - before; got != size {
				t.Errorf("the node's own %s counter moved by %d, want %d", path, got, size)
			}
		})
	}
}

// pathByteCounts is the bytes one node counted on the paths the two-device
// tests use, either for its only peer or in its own metrics.
type pathByteCounts struct {
	directRx, directTx, derpRx, derpTx int64
}

func (c pathByteCounts) minus(o pathByteCounts) pathByteCounts {
	return pathByteCounts{c.directRx - o.directRx, c.directTx - o.directTx, c.derpRx - o.derpRx, c.derpTx - o.derpTx}
}

func onlyPeerPathBytes(t *testing.T, ms *magicStack) pathByteCounts {
	t.Helper()
	st := ms.Status()
	if len(st.Peer) != 1 {
		t.Fatalf("%d peers in the status, want 1", len(st.Peer))
	}
	for _, ps := range st.Peer {
		direct, derp := ps.PathBytes[string(PathDirectIPv4)], ps.PathBytes[string(PathDERP)]
		return pathByteCounts{direct.Rx, direct.Tx, derp.Rx, derp.Tx}
	}
	panic("unreachable")
}

func metricPathBytes(ms *magicStack) pathByteCounts {
	m := ms.conn.metrics
	return pathByteCounts{
		m.inboundBytesIPv4Total.Value(), m.outboundBytesIPv4Total.Value(),
		m.inboundBytesDERPTotal.Value(), m.outboundBytesDERPTotal.Value(),
	}
}

// metricsAheadOfPeer returns how far the node's own per-path counters are
// ahead of its only peer's, read while nothing moves: the two are not read at
// one instant, so it reads until two readings agree.
func metricsAheadOfPeer(t *testing.T, ms *magicStack) pathByteCounts {
	t.Helper()
	read := func() pathByteCounts { return metricPathBytes(ms).minus(onlyPeerPathBytes(t, ms)) }
	ahead := read()
	if err := tstest.WaitFor(5*time.Second, func() error {
		again := read()
		if again != ahead {
			ahead = again
			return fmt.Errorf("the node's counters and the peer's are still moving apart: %+v", ahead)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return ahead
}

// assertPeerPathBytesFollowMetrics checks that, on a node with one peer, what
// the status says the peer moved on each path while traffic ran is what the
// node's own per-path metrics moved by. traffic must move bytes both ways on
// the direct path and over DERP.
func assertPeerPathBytesFollowMetrics(t *testing.T, ms *magicStack, traffic func()) {
	t.Helper()
	ahead, peerBefore := metricsAheadOfPeer(t, ms), onlyPeerPathBytes(t, ms)
	traffic()
	// A packet handed to DERP is counted once it is written, so let the
	// counters settle.
	if err := tstest.WaitFor(5*time.Second, func() error {
		moved := onlyPeerPathBytes(t, ms).minus(peerBefore)
		if moved.directRx == 0 || moved.directTx == 0 || moved.derpRx == 0 || moved.derpTx == 0 {
			return fmt.Errorf("the peer moved %+v: want bytes both ways on the direct path and over DERP", moved)
		}
		if now := metricPathBytes(ms).minus(onlyPeerPathBytes(t, ms)); now != ahead {
			return fmt.Errorf("the node's metrics moved %+v more than the peer's bytes", now.minus(ahead))
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
}
