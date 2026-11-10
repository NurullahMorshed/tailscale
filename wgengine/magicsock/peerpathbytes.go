// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"sync/atomic"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

// pathKind indexes the kinds of path a packet can take: the values of [Path].
type pathKind uint8

const (
	pathKindDirectIPv4 pathKind = iota
	pathKindDirectIPv6
	pathKindDERP
	pathKindPeerRelayIPv4
	pathKindPeerRelayIPv6
	numPathKinds
)

var pathOfKind = [numPathKinds]Path{
	pathKindDirectIPv4:    PathDirectIPv4,
	pathKindDirectIPv6:    PathDirectIPv6,
	pathKindDERP:          PathDERP,
	pathKindPeerRelayIPv4: PathPeerRelayIPv4,
	pathKindPeerRelayIPv6: PathPeerRelayIPv6,
}

// udpPathKind returns the kind of path a UDP packet to or from addr takes,
// told apart the way [metrics]' counters are.
func udpPathKind(addr epAddr) pathKind {
	relayed := addr.vni.IsSet()
	switch {
	case addr.ap.Addr().Is4() && relayed:
		return pathKindPeerRelayIPv4
	case addr.ap.Addr().Is4():
		return pathKindDirectIPv4
	case relayed:
		return pathKindPeerRelayIPv6
	}
	return pathKindDirectIPv6
}

// pathByteCounters is one peer's share, in one direction, of [metrics]' byte
// counters (Inworld fork): the bytes exchanged with it over each kind of path,
// added to where those counters are. The counters say how much rides a relay;
// these say whose it is, which a status cannot tell from the path a peer is on
// when it is read. Only the counters have a packet received from an address
// that no peer is known by yet (the first on a new path).
//
// An endpoint keeps the two directions apart, each beside what its side
// already writes, so receiving and sending do not write the same cache line.
type pathByteCounters [numPathKinds]atomic.Int64

// pathBytesStatus returns a peer's counts for a status, leaving out paths that
// carried nothing; nil if none did.
func pathBytesStatus(rx, tx *pathByteCounters) map[string]ipnstate.PathBytes {
	var m map[string]ipnstate.PathBytes
	for kind := range numPathKinds {
		b := ipnstate.PathBytes{Rx: rx[kind].Load(), Tx: tx[kind].Load()}
		if b == (ipnstate.PathBytes{}) {
			continue
		}
		if m == nil {
			m = make(map[string]ipnstate.PathBytes)
		}
		m[string(pathOfKind[kind])] = b
	}
	return m
}

// countDERPSent adds n bytes to what was sent over DERP to the peer with the
// key k. The DERP writer calls it where it counts the node's own total, once
// the packet is written. It finds the peer the way a packet received over DERP
// does.
func (c *Conn) countDERPSent(k key.NodePublic, n int) {
	c.mu.Lock()
	ep, ok := c.peerMap.endpointForNodeKey(k)
	c.mu.Unlock()
	if ok {
		ep.pathTxBytes[pathKindDERP].Add(int64(n))
	}
}
