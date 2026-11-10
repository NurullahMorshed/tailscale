// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package peermetric counts the bytes a node exchanges with each of its peers,
// split by the path in use (direct, peer relay or DERP), and writes them as
// Prometheus metrics (Inworld fork).
//
// tailscaled's own metrics split bytes by path but not by peer, so they say
// how much rides a relay and not who. Its status has the other half: the
// cumulative bytes of each peer and the path this node sends to that peer on.
// A Collector reads one status after another and adds what each peer moved in
// between to the path it was on.
//
// The split is by reading, not by packet: bytes in both directions are counted
// against the path this node sent on when the interval began. Over an interval
// in which a path changes, the sums per path therefore differ from tailscaled's
// own per-path counters, which count each packet.
package peermetric

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

const (
	inboundMetric  = "tailscale_peer_inbound_bytes_total"
	outboundMetric = "tailscale_peer_outbound_bytes_total"

	// userDevices is the peer label shared by every untagged node: people's
	// own devices, which come and go and whose names are theirs. A node name
	// cannot hold a space, so the label never collides with one.
	userDevices = "user devices"

	// The path label values are those of tailscaled's own
	// tailscaled_{in,out}bound_bytes_total (magicsock.Path), so one selector
	// fits both.
	pathDERP      = "derp"
	pathDirect    = "direct"
	pathPeerRelay = "peer_relay"

	statusTimeout = 5 * time.Second

	// seriesIdle is how long a series outlives the last peer that was on it:
	// long enough for every scraper to read its final value.
	seriesIdle = time.Hour
)

// series is the label set of one counter.
type series struct {
	peer string
	path string
	via  string // the relay server's address, or the DERP region; empty when direct
}

type byteCounts struct{ in, out int64 }

// peerState is what the last status said about one peer.
type peerState struct {
	seen byteCounts // tailscaled's cumulative counters
	on   series     // where the bytes that follow are counted
}

type seriesTotal struct {
	byteCounts
	used time.Time // when a peer was last on the series
}

// Collector turns successive tailscaled statuses into per-peer byte counters.
// The zero value is ready to use.
type Collector struct {
	// reading is held by Writer from before it reads a status until it has
	// observed it.
	reading sync.Mutex

	mu     sync.Mutex
	peers  map[key.NodePublic]peerState
	totals map[series]seriesTotal
}

// Observe adds the bytes each peer moved since the previous call. They go to
// the path the peer was on at that previous call. Statuses must be observed in
// the order they were read.
//
// Every series is written at zero before it carries a value: Prometheus only
// counts an increase on a series it has already scraped, so one born with a
// value would lose it. A path a peer moves to gets its series at zero right
// away. A peer's first bytes on a series that does not exist yet create it at
// zero and are counted at the next call.
//
// What a peer moved before the first call is not counted.
func (c *Collector) Observe(st *ipnstate.Status) {
	c.observeAt(st, time.Now())
}

func (c *Collector) observeAt(st *ipnstate.Status, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.peers == nil {
		c.peers = make(map[key.NodePublic]peerState)
		c.totals = make(map[series]seriesTotal)
	}
	for k, ps := range st.Peer {
		seen := byteCounts{in: ps.RxBytes, out: ps.TxBytes}
		if prev, ok := c.peers[k]; ok {
			if moved := (byteCounts{in: since(prev.seen.in, seen.in), out: since(prev.seen.out, seen.out)}); moved != (byteCounts{}) {
				total, scraped := c.totals[prev.on]
				if !scraped {
					// Leave the peer as it was seen, so the next call
					// counts these bytes too.
					c.totals[prev.on] = seriesTotal{used: now}
					continue
				}
				total.in += moved.in
				total.out += moved.out
				total.used = now
				c.totals[prev.on] = total
			}
		}
		on := seriesOf(ps)
		if total, ok := c.totals[on]; ok {
			total.used = now
			c.totals[on] = total
		} else if seen != (byteCounts{}) {
			c.totals[on] = seriesTotal{used: now}
		}
		c.peers[k] = peerState{seen: seen, on: on}
	}
	for k := range c.peers {
		if _, ok := st.Peer[k]; !ok {
			delete(c.peers, k)
		}
	}
	// Nodes with one-off names and relay servers with one-off addresses come
	// and go for as long as tailscaled runs.
	for s, total := range c.totals {
		if now.Sub(total.used) > seriesIdle {
			delete(c.totals, s)
		}
	}
}

// since returns how far a cumulative counter moved from prev to now. A counter
// that went backwards started again from zero (tailscaled restarted).
func since(prev, now int64) int64 {
	if now < prev {
		return now
	}
	return now - prev
}

// seriesOf returns the series a peer's bytes are counted in while this node
// sends to it the way it does now. The order of the checks is the one
// tailscaled uses to fill the three fields (magicsock's populatePeerStatus): a
// relay or direct address when it sends over UDP, else the peer's DERP region.
func seriesOf(ps *ipnstate.PeerStatus) series {
	s := series{peer: peerName(ps)}
	switch {
	case ps.PeerRelay != "":
		// "ip:port:vni:N". The session number is left out: it changes with
		// every session, the server does not.
		s.via, _, _ = strings.Cut(ps.PeerRelay, ":vni:")
		s.path = pathPeerRelay + family(s.via)
	case ps.CurAddr != "":
		s.path = pathDirect + family(ps.CurAddr)
	default:
		s.path = pathDERP
		s.via = ps.Relay
	}
	return s
}

// family returns the path label suffix for an "ip:port", told apart the way
// magicsock's own path counters are: an IPv4-mapped IPv6 address is IPv6.
func family(addrPort string) string {
	ap, err := netip.ParseAddrPort(addrPort)
	if err != nil {
		return ""
	}
	if ap.Addr().Is4() {
		return "_ipv4"
	}
	return "_ipv6"
}

func peerName(ps *ipnstate.PeerStatus) string {
	if ps.Tags == nil || ps.Tags.Len() == 0 {
		return userDevices
	}
	if name, _, _ := strings.Cut(ps.DNSName, "."); name != "" {
		return name
	}
	return ps.HostName
}

// WritePrometheus writes the counters in the Prometheus text format, and
// nothing while there are none.
func (c *Collector) WritePrometheus(w io.Writer) {
	c.mu.Lock()
	all := make([]series, 0, len(c.totals))
	for s := range c.totals {
		all = append(all, s)
	}
	slices.SortFunc(all, func(a, b series) int {
		return strings.Compare(a.peer+"\x00"+a.path+"\x00"+a.via, b.peer+"\x00"+b.path+"\x00"+b.via)
	})
	totals := make([]byteCounts, len(all))
	for i, s := range all {
		totals[i] = c.totals[s].byteCounts
	}
	c.mu.Unlock()

	if len(all) == 0 {
		return
	}
	write := func(name, help string, value func(byteCounts) int64) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", name, help, name)
		for i, s := range all {
			fmt.Fprintf(w, "%s{peer=\"%s\",path=\"%s\",via=\"%s\"} %d\n",
				name, labelValue.Replace(s.peer), labelValue.Replace(s.path), labelValue.Replace(s.via), value(totals[i]))
		}
	}
	write(inboundMetric, "Bytes received from each peer, by the path this node sent to it on.", func(b byteCounts) int64 { return b.in })
	write(outboundMetric, "Bytes sent to each peer, by the path this node sent to it on.", func(b byteCounts) int64 { return b.out })
}

// labelValue escapes a label value for the Prometheus text format.
var labelValue = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// Writer returns a func that reads a status, observes it and writes the
// counters: an extra for kube/metrics.RegisterMetricsHandlers, so every scrape
// is one observation. When the status cannot be read it still writes the
// counters it has, so the series do not disappear.
func (c *Collector) Writer(status func(context.Context) (*ipnstate.Status, error), logf logger.Logf) func(io.Writer) {
	return func(w io.Writer) {
		c.read(status, logf)
		c.WritePrometheus(w)
	}
}

// read observes one fresh status. Two scrapes at once take turns: a status
// observed after a newer one would look like a tailscaled restart and count
// each peer's whole history again.
func (c *Collector) read(status func(context.Context) (*ipnstate.Status, error), logf logger.Logf) {
	c.reading.Lock()
	defer c.reading.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), statusTimeout)
	defer cancel()
	st, err := status(ctx)
	if err != nil {
		logf("peermetric: reading tailscaled status: %v", err)
		return
	}
	c.Observe(st)
}
