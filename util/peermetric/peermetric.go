// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package peermetric writes the bytes a node exchanges with each of its peers,
// split by the path they took (direct, peer relay or DERP), as Prometheus
// metrics (Inworld fork).
//
// tailscaled's own metrics split bytes by path but not by peer, so they say
// how much rides a relay and not who. This fork's tailscaled also counts them
// per peer and puts the counts in its status (ipnstate.PeerStatus.PathBytes).
// A Collector reads one status after another and adds up what each peer moved
// in between.
//
// A status from a tailscaled that does not count per path gives no series. The
// path a peer is on when the status is read does not say which path its bytes
// took: an idle peer has no confirmed address and reads as DERP, whatever it
// used a moment ago.
package peermetric

import (
	"cmp"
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
	pathPeerRelay = "peer_relay"

	statusTimeout = 5 * time.Second

	// zeroHold is how long a new series is written at zero before it carries
	// a value: long enough for every scraper to read the zero, on any scrape
	// interval up to Prometheus's default of a minute.
	zeroHold = time.Minute

	// seriesIdle is how long a series outlives its last byte: long enough for
	// every scraper to read its final value.
	seriesIdle = time.Hour
)

// series is the label set of one counter.
type series struct {
	peer string
	path string
	via  string // the relay server's address, or the peer's DERP region; empty when direct
}

type byteCounts struct{ in, out int64 }

// pathState is what has been counted of one peer's bytes on one path.
type pathState struct {
	counted byteCounts // tailscaled's cumulative counters, up to where they are in a series
	via     string
}

type seriesTotal struct {
	byteCounts
	born    time.Time
	changed time.Time
}

// Collector turns successive tailscaled statuses into per-peer byte counters.
// The zero value is ready to use.
type Collector struct {
	// reading is held by Writer from before it reads a status until it has
	// observed it.
	reading sync.Mutex

	mu     sync.Mutex
	peers  map[key.NodePublic]map[string]pathState // by path
	totals map[series]seriesTotal
}

// Observe adds the bytes each peer moved on each path since the previous call.
// Statuses must be observed in the order they were read.
//
// A series is written at zero before it carries a value: Prometheus only
// counts an increase on a series it has already scraped, so one born with a
// value would lose it. The first bytes on a series create it at zero, and are
// counted once it has been there for zeroHold.
//
// What the peers moved before the first call is not counted. A peer that
// appears later is counted from zero: tailscaled starts a peer's counters when
// the peer joins, or rejoins, its netmap.
func (c *Collector) Observe(st *ipnstate.Status) {
	c.observeAt(st, time.Now())
}

func (c *Collector) observeAt(st *ipnstate.Status, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	first := c.peers == nil
	if first {
		c.peers = make(map[key.NodePublic]map[string]pathState)
		c.totals = make(map[series]seriesTotal)
	}
	for k, ps := range st.Peer {
		prev := c.peers[k]
		var cur map[string]pathState
		if len(ps.PathBytes) > 0 {
			cur = make(map[string]pathState, len(ps.PathBytes))
		}
		for path, b := range ps.PathBytes {
			was := prev[path]
			s := series{peer: peerName(ps), path: path, via: viaOf(ps, path, was.via)}
			seen := byteCounts{in: b.Rx, out: b.Tx}
			cur[path] = pathState{counted: seen, via: s.via}
			if first {
				continue
			}
			moved := byteCounts{in: since(was.counted.in, seen.in), out: since(was.counted.out, seen.out)}
			if moved == (byteCounts{}) {
				continue
			}
			total, ok := c.totals[s]
			if !ok {
				total = seriesTotal{born: now, changed: now}
				c.totals[s] = total
			}
			if now.Sub(total.born) < zeroHold {
				// Leave these bytes uncounted, so a later call counts them.
				cur[path] = pathState{counted: byteCounts{in: seen.in - moved.in, out: seen.out - moved.out}, via: s.via}
				continue
			}
			total.in += moved.in
			total.out += moved.out
			total.changed = now
			c.totals[s] = total
		}
		c.peers[k] = cur
	}
	for k := range c.peers {
		if _, ok := st.Peer[k]; !ok {
			delete(c.peers, k)
		}
	}
	// Nodes with one-off names and relay servers with one-off addresses come
	// and go for as long as tailscaled runs.
	for s, total := range c.totals {
		if now.Sub(total.changed) > seriesIdle {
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

// viaOf returns the via label for a peer's bytes on path. The counters do not
// say which relay server or DERP region carried them; the status names the
// ones in use when it is read, so the label follows a change of server one
// reading late. last is the label the path had at the previous reading: an
// idle peer's status names no relay server.
func viaOf(ps *ipnstate.PeerStatus, path, last string) string {
	switch {
	case path == pathDERP:
		return cmp.Or(ps.Relay, last)
	case strings.HasPrefix(path, pathPeerRelay):
		// "ip:port:vni:N". The session number is left out: it changes with
		// every session, the server does not.
		if server, _, ok := strings.Cut(ps.PeerRelay, ":vni:"); ok && pathPeerRelay+family(server) == path {
			return server
		}
		return last
	}
	return ""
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
	write(inboundMetric, "Bytes received from each peer, by the path they arrived on.", func(b byteCounts) int64 { return b.in })
	write(outboundMetric, "Bytes sent to each peer, by the path they left on.", func(b byteCounts) int64 { return b.out })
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
