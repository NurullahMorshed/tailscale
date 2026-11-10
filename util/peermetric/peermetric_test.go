// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package peermetric

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

var (
	ingress = key.NewNode().Public()
	device  = key.NewNode().Public()
	laptop1 = key.NewNode().Public()
	laptop2 = key.NewNode().Public()
)

// peer returns a tagged node's status; path is its CurAddr, PeerRelay or
// (as "derp:<region>") Relay.
func peer(name, path string, rx, tx int64) *ipnstate.PeerStatus {
	tags := views.SliceOf([]string{"tag:k8s"})
	ps := &ipnstate.PeerStatus{DNSName: name + ".tail1234.ts.net.", Tags: &tags, RxBytes: rx, TxBytes: tx}
	switch {
	case strings.HasPrefix(path, "derp:"):
		ps.Relay = strings.TrimPrefix(path, "derp:")
	case strings.Contains(path, ":vni:"):
		ps.PeerRelay = path
	default:
		ps.CurAddr = path
	}
	return ps
}

func untagged(ps *ipnstate.PeerStatus) *ipnstate.PeerStatus {
	ps.Tags = nil
	return ps
}

func status(peers map[key.NodePublic]*ipnstate.PeerStatus) *ipnstate.Status {
	return &ipnstate.Status{Peer: peers}
}

// samples returns the non-comment lines c writes.
func samples(t *testing.T, c *Collector) []string {
	t.Helper()
	var b strings.Builder
	c.WritePrometheus(&b)
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

func wantSamples(t *testing.T, c *Collector, want ...string) {
	t.Helper()
	got := samples(t, c)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("samples:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestBytesBeforeTheFirstStatusAreNotCounted(t *testing.T) {
	var c Collector
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "10.0.0.9:41641", 5000, 7000),
	}))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
	)
}

func TestPeerThatNeverCarriedBytesHasNoSeries(t *testing.T) {
	var c Collector
	for range 2 {
		c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
			ingress: peer("ingress-0", "10.0.0.9:41641", 0, 0),
		}))
	}
	wantSamples(t, &c)
}

// The same rule as for a path change: the series is scraped at zero before it
// carries a value, so no byte is lost to Prometheus.
func TestFirstBytesOfAnIdlePeerAreCountedOneCallLater(t *testing.T) {
	var c Collector
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "10.0.0.9:41641", 0, 0),
	}))
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "10.0.0.9:41641", 100, 50),
	}))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
	)
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "10.0.0.9:41641", 300, 150),
	}))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 300`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 150`,
	)
}

func TestBytesAreCountedByPath(t *testing.T) {
	var c Collector
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "34.1.2.3:41641:vni:7", 100, 100),
		device:  peer("device-a", "derp:sfo", 100, 100),
	}))
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "34.1.2.3:41641:vni:7", 400, 900),
		device:  peer("device-a", "derp:sfo", 150, 160),
	}))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="device-a",path="derp",via="sfo"} 50`,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 300`,
		`tailscale_peer_outbound_bytes_total{peer="device-a",path="derp",via="sfo"} 60`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 800`,
	)
}

// The family is the one tailscaled's own path counters use: an IPv4-mapped
// IPv6 address counts as IPv6 there.
func TestIPv6PathsAreLabelled(t *testing.T) {
	var c Collector
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "[2001:db8::1]:41641", 1, 1),
		device:  peer("relayed", "[2001:db8::2]:41641:vni:9", 1, 1),
		laptop1: peer("mapped", "[::ffff:10.0.0.9]:41641", 1, 1),
	}))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv6",via=""} 0`,
		`tailscale_peer_inbound_bytes_total{peer="mapped",path="direct_ipv6",via=""} 0`,
		`tailscale_peer_inbound_bytes_total{peer="relayed",path="peer_relay_ipv6",via="[2001:db8::2]:41641"} 0`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv6",via=""} 0`,
		`tailscale_peer_outbound_bytes_total{peer="mapped",path="direct_ipv6",via=""} 0`,
		`tailscale_peer_outbound_bytes_total{peer="relayed",path="peer_relay_ipv6",via="[2001:db8::2]:41641"} 0`,
	)
}

// The bytes of an interval go to the path the peer was on when it began, and the
// new path's series appears at zero first: Prometheus only counts an increase
// on a series it has already seen.
func TestPathChangeStartsTheNewSeriesAtZero(t *testing.T) {
	var c Collector
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "10.0.0.9:41641", 100, 100),
	}))
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "34.1.2.3:41641:vni:7", 150, 150),
	}))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 50`,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 0`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 50`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 0`,
	)
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "10.0.0.9:41641", 450, 350),
	}))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 50`,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 300`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 50`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 200`,
	)
}

func TestCountersThatWentBackwardsCountFromZero(t *testing.T) {
	var c Collector
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "10.0.0.9:41641", 1000, 1000),
	}))
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "10.0.0.9:41641", 1100, 1100),
	}))
	// tailscaled restarted: its per-peer counters start again.
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "10.0.0.9:41641", 30, 1200),
	}))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 130`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 200`,
	)
}

func TestUntaggedNodesAreSummedIntoOnePeer(t *testing.T) {
	var c Collector
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		laptop1: untagged(peer("alices-laptop", "34.1.2.3:41641:vni:7", 10, 10)),
		laptop2: untagged(peer("bobs-laptop", "34.1.2.3:41641:vni:8", 10, 10)),
	}))
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		laptop1: untagged(peer("alices-laptop", "34.1.2.3:41641:vni:7", 110, 10)),
		laptop2: untagged(peer("bobs-laptop", "34.1.2.3:41641:vni:8", 30, 15)),
	}))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="user devices",path="peer_relay_ipv4",via="34.1.2.3:41641"} 120`,
		`tailscale_peer_outbound_bytes_total{peer="user devices",path="peer_relay_ipv4",via="34.1.2.3:41641"} 5`,
	)
}

func TestPeerThatLeftAndCameBackIsNotCountedTwice(t *testing.T) {
	var c Collector
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "10.0.0.9:41641", 100, 100),
	}))
	c.Observe(status(nil))
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "10.0.0.9:41641", 900, 900),
	}))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
	)
}

// Nodes with one-off names, and relay servers with one-off addresses, come and
// go for as long as tailscaled runs; their series must not pile up. A series
// stays long enough for every scraper to read its last value.
func TestSeriesNoPeerIsOnExpires(t *testing.T) {
	var c Collector
	start := time.Unix(1_700_000_000, 0)
	c.observeAt(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "34.1.2.3:41641:vni:7", 100, 100),
		device:  peer("runner-abc12", "derp:sfo", 100, 100),
	}), start)
	// The runner left the tailnet, and the relay server came back on another address.
	moved := status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "34.9.9.9:41641:vni:7", 150, 150),
	})
	c.observeAt(moved, start.Add(time.Minute))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 50`,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.9.9.9:41641"} 0`,
		`tailscale_peer_inbound_bytes_total{peer="runner-abc12",path="derp",via="sfo"} 0`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 50`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.9.9.9:41641"} 0`,
		`tailscale_peer_outbound_bytes_total{peer="runner-abc12",path="derp",via="sfo"} 0`,
	)
	c.observeAt(moved, start.Add(time.Minute+seriesIdle+time.Second))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.9.9.9:41641"} 0`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.9.9.9:41641"} 0`,
	)
}

// An idle peer on its path keeps the series: only a path nobody is on expires.
func TestSeriesOfAnIdlePeerStays(t *testing.T) {
	var c Collector
	start := time.Unix(1_700_000_000, 0)
	idle := status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "10.0.0.9:41641", 100, 100),
	})
	c.observeAt(idle, start)
	c.observeAt(idle, start.Add(3*seriesIdle))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
	)
}

func TestFirstBytesArrivingWithARenameAreStillCounted(t *testing.T) {
	var c Collector
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("old-name", "10.0.0.9:41641", 0, 0),
	}))
	for _, rx := range []int64{100, 300, 450} {
		c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
			ingress: peer("new-name", "10.0.0.9:41641", rx, 0),
		}))
	}
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="new-name",path="direct_ipv4",via=""} 150`,
		`tailscale_peer_inbound_bytes_total{peer="old-name",path="direct_ipv4",via=""} 300`,
		`tailscale_peer_outbound_bytes_total{peer="new-name",path="direct_ipv4",via=""} 0`,
		`tailscale_peer_outbound_bytes_total{peer="old-name",path="direct_ipv4",via=""} 0`,
	)
}

// An older status observed after a newer one looks like a tailscaled restart
// and counts the peer's whole history again, so two scrapes at once must not
// read and observe in different orders.
func TestWriterReadsAndObservesOneStatusAtATime(t *testing.T) {
	var c Collector
	var inFlight, overlapped atomic.Int32
	write := c.Writer(func(context.Context) (*ipnstate.Status, error) {
		if inFlight.Add(1) > 1 {
			overlapped.Add(1)
		}
		time.Sleep(2 * time.Millisecond)
		inFlight.Add(-1)
		return status(nil), nil
	}, t.Logf)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { write(io.Discard) })
	}
	wg.Wait()
	if n := overlapped.Load(); n != 0 {
		t.Errorf("%d status reads overlapped another", n)
	}
}

// One laptop leaving does not drop what the other laptops moved.
func TestUserDevicesSeriesOutlivesOneDevice(t *testing.T) {
	var c Collector
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		laptop1: untagged(peer("alices-laptop", "derp:sfo", 10, 10)),
		laptop2: untagged(peer("bobs-laptop", "derp:sfo", 10, 10)),
	}))
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		laptop1: untagged(peer("alices-laptop", "derp:sfo", 40, 10)),
		laptop2: untagged(peer("bobs-laptop", "derp:sfo", 10, 10)),
	}))
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		laptop1: untagged(peer("alices-laptop", "derp:sfo", 40, 10)),
	}))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="user devices",path="derp",via="sfo"} 30`,
		`tailscale_peer_outbound_bytes_total{peer="user devices",path="derp",via="sfo"} 0`,
	)
}

func TestNameFallsBackToTheHostName(t *testing.T) {
	var c Collector
	ps := peer("", "10.0.0.9:41641", 1, 1)
	ps.DNSName, ps.HostName = "", "bare-host"
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{ingress: ps}))
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="bare-host",path="direct_ipv4",via=""} 0`,
		`tailscale_peer_outbound_bytes_total{peer="bare-host",path="direct_ipv4",via=""} 0`,
	)
}

func TestOutputDeclaresCounters(t *testing.T) {
	var c Collector
	var empty strings.Builder
	c.WritePrometheus(&empty)
	if empty.Len() != 0 {
		t.Errorf("no series yet, wrote %q", empty.String())
	}
	c.Observe(status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer(`odd"name`, "10.0.0.9:41641", 1, 1),
		device:  peer("relayed", "34.1.2.3:41641:vni:7", 1, 1),
	}))
	var b strings.Builder
	c.WritePrometheus(&b)
	want := `# HELP tailscale_peer_inbound_bytes_total Bytes received from each peer, by the path this node sent to it on.
# TYPE tailscale_peer_inbound_bytes_total counter
tailscale_peer_inbound_bytes_total{peer="odd\"name",path="direct_ipv4",via=""} 0
tailscale_peer_inbound_bytes_total{peer="relayed",path="peer_relay_ipv4",via="34.1.2.3:41641"} 0
# HELP tailscale_peer_outbound_bytes_total Bytes sent to each peer, by the path this node sent to it on.
# TYPE tailscale_peer_outbound_bytes_total counter
tailscale_peer_outbound_bytes_total{peer="odd\"name",path="direct_ipv4",via=""} 0
tailscale_peer_outbound_bytes_total{peer="relayed",path="peer_relay_ipv4",via="34.1.2.3:41641"} 0
`
	if b.String() != want {
		t.Errorf("output:\n%s\nwant:\n%s", b.String(), want)
	}
}

func TestWriterKeepsServingWhenStatusFails(t *testing.T) {
	var c Collector
	answer := status(map[key.NodePublic]*ipnstate.PeerStatus{
		ingress: peer("ingress-0", "10.0.0.9:41641", 1, 1),
	})
	var fail error
	var logged []string
	write := c.Writer(
		func(context.Context) (*ipnstate.Status, error) { return answer, fail },
		func(format string, args ...any) { logged = append(logged, format) },
	)
	var first, second strings.Builder
	write(&first)
	fail = errors.New("tailscaled is restarting")
	write(&second)
	if first.String() == "" || first.String() != second.String() {
		t.Errorf("after a failed status read the writer wrote %q, want what it wrote before: %q", second.String(), first.String())
	}
	if len(logged) != 1 {
		t.Errorf("logged %d lines, want 1", len(logged))
	}
}
