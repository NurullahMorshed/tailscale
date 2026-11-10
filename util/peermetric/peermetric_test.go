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

	start = time.Unix(1_700_000_000, 0)
)

type (
	paths = map[string]ipnstate.PathBytes
	peers = map[key.NodePublic]*ipnstate.PeerStatus
)

// spaced is a Collector whose readings are zeroHold apart, so that a series
// born at one reading carries its bytes from the next.
type spaced struct {
	Collector
	readings int
}

func (c *spaced) Observe(st *ipnstate.Status) {
	c.readings++
	c.observeAt(st, start.Add(time.Duration(c.readings)*zeroHold))
}

// observeEach observes one status per value of bytes for a single peer.
func (c *spaced) observeEach(k key.NodePublic, name string, each ...paths) {
	for _, bytes := range each {
		c.Observe(status(peers{k: node(name, bytes)}))
	}
}

// node returns the status of a tagged node that has exchanged these bytes.
func node(name string, bytes paths) *ipnstate.PeerStatus {
	tags := views.SliceOf([]string{"tag:k8s"})
	return &ipnstate.PeerStatus{DNSName: name + ".tail1234.ts.net.", Tags: &tags, PathBytes: bytes}
}

// relayedBy sets the relay server ps is reached through right now.
func relayedBy(ps *ipnstate.PeerStatus, peerRelay string) *ipnstate.PeerStatus {
	ps.PeerRelay = peerRelay
	return ps
}

// homedIn sets the peer's DERP region.
func homedIn(ps *ipnstate.PeerStatus, region string) *ipnstate.PeerStatus {
	ps.Relay = region
	return ps
}

func untagged(ps *ipnstate.PeerStatus) *ipnstate.PeerStatus {
	ps.Tags = nil
	return ps
}

func status(p peers) *ipnstate.Status {
	return &ipnstate.Status{Peer: p}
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
	var c spaced
	c.observeEach(ingress, "ingress-0", paths{"direct_ipv4": {Rx: 5000, Tx: 7000}})
	wantSamples(t, &c.Collector)
	c.observeEach(ingress, "ingress-0",
		paths{"direct_ipv4": {Rx: 5100, Tx: 7050}},
		paths{"direct_ipv4": {Rx: 5300, Tx: 7150}},
	)
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 300`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 150`,
	)
}

func TestPeerThatNeverCarriedBytesHasNoSeries(t *testing.T) {
	var c spaced
	c.observeEach(ingress, "ingress-0", nil, nil)
	wantSamples(t, &c.Collector)
}

// A tailscaled that does not count per path (a stock one) gets no per-peer
// series: the path a peer is on when the status is read does not say which
// path its bytes took.
func TestStatusWithoutPathBytesWritesNothing(t *testing.T) {
	var c spaced
	for _, rx := range []int64{100, 900, 5000} {
		ps := node("ingress-0", nil)
		ps.RxBytes, ps.TxBytes, ps.CurAddr = rx, rx, "10.0.0.9:41641"
		c.Observe(status(peers{ingress: ps}))
	}
	wantSamples(t, &c.Collector)
}

// Prometheus only counts an increase on a series it has already scraped, so a
// series is written at zero before it carries a value, and no byte is lost.
func TestFirstBytesOnAPathAreCountedLater(t *testing.T) {
	var c spaced
	c.observeEach(ingress, "ingress-0", nil, paths{"direct_ipv4": {Rx: 100, Tx: 50}})
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
	)
	c.observeEach(ingress, "ingress-0", paths{"direct_ipv4": {Rx: 300, Tx: 150}})
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 300`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 150`,
	)
}

// Every scraper has to read the zero, also one that scrapes between two
// scrapes of another, so the series stays at zero for a while.
func TestNewSeriesStaysAtZeroForAMinute(t *testing.T) {
	var c Collector
	read := func(rx int64, at time.Duration) {
		c.observeAt(status(peers{ingress: node("ingress-0", paths{"direct_ipv4": {Rx: rx}})}), start.Add(at))
	}
	read(0, 0)
	read(100, 15*time.Second)
	read(200, 30*time.Second)
	read(300, 15*time.Second+zeroHold-time.Second)
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
	)
	read(400, 15*time.Second+zeroHold)
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 400`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
	)
}

// Two peers that share a series and both show their first bytes in one
// reading: the second peer's bytes must not make the series start with a value.
func TestSeriesSharedByTwoPeersStartsAtZero(t *testing.T) {
	var c spaced
	read := func(alice, bob int64) *ipnstate.Status {
		return status(peers{
			laptop1: untagged(homedIn(node("alices-laptop", paths{"derp": {Rx: alice}}), "sfo")),
			laptop2: untagged(homedIn(node("bobs-laptop", paths{"derp": {Rx: bob}}), "sfo")),
		})
	}
	c.Observe(read(0, 0))
	c.Observe(read(100, 1000))
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="user devices",path="derp",via="sfo"} 0`,
		`tailscale_peer_outbound_bytes_total{peer="user devices",path="derp",via="sfo"} 0`,
	)
	c.Observe(read(100, 1000))
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="user devices",path="derp",via="sfo"} 1100`,
		`tailscale_peer_outbound_bytes_total{peer="user devices",path="derp",via="sfo"} 0`,
	)
}

// A peer that is idle whenever its status is read has no address in it, only
// its DERP region. What it moved in between over a direct path is direct.
func TestBurstBetweenTwoIdleReadingsCountsOnThePathItTook(t *testing.T) {
	var c spaced
	idle := func(bytes paths) *ipnstate.Status {
		return status(peers{ingress: homedIn(node("ingress-0", bytes), "sfo")})
	}
	c.Observe(idle(nil))
	c.Observe(idle(paths{"direct_ipv4": {Rx: 2500, Tx: 2400}}))
	c.Observe(idle(paths{"direct_ipv4": {Rx: 2500, Tx: 2400}}))
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 2500`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 2400`,
	)
}

func TestBytesAreCountedByPath(t *testing.T) {
	var c spaced
	read := func(scale int64) *ipnstate.Status {
		return status(peers{
			ingress: relayedBy(homedIn(node("ingress-0", paths{
				"derp":            {Rx: 1 * scale, Tx: 2 * scale},
				"direct_ipv6":     {Rx: 3 * scale, Tx: 4 * scale},
				"peer_relay_ipv4": {Rx: 5 * scale, Tx: 6 * scale},
			}), "sfo"), "34.1.2.3:41641:vni:7"),
			device: homedIn(node("device-a", paths{"derp": {Rx: 7 * scale, Tx: 8 * scale}}), "nyc"),
		})
	}
	c.Observe(read(0))
	c.Observe(read(1))
	c.Observe(read(10))
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="device-a",path="derp",via="nyc"} 70`,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="derp",via="sfo"} 10`,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv6",via=""} 30`,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 50`,
		`tailscale_peer_outbound_bytes_total{peer="device-a",path="derp",via="nyc"} 80`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="derp",via="sfo"} 20`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv6",via=""} 40`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 60`,
	)
}

// The status names the relay server only while the peer is reached through
// it. An idle peer's relayed bytes stay with the server last seen.
func TestRelayServerIsRememberedWhileThePeerIsIdle(t *testing.T) {
	var c spaced
	read := func(peerRelay string, rx int64) *ipnstate.Status {
		return status(peers{
			ingress: relayedBy(node("ingress-0", paths{"peer_relay_ipv4": {Rx: rx}}), peerRelay),
		})
	}
	c.Observe(read("34.1.2.3:41641:vni:7", 0))
	c.Observe(read("34.1.2.3:41641:vni:7", 100))
	c.Observe(read("", 300))
	c.Observe(read("", 350))
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 350`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 0`,
	)
}

// The relay server in the status is the one in use now. It says nothing about
// bytes relayed over the other address family.
func TestRelayServerOfTheOtherFamilyIsNotUsed(t *testing.T) {
	var c spaced
	read := func(rx int64) *ipnstate.Status {
		return status(peers{
			ingress: relayedBy(node("ingress-0", paths{"peer_relay_ipv4": {Rx: rx}}), "[2001:db8::2]:41641:vni:9"),
		})
	}
	c.Observe(read(0))
	c.Observe(read(100))
	c.Observe(read(300))
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via=""} 300`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via=""} 0`,
	)
}

func TestNewRelayServerStartsANewSeriesAtZero(t *testing.T) {
	var c spaced
	read := func(peerRelay string, rx int64) *ipnstate.Status {
		return status(peers{
			ingress: relayedBy(node("ingress-0", paths{"peer_relay_ipv4": {Rx: rx}}), peerRelay),
		})
	}
	c.Observe(read("34.1.2.3:41641:vni:7", 0))
	c.Observe(read("34.1.2.3:41641:vni:7", 100))
	c.Observe(read("34.1.2.3:41641:vni:7", 150))
	c.Observe(read("34.9.9.9:41641:vni:8", 400))
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 150`,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.9.9.9:41641"} 0`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 0`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.9.9.9:41641"} 0`,
	)
	c.Observe(read("34.9.9.9:41641:vni:8", 450))
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 150`,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.9.9.9:41641"} 300`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.1.2.3:41641"} 0`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="peer_relay_ipv4",via="34.9.9.9:41641"} 0`,
	)
}

func TestCountersThatWentBackwardsCountFromZero(t *testing.T) {
	var c spaced
	c.observeEach(ingress, "ingress-0",
		paths{"direct_ipv4": {Rx: 1000, Tx: 1000}},
		paths{"direct_ipv4": {Rx: 1050, Tx: 1050}},
		paths{"direct_ipv4": {Rx: 1100, Tx: 1100}},
		// tailscaled restarted: its per-peer counters start again.
		paths{"direct_ipv4": {Rx: 30, Tx: 1200}},
	)
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 130`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 200`,
	)
}

// A restart seen together with a series' first bytes: what the new tailscaled
// counted is all new, and so is everything it counts after.
func TestRestartSeenWithTheFirstBytesCountsFromZero(t *testing.T) {
	var c spaced
	c.observeEach(ingress, "ingress-0",
		paths{"direct_ipv4": {Rx: 1000}},
		paths{"direct_ipv4": {Rx: 40}},
		paths{"direct_ipv4": {Rx: 1500}},
	)
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 1500`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
	)
}

func TestUntaggedNodesAreSummedIntoOnePeer(t *testing.T) {
	var c spaced
	read := func(alice, bob int64) *ipnstate.Status {
		return status(peers{
			laptop1: untagged(relayedBy(node("alices-laptop", paths{"peer_relay_ipv4": {Rx: alice, Tx: 10}}), "34.1.2.3:41641:vni:7")),
			laptop2: untagged(relayedBy(node("bobs-laptop", paths{"peer_relay_ipv4": {Rx: bob, Tx: 10}}), "34.1.2.3:41641:vni:8")),
		})
	}
	c.Observe(read(10, 10))
	c.Observe(read(20, 10))
	c.Observe(read(110, 30))
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="user devices",path="peer_relay_ipv4",via="34.1.2.3:41641"} 120`,
		`tailscale_peer_outbound_bytes_total{peer="user devices",path="peer_relay_ipv4",via="34.1.2.3:41641"} 0`,
	)
}

// tailscaled starts a peer's counters when the peer joins its netmap, so what
// a peer shows when it first appears is all new.
func TestPeerThatAppearsLaterIsCountedFromZero(t *testing.T) {
	var c spaced
	c.Observe(status(nil))
	c.observeEach(ingress, "runner-abc12",
		paths{"direct_ipv4": {Rx: 500}},
		paths{"direct_ipv4": {Rx: 700}},
	)
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="runner-abc12",path="direct_ipv4",via=""} 700`,
		`tailscale_peer_outbound_bytes_total{peer="runner-abc12",path="direct_ipv4",via=""} 0`,
	)
}

// The same holds for a peer that left the netmap and came back: its counters
// started again, however far they have got since.
func TestPeerThatCameBackIsCountedFromZero(t *testing.T) {
	var c spaced
	c.observeEach(ingress, "ingress-0",
		paths{"direct_ipv4": {Rx: 100}},
		paths{"direct_ipv4": {Rx: 150}},
		paths{"direct_ipv4": {Rx: 200}},
	)
	c.Observe(status(nil))
	c.observeEach(ingress, "ingress-0", paths{"direct_ipv4": {Rx: 900}})
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 1000`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
	)
}

// Nodes with one-off names, and relay servers with one-off addresses, come and
// go for as long as tailscaled runs; their series must not pile up. A series
// stays long enough for every scraper to read its last value, and one that
// comes back starts at zero again without losing a byte.
func TestSeriesExpiresAfterItsLastByte(t *testing.T) {
	var c Collector
	read := func(rx int64, at time.Duration) {
		c.observeAt(status(peers{ingress: node("ingress-0", paths{"direct_ipv4": {Rx: rx}})}), start.Add(at))
	}
	read(0, 0)
	read(100, time.Minute)
	read(150, 2*time.Minute)
	read(150, 2*time.Minute+seriesIdle)
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 150`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
	)
	read(150, 2*time.Minute+seriesIdle+time.Second)
	wantSamples(t, &c)
	read(170, 3*time.Hour)
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
	)
	read(175, 3*time.Hour+time.Minute)
	wantSamples(t, &c,
		`tailscale_peer_inbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 25`,
		`tailscale_peer_outbound_bytes_total{peer="ingress-0",path="direct_ipv4",via=""} 0`,
	)
}

func TestFirstBytesArrivingWithARenameAreStillCounted(t *testing.T) {
	var c spaced
	c.observeEach(ingress, "old-name", nil)
	c.observeEach(ingress, "new-name",
		paths{"direct_ipv4": {Rx: 100}},
		paths{"direct_ipv4": {Rx: 300}},
	)
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="new-name",path="direct_ipv4",via=""} 300`,
		`tailscale_peer_outbound_bytes_total{peer="new-name",path="direct_ipv4",via=""} 0`,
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
	var c spaced
	read := func(alice int64, withBob bool) *ipnstate.Status {
		p := peers{
			laptop1: untagged(homedIn(node("alices-laptop", paths{"derp": {Rx: alice}}), "sfo")),
		}
		if withBob {
			p[laptop2] = untagged(homedIn(node("bobs-laptop", paths{"derp": {Rx: 10}}), "sfo"))
		}
		return status(p)
	}
	c.Observe(read(10, true))
	c.Observe(read(20, true))
	c.Observe(read(40, true))
	c.Observe(read(40, false))
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="user devices",path="derp",via="sfo"} 30`,
		`tailscale_peer_outbound_bytes_total{peer="user devices",path="derp",via="sfo"} 0`,
	)
}

func TestNameFallsBackToTheHostName(t *testing.T) {
	var c spaced
	read := func(rx int64) *ipnstate.Status {
		ps := node("", paths{"direct_ipv4": {Rx: rx}})
		ps.DNSName, ps.HostName = "", "bare-host"
		return status(peers{ingress: ps})
	}
	c.Observe(read(1))
	c.Observe(read(2))
	wantSamples(t, &c.Collector,
		`tailscale_peer_inbound_bytes_total{peer="bare-host",path="direct_ipv4",via=""} 0`,
		`tailscale_peer_outbound_bytes_total{peer="bare-host",path="direct_ipv4",via=""} 0`,
	)
}

func TestOutputDeclaresCounters(t *testing.T) {
	var c spaced
	var empty strings.Builder
	c.WritePrometheus(&empty)
	if empty.Len() != 0 {
		t.Errorf("no series yet, wrote %q", empty.String())
	}
	read := func(n int64) *ipnstate.Status {
		return status(peers{
			ingress: node(`odd"name`, paths{"direct_ipv4": {Rx: n, Tx: 2 * n}}),
			device:  relayedBy(node("relayed", paths{"peer_relay_ipv4": {Rx: 3 * n, Tx: 4 * n}}), "34.1.2.3:41641:vni:7"),
		})
	}
	c.Observe(read(0))
	c.Observe(read(1))
	c.Observe(read(10))
	var b strings.Builder
	c.WritePrometheus(&b)
	want := `# HELP tailscale_peer_inbound_bytes_total Bytes received from each peer, by the path they arrived on.
# TYPE tailscale_peer_inbound_bytes_total counter
tailscale_peer_inbound_bytes_total{peer="odd\"name",path="direct_ipv4",via=""} 10
tailscale_peer_inbound_bytes_total{peer="relayed",path="peer_relay_ipv4",via="34.1.2.3:41641"} 30
# HELP tailscale_peer_outbound_bytes_total Bytes sent to each peer, by the path they left on.
# TYPE tailscale_peer_outbound_bytes_total counter
tailscale_peer_outbound_bytes_total{peer="odd\"name",path="direct_ipv4",via=""} 20
tailscale_peer_outbound_bytes_total{peer="relayed",path="peer_relay_ipv4",via="34.1.2.3:41641"} 40
`
	if b.String() != want {
		t.Errorf("output:\n%s\nwant:\n%s", b.String(), want)
	}
}

func TestWriterKeepsServingWhenStatusFails(t *testing.T) {
	var c Collector
	var rx int64
	var fail error
	var logged []string
	write := c.Writer(
		func(context.Context) (*ipnstate.Status, error) {
			rx += 100
			return status(peers{ingress: node("ingress-0", paths{"direct_ipv4": {Rx: rx}})}), fail
		},
		func(format string, args ...any) { logged = append(logged, format) },
	)
	var first, second strings.Builder
	write(io.Discard)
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
