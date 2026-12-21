//go:build linux

// Package discover contains every discovery method. They all write into the
// shared model.Inventory and all go through the ratelimit.Throttle.
package discover

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"topnet/internal/logx"
	"topnet/internal/model"
	"topnet/internal/netutil"
	"topnet/internal/ratelimit"
)

// Options are the user-tunable knobs of the discovery methods.
type Options struct {
	Ports        []int
	Communities  []string
	DNSServer    string
	DNSSweep     bool // PTR-query every target, not only confirmed hosts
	Timeout      time.Duration
	Promisc      bool
	TraceTargets []netip.Addr
	// Socks5, when non-empty ("host:port"), routes every TCP connect() the
	// discover package makes (tcpping, ports, banners) through that SOCKS5
	// proxy instead of dialing directly. Phases that cannot be tunnelled
	// this way (arp, icmp, mdns, ssdp, nbns, snmp, trace) are force-skipped
	// by internal/scan whenever this is set - see scan.Run.
	Socks5 string
}

// Progress keeps a per-phase watermark so an interrupted scan can resume.
type Progress struct {
	mu    sync.Mutex
	marks map[string]int
}

func NewProgress(m map[string]int) *Progress {
	p := &Progress{marks: map[string]int{}}
	for k, v := range m {
		p.marks[k] = v
	}
	return p
}
func (p *Progress) Get(k string) int { p.mu.Lock(); defer p.mu.Unlock(); return p.marks[k] }
func (p *Progress) Set(k string, v int) {
	p.mu.Lock()
	p.marks[k] = v
	p.mu.Unlock()
}
func (p *Progress) Copy() map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := make(map[string]int, len(p.marks))
	for k, v := range p.marks {
		c[k] = v
	}
	return c
}

// Env is everything a discovery method needs.
type Env struct {
	Ctx     context.Context
	Inv     *model.Inventory
	Th      *ratelimit.Throttle
	Prog    *Progress
	Opt     Options
	Iface   *net.Interface
	Self    netip.Addr
	Nets    []netip.Prefix // prefixes directly attached to Iface
	Targets []netip.Addr
	// TargetSet is Targets as a set, for LiveHosts to filter against. On a
	// plain scan every host the earlier phases find is already inside
	// Targets' own CIDR, so this changes nothing there - it only matters on
	// a -resume run against a new/additional -targets, where the inventory
	// still carries confirmed hosts from a previous subnet that this run
	// has no business re-probing with ports/banners/smbname.
	TargetSet map[netip.Addr]bool
	Workers   int
}

// OnLink reports whether ip is on the directly attached network.
func (e *Env) OnLink(ip netip.Addr) bool { return netutil.InAny(e.Nets, ip) }

// Sleep is a context-aware sleep; false means the scan was cancelled.
func (e *Env) Sleep(d time.Duration) bool { return ratelimit.Sleep(e.Ctx, d) == nil }

// ForEach runs fn(i) for i in [watermark, n) on w workers (0 = e.Workers) and
// records progress under key so the phase can be resumed.
func (e *Env) ForEach(key string, n, w int, fn func(i int)) {
	start := e.Prog.Get(key)
	if start >= n {
		return
	}
	if w <= 0 {
		w = e.Workers
	}
	var mu sync.Mutex
	done := make([]bool, n)
	wm := start
	next := int64(start) - 1
	every := n / 10
	if every < 25 {
		every = 25
	}
	var wg sync.WaitGroup
	for k := 0; k < w; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if e.Ctx.Err() != nil {
					return
				}
				i := int(atomic.AddInt64(&next, 1))
				if i >= n {
					return
				}
				fn(i)
				if e.Ctx.Err() != nil {
					return
				}
				mu.Lock()
				done[i] = true
				for wm < n && done[wm] {
					wm++
				}
				e.Prog.Set(key, wm)
				if (i+1)%every == 0 {
					all, conf := e.Inv.Counts()
					logx.Infof("%s: %d/%d probes done (%d hosts known, %d confirmed)", key, wm, n, all, conf)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
}

// Probe wraps one throttled probe against host ("" = not host specific).
func (e *Env) Probe(host string, fn func()) {
	end, err := e.Th.Begin(e.Ctx, host)
	if err != nil {
		return
	}
	defer end()
	fn()
}

// LiveHosts returns the IPs worth probing further: every host that answered
// something (confirmed), excluding this machine unless includeSelf.
func (e *Env) LiveHosts(includeSelf bool) []netip.Addr {
	snap := e.Inv.Snapshot()
	var out []netip.Addr
	for _, h := range snap.Hosts {
		if !h.Confirmed || (h.Self && !includeSelf) {
			continue
		}
		ip, err := netip.ParseAddr(h.PrimaryIP())
		if err != nil || !ip.Is4() {
			continue
		}
		if len(e.TargetSet) > 0 && !e.TargetSet[ip] && !(h.Self && includeSelf) {
			continue
		}
		out = append(out, ip)
	}
	netutil.Shuffle(out)
	return out
}

// Candidates are the addresses a sweep should aim at: known on-link hosts
// (ARP already proved they exist) plus every off-link target.
func (e *Env) Candidates() []netip.Addr {
	var out []netip.Addr
	for _, t := range e.Targets {
		if t == e.Self {
			continue
		}
		if e.OnLink(t) && !e.Inv.KnownIP(t.String()) {
			continue
		}
		out = append(out, t)
	}
	return out
}
