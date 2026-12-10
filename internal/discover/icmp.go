//go:build linux

package discover

import (
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"

	"topnet/internal/logx"
	"topnet/internal/model"
	"topnet/internal/netutil"
)

// ICMPSweep sends echo requests to known on-link hosts (to learn their TTL for
// OS fingerprinting) and to every off-link target (to learn if it exists).
func ICMPSweep(e *Env) error {
	c, err := openICMP(200 * time.Millisecond)
	if err != nil {
		return fmt.Errorf("icmp socket: %w (run as root or set net.ipv4.ping_group_range)", err)
	}
	defer c.Close()
	targets := e.Candidates()
	if len(targets) == 0 {
		return nil
	}
	netutil.Shuffle(targets)
	logx.Infof("icmp: echo to %d hosts (raw=%v)", len(targets), c.raw)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			m, err := c.recv()
			if err != nil || m.typ != 0 {
				continue
			}
			src := netip.AddrFrom4(m.src)
			if !netutil.Usable(src) {
				continue
			}
			ttl := m.ttl
			e.Inv.UpdateIP(src.String(), "", "icmp", func(h *model.Host) {
				if ttl > 0 && (h.TTL == 0 || e.OnLink(src)) {
					h.TTL = ttl
				}
			})
		}
	}()
	id := uint16(os.Getpid())
	e.ForEach("icmp", len(targets), 1, func(i int) {
		e.Probe(targets[i].String(), func() {
			if err := c.send(targets[i].As4(), id, uint16(i), 0); err != nil {
				e.Th.Slow()
			}
		})
	})
	e.Sleep(2500 * time.Millisecond)
	close(stop)
	wg.Wait()
	return nil
}

// Trace maps the routers between this machine and a few destinations (one live
// host per remote /24, plus user supplied -trace targets) using ICMP echo with
// increasing TTL. Needs root. Public hops are not recorded: the path just
// ends at the "internet" node.
func Trace(e *Env) error {
	c, err := openICMP(300 * time.Millisecond)
	if err != nil || !c.raw {
		if c != nil {
			c.Close()
		}
		return fmt.Errorf("traceroute needs a raw ICMP socket (root)")
	}
	defer c.Close()
	var dests []netip.Addr
	dests = append(dests, e.Opt.TraceTargets...)
	seen := map[netip.Prefix]bool{}
	for _, ip := range e.LiveHosts(false) {
		if e.OnLink(ip) {
			continue
		}
		p := netip.PrefixFrom(ip, 24).Masked()
		if !seen[p] {
			seen[p] = true
			dests = append(dests, ip)
		}
	}
	if len(dests) == 0 {
		logx.Infof("trace: no remote destinations (use -trace to add some)")
		return nil
	}
	selfID, _ := e.Inv.IDByIP(e.Self.String())
	id := uint16(os.Getpid()) ^ 0x5a5a
	const maxHops = 16
	for di, dst := range dests {
		if e.Ctx.Err() != nil {
			return nil
		}
		prev := selfID
		silent := 0
		logx.Infof("trace: %s", dst)
	hops:
		for ttl := 1; ttl <= maxHops; ttl++ {
			var reply *icmpMsg
			for attempt := 0; attempt < 2 && reply == nil; attempt++ {
				seq := uint16(di*100 + ttl)
				e.Probe("trace", func() {
					if err := c.send(dst.As4(), id, seq, ttl); err != nil {
						return
					}
					deadline := time.Now().Add(e.Opt.Timeout)
					for time.Now().Before(deadline) && e.Ctx.Err() == nil {
						m, err := c.recv()
						if err != nil {
							continue
						}
						if (m.typ == 11 || m.typ == 0 || m.typ == 3) && m.id == id && m.seq == seq {
							mm := m
							reply = &mm
							return
						}
					}
				})
			}
			if reply == nil {
				if silent++; silent >= 4 {
					break
				}
				continue
			}
			silent = 0
			hop := netip.AddrFrom4(reply.src)
			final := reply.typ != 11
			if !netutil.IsPrivate(hop) {
				if prev != "" {
					e.Inv.AddLink(model.Link{A: prev, B: model.InternetID, Kind: "route", Label: "to " + dst.String()})
				}
				break hops
			}
			hid := e.Inv.UpdateIP(hop.String(), "", "traceroute", func(h *model.Host) {
				if !final {
					h.AddService("traceroute-hop")
				}
			})
			if prev != "" && hid != prev {
				e.Inv.AddLink(model.Link{A: prev, B: hid, Kind: "route", Label: fmt.Sprintf("hop %d", ttl)})
			}
			prev = hid
			if final {
				break
			}
		}
	}
	return nil
}
