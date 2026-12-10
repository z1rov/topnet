// Package ratelimit implements the "go slowly" machinery: a global
// probes-per-second budget with jitter, a minimum gap between probes aimed at
// the same host, a cap on in-flight probes per host and an automatic
// slow-down when the local stack starts complaining (ENOBUFS, EMFILE...).
package ratelimit

import (
	"context"
	"math/rand"
	"sync"
	"time"
)

// Profile is a named set of politeness settings.
type Profile struct {
	Name         string
	PPS          float64       // global probes per second
	Workers      int           // parallel workers per phase
	HostGap      time.Duration // min gap between probe *starts* to one host
	HostInflight int           // max simultaneous probes to one host
	Timeout      time.Duration // per-probe timeout
	Jitter       float64       // +/- fraction applied to each interval
}

var Profiles = map[string]Profile{
	"paranoid": {"paranoid", 2, 2, 3 * time.Second, 1, 3 * time.Second, 0.5},
	"gentle":   {"gentle", 10, 8, 500 * time.Millisecond, 1, 2 * time.Second, 0.3},
	"normal":   {"normal", 60, 24, 100 * time.Millisecond, 2, 1500 * time.Millisecond, 0.2},
	"fast":     {"fast", 400, 64, 10 * time.Millisecond, 4, time.Second, 0.1},
}

// Throttle enforces a Profile. Safe for concurrent use.
type Throttle struct {
	mu       sync.Mutex
	base     time.Duration
	cur      time.Duration
	next     time.Time
	jitter   float64
	hostGap  time.Duration
	inflight int
	last     map[string]time.Time
	sems     map[string]chan struct{}
	rnd      *rand.Rand
	slowed   int
}

func New(p Profile) *Throttle {
	if p.PPS <= 0 {
		p.PPS = 1
	}
	iv := time.Duration(float64(time.Second) / p.PPS)
	if p.HostInflight < 1 {
		p.HostInflight = 1
	}
	return &Throttle{
		base: iv, cur: iv, jitter: p.Jitter, hostGap: p.HostGap, inflight: p.HostInflight,
		last: map[string]time.Time{}, sems: map[string]chan struct{}{},
		rnd: rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Sleep is a context-aware sleep.
func Sleep(ctx context.Context, d time.Duration) error { return sleepCtx(ctx, d) }

func (t *Throttle) sem(host string) chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.sems[host]
	if !ok {
		s = make(chan struct{}, t.inflight)
		t.sems[host] = s
	}
	return s
}

// Begin blocks until a probe against host may start and returns the function
// that must be called when the probe is finished. host may be "" for probes
// that are not aimed at one machine (multicast, local queries).
func (t *Throttle) Begin(ctx context.Context, host string) (func(), error) {
	var sem chan struct{}
	if host != "" {
		sem = t.sem(host)
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	release := func() {
		if sem != nil {
			<-sem
		}
	}
	t.mu.Lock()
	now := time.Now()
	slot := t.next
	if slot.Before(now) {
		slot = now
	}
	f := 1 + t.jitter*(t.rnd.Float64()*2-1)
	t.next = slot.Add(time.Duration(float64(t.cur) * f))
	at := slot
	if host != "" && t.hostGap > 0 {
		if lt, ok := t.last[host]; ok {
			if e := lt.Add(t.hostGap); e.After(at) {
				at = e
			}
		}
		t.last[host] = at
	}
	t.mu.Unlock()
	if err := sleepCtx(ctx, time.Until(at)); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// Slow doubles the interval (up to 8x the base). Call it on local resource errors.
func (t *Throttle) Slow() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cur *= 2
	if t.cur > t.base*8 {
		t.cur = t.base * 8
	}
	t.slowed++
}

// Relax moves the interval back toward the base rate.
func (t *Throttle) Relax() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cur > t.base {
		t.cur = time.Duration(float64(t.cur) * 0.9)
		if t.cur < t.base {
			t.cur = t.base
		}
	}
}

// Interval returns the current global interval between probes.
func (t *Throttle) Interval() time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cur
}

// Slowdowns returns how many times Slow was triggered.
func (t *Throttle) Slowdowns() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.slowed
}
