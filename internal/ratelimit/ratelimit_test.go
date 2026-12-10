package ratelimit

import (
	"context"
	"testing"
	"time"
)

func TestRateIsRespected(t *testing.T) {
	th := New(Profile{PPS: 50, HostInflight: 1, Jitter: 0})
	start := time.Now()
	for i := 0; i < 11; i++ {
		end, err := th.Begin(context.Background(), "")
		if err != nil {
			t.Fatal(err)
		}
		end()
	}
	if el := time.Since(start); el < 180*time.Millisecond { // 10 intervals of 20ms
		t.Fatalf("too fast: %v", el)
	}
}

func TestHostGap(t *testing.T) {
	th := New(Profile{PPS: 1000, HostGap: 100 * time.Millisecond, HostInflight: 1})
	start := time.Now()
	for i := 0; i < 3; i++ {
		end, _ := th.Begin(context.Background(), "h")
		end()
	}
	if el := time.Since(start); el < 190*time.Millisecond {
		t.Fatalf("host gap not enforced: %v", el)
	}
}

func TestCancel(t *testing.T) {
	th := New(Profile{PPS: 1})
	ctx, cancel := context.WithCancel(context.Background())
	th.Begin(ctx, "")
	cancel()
	if _, err := th.Begin(ctx, ""); err == nil {
		t.Fatal("expected cancellation")
	}
}
