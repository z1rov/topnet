//go:build linux

package discover

// This is a throwaway, manual-only live test: it requires a real SMB2
// server (impacket smbserver.py) listening on 127.0.0.1:445 and is gated
// behind an env var so it never runs in normal `go test ./...`. It exists
// purely to verify grabSMBName against actual NTLM CHALLENGE wire bytes
// from a real implementation, not just our own synthetic unit tests.

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestGrabSMBNameLiveAgainstImpacket(t *testing.T) {
	if os.Getenv("TOPNET_LIVE_SMB_TEST") == "" {
		t.Skip("set TOPNET_LIVE_SMB_TEST=1 to run against a live SMB server on 127.0.0.1:445")
	}

	e := &Env{
		Ctx: context.Background(),
		Opt: Options{Timeout: 3 * time.Second},
	}

	ip := netip.MustParseAddr("127.0.0.1")
	name, domain, err := grabSMBName(e, ip)
	if err != nil {
		t.Fatalf("grabSMBName failed: %v", err)
	}
	t.Logf("live SMB server reported name=%q domain=%q", name, domain)

	if name != "SCCM01" {
		t.Errorf("want name SCCM01, got %q", name)
	}
	if domain != "LAB" {
		t.Errorf("want domain LAB, got %q", domain)
	}
}
