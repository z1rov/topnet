// Package socks5 is a tiny SOCKS5 CONNECT client, just enough to let topnet's
// TCP-based phases (tcpping, ports, banners) run through a pivot: chisel
// --reverse, ssh -D, ligolo-ng's socks mode, etc.
//
// It intentionally does nothing else. ARP, raw ICMP, passive sniffing, SNMP,
// mDNS/SSDP/NBNS and traceroute cannot be tunnelled this way (they are L2/L3
// or UDP, and a SOCKS5 proxy only relays TCP byte streams) - topnet's scan
// orchestrator (internal/scan) skips those phases automatically whenever
// -socks5 is set, instead of letting them fail silently or hang.
//
// Only the "no authentication required" method (RFC 1928 §3, method 0x00) is
// supported, which matches a plain chisel/ligolo/ssh -D proxy with no
// username/password configured.
package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// Error wraps a SOCKS5 reply code (RFC 1928 §6) so callers can tell a
// deliberate refusal (REP 0x05, "connection refused" - the target host is up
// but the port is shut) apart from "no answer at all".
type Error struct{ Code byte }

func (e *Error) Error() string { return "socks5: " + replyText(e.Code) }

// Refused reports whether the proxy's own target saw and rejected the
// connection (TCP RST), as opposed to a timeout/unreachable/proxy-side issue.
func (e *Error) Refused() bool { return e.Code == 0x05 }

func replyText(code byte) string {
	switch code {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return fmt.Sprintf("unknown error 0x%02x", code)
	}
}

// Dial connects to the SOCKS5 proxy at proxyAddr ("host:port") and asks it to
// CONNECT to addr ("host:port") on our behalf. ctx's deadline, if any, bounds
// both the proxy connection and the handshake.
func Dial(ctx context.Context, proxyAddr, addr string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5: dial proxy %s: %w", proxyAddr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
		defer conn.SetDeadline(time.Time{})
	}
	if err := handshake(conn, addr); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func handshake(conn net.Conn, addr string) error {
	// Greeting: version 5, one method on offer: 0x00 (no auth).
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fmt.Errorf("socks5: greeting: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("socks5: greeting reply: %w", err)
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("socks5: unexpected version 0x%02x in greeting reply", resp[0])
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("socks5: proxy demands auth method 0x%02x (only no-auth is supported)", resp[1])
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("socks5: bad target %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("socks5: bad target port %q", portStr)
	}

	req := []byte{0x05, 0x01, 0x00} // version, CMD=CONNECT, reserved
	switch ip := net.ParseIP(host); {
	case ip != nil && ip.To4() != nil:
		req = append(req, 0x01)
		req = append(req, ip.To4()...)
	case ip != nil:
		req = append(req, 0x04)
		req = append(req, ip.To16()...)
	default:
		if len(host) > 255 {
			return fmt.Errorf("socks5: hostname %q too long", host)
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5: request: %w", err)
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fmt.Errorf("socks5: reply header: %w", err)
	}
	if head[0] != 0x05 {
		return fmt.Errorf("socks5: unexpected version 0x%02x in reply", head[0])
	}
	if head[1] != 0x00 {
		return &Error{Code: head[1]}
	}

	// Consume the bound address the proxy echoes back - we don't need it,
	// but it's still on the wire and the next read must start after it.
	switch head[3] {
	case 0x01: // IPv4 + port
		if _, err := io.ReadFull(conn, make([]byte, 4+2)); err != nil {
			return fmt.Errorf("socks5: reply body: %w", err)
		}
	case 0x03: // domain (length-prefixed) + port
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return fmt.Errorf("socks5: reply body: %w", err)
		}
		if _, err := io.ReadFull(conn, make([]byte, int(lb[0])+2)); err != nil {
			return fmt.Errorf("socks5: reply body: %w", err)
		}
	case 0x04: // IPv6 + port
		if _, err := io.ReadFull(conn, make([]byte, 16+2)); err != nil {
			return fmt.Errorf("socks5: reply body: %w", err)
		}
	default:
		return fmt.Errorf("socks5: unknown address type 0x%02x in reply", head[3])
	}
	return nil
}

// AsError unwraps err into a *Error if it is (or wraps) one.
func AsError(err error) (*Error, bool) {
	var se *Error
	ok := errors.As(err, &se)
	return se, ok
}
