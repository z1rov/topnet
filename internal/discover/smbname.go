//go:build linux

package discover

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode/utf16"

	"topnet/internal/logx"
	"topnet/internal/model"
)

// SMBName grabs the real Windows computer/domain name from any host with
// port 445 open, by doing just enough of an anonymous SMB2 handshake to read
// the server's NTLM CHALLENGE message - which Windows includes the NetBIOS
// and DNS computer name in, in cleartext, before any authentication happens.
// This is the same trick `nmap --script smb-os-discovery` and similar tools
// use. It needs nothing but a plain TCP stream, so (unlike NBNS, which is
// UDP broadcast and force-skipped under -socks5) it works fine through a
// SOCKS5 pivot: it goes through e.dial, same as the ports/banners phases.
func SMBName(e *Env) error {
	type job struct {
		ip     netip.Addr
		method string // "smb" (445), "winrm" (5985) or "winrms" (5986)
	}
	var jobs []job
	snap := e.Inv.Snapshot()
	for _, h := range snap.Hosts {
		if h.Self {
			continue
		}
		ip, err := netip.ParseAddr(h.PrimaryIP())
		if err != nil {
			continue
		}
		if len(e.TargetSet) > 0 && !e.TargetSet[ip] {
			continue
		}
		has445, has5985, has5986 := false, false, false
		for _, p := range h.Ports {
			if p.State != "open" {
				continue
			}
			switch p.Port {
			case 445:
				has445 = true
			case 5985:
				has5985 = true
			case 5986:
				has5986 = true
			}
		}
		switch {
		case has445:
			jobs = append(jobs, job{ip, "smb"})
		case has5985:
			jobs = append(jobs, job{ip, "winrm"})
		case has5986:
			jobs = append(jobs, job{ip, "winrms"})
		}
	}
	if len(jobs) == 0 {
		return nil
	}
	logx.Infof("smbname: %d hosts (445, falling back to 5985/5986 when 445 is closed)", len(jobs))
	e.ForEach("smbname", len(jobs), 0, func(i int) {
		j := jobs[i]
		e.Probe(j.ip.String(), func() {
			var name, domain string
			var err error
			switch j.method {
			case "smb":
				name, domain, err = grabSMBName(e, j.ip)
			case "winrm":
				name, domain, err = grabWinRMName(e, j.ip, 5985, false)
			case "winrms":
				name, domain, err = grabWinRMName(e, j.ip, 5986, true)
			}
			if err != nil || name == "" {
				return
			}
			e.Inv.UpdateIP(j.ip.String(), "", j.method, func(h *model.Host) {
				// The DNS computer name NTLM hands back is often the full
				// FQDN (e.g. "DC01.INLANEFREIGHT.LOCAL") - strip the domain
				// suffix so the diagram shows the short hostname and the
				// domain as its own separate field, instead of one long
				// name that gets truncated in the grid.
				short := name
				if domain != "" {
					if suf := "." + domain; len(short) > len(suf) && strings.EqualFold(short[len(short)-len(suf):], suf) {
						short = short[:len(short)-len(suf)]
					}
				}
				if len(h.Names) == 0 {
					h.AddName(short)
				}
				if domain != "" {
					h.Domain = domain
				}
			})
		})
	})
	return nil
}

func grabSMBName(e *Env, ip netip.Addr) (name, domain string, err error) {
	// e.dial already branches on e.Opt.Socks5 internally, so this works the
	// same whether we're on-link or pivoting through a proxy.
	conn, st := e.dial(ip, 445)
	if st != "open" || conn == nil {
		return "", "", fmt.Errorf("445 not open")
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(e.Opt.Timeout))

	if err := smbSend(conn, smb2Negotiate(0)); err != nil {
		return "", "", err
	}
	if _, err := smbRecv(conn); err != nil {
		return "", "", err
	}

	if err := smbSend(conn, smb2SessionSetup(1)); err != nil {
		return "", "", err
	}
	resp, err := smbRecv(conn)
	if err != nil {
		return "", "", err
	}
	return parseNTLMChallenge(resp)
}

// grabWinRMName is the SMBName fallback for a host with 445 closed: WinRM's
// HTTP listener (5985 plain, 5986 TLS) does the same NTLMSSP exchange as SMB
// to authenticate, and a bare POST carrying our own NTLM NEGOTIATE message
// in the Authorization header gets the exact same CHALLENGE back, with the
// same computer/domain name in its TargetInfo AV_PAIRs - parseNTLMChallenge
// reads it identically regardless of which protocol carried it.
func grabWinRMName(e *Env, ip netip.Addr, port int, useTLS bool) (name, domain string, err error) {
	conn, st := e.dial(ip, port)
	if st != "open" || conn == nil {
		return "", "", fmt.Errorf("%d not open", port)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(e.Opt.Timeout))

	var c net.Conn = conn
	if useTLS {
		tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
		if err := tc.Handshake(); err != nil {
			return "", "", err
		}
		c = tc
	}

	authz := base64.StdEncoding.EncodeToString(ntlmNegotiateMessage())
	req := fmt.Sprintf("POST /wsman HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\nAuthorization: Negotiate %s\r\nConnection: close\r\n\r\n",
		ip.String(), authz)
	if _, err := c.Write([]byte(req)); err != nil {
		return "", "", err
	}
	head, err := readHTTPHeaders(c, 8192)
	if err != nil {
		return "", "", err
	}
	for _, line := range strings.Split(head, "\r\n") {
		if len(line) < 17 || !strings.EqualFold(line[:17], "WWW-Authenticate:") {
			continue
		}
		fields := strings.Fields(line[17:])
		if len(fields) != 2 {
			continue
		}
		if !strings.EqualFold(fields[0], "Negotiate") && !strings.EqualFold(fields[0], "NTLM") {
			continue
		}
		raw, derr := base64.StdEncoding.DecodeString(fields[1])
		if derr != nil {
			continue
		}
		if name, domain, err = parseNTLMChallenge(raw); err == nil {
			return name, domain, nil
		}
	}
	return "", "", fmt.Errorf("no NTLM challenge in WWW-Authenticate")
}

// readHTTPHeaders reads up to max bytes from c, stopping at the blank line
// that ends an HTTP header block, and returns the header text (without the
// status line's trailing body, which this caller never needs).
func readHTTPHeaders(c net.Conn, max int) (string, error) {
	buf := make([]byte, 0, max)
	chunk := make([]byte, 512)
	for len(buf) < max {
		n, err := c.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			if i := bytes.Index(buf, []byte("\r\n\r\n")); i >= 0 {
				return string(buf[:i]), nil
			}
		}
		if err != nil {
			if len(buf) > 0 {
				return string(buf), nil
			}
			return "", err
		}
	}
	return string(buf), nil
}

// ---- wire framing: 4-byte NetBIOS-session-style length prefix + raw SMB2 ----

func smbSend(c net.Conn, payload []byte) error {
	hdr := []byte{0, byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload))}
	_, err := c.Write(append(hdr, payload...))
	return err
}

func smbRecv(c net.Conn) ([]byte, error) {
	var hdr [4]byte
	if _, err := ioReadFull(c, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if n <= 0 || n > 1<<20 {
		return nil, fmt.Errorf("smb: bad frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := ioReadFull(c, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func ioReadFull(c net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := c.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// ---- SMB2 header + the two requests we need ----------------------------------

func smb2Header(cmd uint16, msgID uint64) []byte {
	h := make([]byte, 64)
	copy(h[0:4], []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(h[4:6], 64) // StructureSize
	binary.LittleEndian.PutUint16(h[12:14], cmd)
	binary.LittleEndian.PutUint16(h[14:16], 1) // CreditRequest
	binary.LittleEndian.PutUint64(h[24:32], msgID)
	return h
}

func smb2Negotiate(msgID uint64) []byte {
	h := smb2Header(0x0000, msgID) // SMB2 NEGOTIATE
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	body := make([]byte, 36)
	binary.LittleEndian.PutUint16(body[0:2], 36)
	binary.LittleEndian.PutUint16(body[2:4], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(body[4:6], 1) // SecurityMode: signing enabled
	var guid [16]byte
	rand.Read(guid[:])
	copy(body[8:24], guid[:])
	for _, d := range dialects {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], d)
		body = append(body, b[:]...)
	}
	return append(h, body...)
}

// smb2SessionSetup sends our SPNEGO-wrapped NTLM NEGOTIATE message as the
// security blob. We never complete authentication - we only need whatever
// CHALLENGE the server sends back in its reply, which already carries its
// computer/domain name in cleartext (MS-NLMP TargetInfo AV_PAIRs).
func smb2SessionSetup(msgID uint64) []byte {
	h := smb2Header(0x0001, msgID) // SMB2 SESSION_SETUP
	blob := spnegoNTLMNegotiate()
	body := make([]byte, 24)
	body[0], body[1] = 25, 0 // StructureSize=25 (2 bytes LE: 25,0)
	body[2] = 0              // Flags
	body[3] = 1              // SecurityMode: signing enabled
	// Capabilities(4)=0, Channel(4)=0 already zero
	binary.LittleEndian.PutUint16(body[12:14], uint16(64+24)) // SecurityBufferOffset
	binary.LittleEndian.PutUint16(body[14:16], uint16(len(blob)))
	// PreviousSessionId(8)=0, at body[16:24]
	return append(append(h, body...), blob...)
}

// spnegoNTLMNegotiate builds a minimal GSS-API/SPNEGO NegTokenInit carrying a
// bare NTLMSSP NEGOTIATE (type 1) message - the same wrapper every SMB/HTTP/
// LDAP NTLM client sends, built by hand (DER short-form lengths only; our
// token is well under 128 bytes so that's always valid here).
func spnegoNTLMNegotiate() []byte {
	ntlm := ntlmNegotiateMessage()

	oidNTLMSSP := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	mechTypesSeq := der(0x30, oidNTLMSSP)
	mechTypes := der(0xa0, mechTypesSeq)

	mechToken := der(0xa2, der(0x04, ntlm))

	negTokenInitBody := der(0x30, append(append([]byte{}, mechTypes...), mechToken...))
	negTokenInit := der(0xa0, negTokenInitBody)

	oidSPNEGO := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	inner := append(append([]byte{}, oidSPNEGO...), negTokenInit...)
	return der(0x60, inner)
}

// der wraps content in a DER tag+length (short form; content must be <128 bytes).
func der(tag byte, content []byte) []byte {
	if len(content) >= 128 {
		// Our tokens never get this big; fail loudly in a way that just
		// produces an unparsable request (server rejects it, we move on)
		// rather than silently emitting a corrupt length byte.
		return append([]byte{tag, 0xFF}, content...)
	}
	return append([]byte{tag, byte(len(content))}, content...)
}

func ntlmNegotiateMessage() []byte {
	const flags = 0x00000001 | 0x00000004 | 0x00000200 | 0x00008000 | 0x00080000 | 0x00800000 | 0x20000000 | 0x80000000
	m := make([]byte, 32)
	copy(m[0:8], []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(m[8:12], 1) // MessageType = NEGOTIATE
	binary.LittleEndian.PutUint32(m[12:16], uint32(flags))
	// DomainNameFields / WorkstationFields: all zero length, offset = 32
	binary.LittleEndian.PutUint32(m[20:24], 32)
	binary.LittleEndian.PutUint32(m[28:32], 32)
	return m
}

// ---- NTLM CHALLENGE parsing ---------------------------------------------------

var ntlmSig = []byte("NTLMSSP\x00")

// parseNTLMChallenge locates the NTLMSSP CHALLENGE message inside a raw
// SESSION_SETUP response (we don't bother parsing the surrounding SPNEGO/
// ASN.1 wrapper - we just search for the fixed signature, which is unique
// enough in this context not to need that) and reads its TargetInfo AV_PAIRs.
func parseNTLMChallenge(resp []byte) (name, domain string, err error) {
	i := bytes.Index(resp, ntlmSig)
	if i < 0 {
		return "", "", fmt.Errorf("smb: no NTLMSSP challenge in response")
	}
	m := resp[i:]
	if len(m) < 48 || binary.LittleEndian.Uint32(m[8:12]) != 2 {
		return "", "", fmt.Errorf("smb: not a CHALLENGE message")
	}
	tiLen := binary.LittleEndian.Uint16(m[40:42])
	tiOff := binary.LittleEndian.Uint32(m[44:48])
	if tiLen == 0 || int(tiOff)+int(tiLen) > len(m) {
		return "", "", fmt.Errorf("smb: no TargetInfo")
	}
	info := m[tiOff : int(tiOff)+int(tiLen)]

	var nbName, dnsName, dnsDomain string
	for p := 0; p+4 <= len(info); {
		avID := binary.LittleEndian.Uint16(info[p : p+2])
		avLen := int(binary.LittleEndian.Uint16(info[p+2 : p+4]))
		p += 4
		if avID == 0 || p+avLen > len(info) {
			break
		}
		val := utf16le(info[p : p+avLen])
		switch avID {
		case 0x0001:
			nbName = val
		case 0x0003:
			dnsName = val
		case 0x0004:
			dnsDomain = val
		}
		p += avLen
	}
	if dnsName != "" {
		return dnsName, dnsDomain, nil
	}
	return nbName, dnsDomain, nil
}

func utf16le(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}
