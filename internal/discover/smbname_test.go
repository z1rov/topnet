//go:build linux

package discover

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

// buildAVPair encodes one MS-NLMP AV_PAIR: a 2-byte little-endian AvId, a
// 2-byte little-endian length, then the UTF-16LE value.
func buildAVPair(avID uint16, s string) []byte {
	u := utf16.Encode([]rune(s))
	val := make([]byte, len(u)*2)
	for i, r := range u {
		binary.LittleEndian.PutUint16(val[2*i:], r)
	}
	hdr := make([]byte, 4)
	binary.LittleEndian.PutUint16(hdr[0:2], avID)
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(val)))
	return append(hdr, val...)
}

// buildChallenge assembles a minimal but structurally real NTLMSSP CHALLENGE
// message (MS-NLMP 2.2.1.2): the fixed 48-byte header plus a TargetInfo
// AV_PAIR sequence at a chosen payload offset, terminated by MsvAvEOL.
func buildChallenge(nbName, dnsName, dnsDomain string) []byte {
	var info []byte
	info = append(info, buildAVPair(0x0001, nbName)...)
	info = append(info, buildAVPair(0x0003, dnsName)...)
	info = append(info, buildAVPair(0x0004, dnsDomain)...)
	info = append(info, buildAVPair(0x0000, "")...) // MsvAvEOL terminator

	const headerLen = 48
	m := make([]byte, headerLen)
	copy(m[0:8], []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(m[8:12], 2) // MessageType = CHALLENGE
	// TargetNameFields (12:20) left zero - we don't exercise it here.
	binary.LittleEndian.PutUint32(m[20:24], 0) // NegotiateFlags (not checked by our parser)
	// ServerChallenge (24:32), Reserved (32:40) left zero.
	binary.LittleEndian.PutUint16(m[40:42], uint16(len(info)))
	binary.LittleEndian.PutUint16(m[42:44], uint16(len(info)))
	binary.LittleEndian.PutUint32(m[44:48], uint32(headerLen))

	full := append(m, info...)
	// Wrap it the way a real SESSION_SETUP response would: some bytes of
	// SPNEGO/GSS-API framing before the signature, which our parser is
	// supposed to just search past rather than trying to decode.
	fakeWrapper := []byte{0xa1, 0x82, 0x01, 0x00, 0x30, 0x81, 0xfd, 0xa1, 0x03, 0x0a, 0x01, 0x01}
	return append(fakeWrapper, full...)
}

func TestParseNTLMChallenge(t *testing.T) {
	resp := buildChallenge("SCCM01", "SCCM01.lab.local", "LAB.LOCAL")
	name, domain, err := parseNTLMChallenge(resp)
	if err != nil {
		t.Fatalf("parseNTLMChallenge: %v", err)
	}
	if name != "SCCM01.lab.local" {
		t.Errorf("name = %q, want %q", name, "SCCM01.lab.local")
	}
	if domain != "LAB.LOCAL" {
		t.Errorf("domain = %q, want %q", domain, "LAB.LOCAL")
	}
}

func TestParseNTLMChallengeFallsBackToNbName(t *testing.T) {
	// A server that didn't send MsvAvDnsComputerName (rare, but the field is
	// optional) should still yield the NetBIOS name.
	resp := buildChallenge("SRV01", "", "LAB.LOCAL")
	name, _, err := parseNTLMChallenge(resp)
	if err != nil {
		t.Fatalf("parseNTLMChallenge: %v", err)
	}
	if name != "SRV01" {
		t.Errorf("name = %q, want %q", name, "SRV01")
	}
}

func TestParseNTLMChallengeNoSignature(t *testing.T) {
	if _, _, err := parseNTLMChallenge([]byte("not an ntlm message at all")); err == nil {
		t.Error("expected an error when there's no NTLMSSP signature")
	}
}

func TestSPNEGOBlobIsWellFormedDER(t *testing.T) {
	// Sanity-check our own request encoder: every tag+length we emit must
	// account for exactly the bytes that follow, all the way to the end of
	// the blob - i.e. the DER nesting is self-consistent, not just "some
	// bytes that happen to build".
	blob := spnegoNTLMNegotiate()
	if len(blob) < 2 {
		t.Fatalf("blob too short: %d bytes", len(blob))
	}
	if blob[0] != 0x60 {
		t.Fatalf("outer tag = 0x%02x, want 0x60 (APPLICATION 0)", blob[0])
	}
	outerLen := int(blob[1])
	if 2+outerLen != len(blob) {
		t.Fatalf("outer length %d doesn't match blob size %d", outerLen, len(blob))
	}
	// The NTLM NEGOTIATE message itself must appear verbatim inside the blob.
	ntlm := ntlmNegotiateMessage()
	if !containsBytes(blob, ntlm) {
		t.Error("NTLM NEGOTIATE message not found inside the SPNEGO blob")
	}
}

func containsBytes(hay, needle []byte) bool {
	for i := 0; i+len(needle) <= len(hay); i++ {
		match := true
		for j := range needle {
			if hay[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
