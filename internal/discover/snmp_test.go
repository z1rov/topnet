//go:build linux

package discover

import "testing"

func TestOIDRoundTrip(t *testing.T) {
	for _, o := range []string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.17.4.3.1.2", "1.0.8802.1.1.2.1.4.1.1.9", "1.3.6.1.4.1.9.9.46.1.3.1.1.4.1"} {
		_, v, _, ok := readTLV(encOID(o))
		if !ok || decOID(v) != o {
			t.Fatalf("round trip failed for %s -> %s", o, decOID(v))
		}
	}
}

func TestIntEncoding(t *testing.T) {
	for _, n := range []int64{0, 1, 127, 128, 255, 256, -1, -128, -129, 70000, 2147483647} {
		_, v, _, ok := readTLV(encInt(n))
		if !ok || decInt(v) != n {
			t.Fatalf("int %d -> %d", n, decInt(v))
		}
	}
}

func TestParseResponse(t *testing.T) {
	// build a fake GetResponse by hand: reuse the request encoder and flip the PDU tag
	req := snmpMsg(0xA0, "public", 42, []string{oidSysName}, 0, 0)
	// replace NULL value with an octet string "sw1" and PDU tag with 0xA2
	_, msg, _, _ := readTLV(req)
	_, _, msg, _ = readTLV(msg)
	_, _, msg, _ = readTLV(msg)
	_, pdu, _, _ := readTLV(msg)
	_, _, pdu, _ = readTLV(pdu)
	_, _, pdu, _ = readTLV(pdu)
	_, _, _, _ = readTLV(pdu)
	vb := tlv(0x30, append(encOID(oidSysName), tlv(0x04, []byte("sw1"))...))
	body := append(encInt(42), encInt(0)...)
	body = append(body, encInt(0)...)
	body = append(body, tlv(0x30, vb)...)
	resp := tlv(0x30, append(append(encInt(1), tlv(0x04, []byte("public"))...), tlv(0xA2, body)...))
	vbs, err := parseResp(resp, 42)
	if err != nil || len(vbs) != 1 || vbs[0].str() != "sw1" || vbs[0].OID != oidSysName {
		t.Fatalf("bad parse: %v %v", vbs, err)
	}
	if _, err := parseResp(resp, 43); err == nil {
		t.Fatal("expected request-id mismatch")
	}
}

func TestDNSQueryParse(t *testing.T) {
	q := buildQuery("_ipp._tcp.local", 12, true)
	if len(q) < 12+1+4+1+4+1+5+4 {
		t.Fatalf("query too short: %d", len(q))
	}
}
