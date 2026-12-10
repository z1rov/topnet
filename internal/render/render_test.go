package render

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"topnet/internal/classify"
	"topnet/internal/model"
)

func sample() *model.Snapshot {
	inv := model.NewInventory()
	inv.Meta.Networks = []string{"192.168.1.0/24", "10.10.0.0/24"}
	inv.Meta.Title = "Sample office"
	inv.Meta.Finished = time.Now()
	add := func(ip, mac string, fn func(h *model.Host)) string {
		return inv.UpdateIP(ip, mac, "arp", func(h *model.Host) {
			h.Subnet = "192.168.1.0/24"
			if len(ip) > 3 && ip[:3] == "10." {
				h.Subnet = "10.10.0.0/24"
			}
			if fn != nil {
				fn(h)
			}
		})
	}
	self := add("192.168.1.10", "aa:bb:cc:00:00:10", func(h *model.Host) { h.Self = true; h.AddName("scanner"); h.OS = "linux" })
	gw := add("192.168.1.1", "00:00:0c:00:00:01", func(h *model.Host) { h.Gateway = true; h.AddName("fw-edge"); h.SysDescr = "FortiGate 60F" })
	rt := add("10.10.0.1", "", func(h *model.Host) { h.AddService("traceroute-hop"); h.AddName("core-rtr") })
	sw1 := add("192.168.1.2", "00:00:0c:00:00:02", func(h *model.Host) { h.SysName = "sw-floor1"; h.SysDescr = "Cisco switch" })
	sw2 := add("192.168.1.3", "", func(h *model.Host) { h.SysName = "sw-floor2"; h.SysDescr = "HP ProCurve switch" })
	add("192.168.1.4", "", func(h *model.Host) { h.AddName("ap-lobby"); h.SysDescr = "UniFi AP" })
	inv.AddLink(model.Link{A: self, B: gw, Kind: "gateway"})
	inv.AddLink(model.Link{A: gw, B: rt, Kind: "route"})
	inv.AddLink(model.Link{A: sw1, B: sw2, Kind: "lldp"})
	inv.AddLink(model.Link{A: gw, B: model.InternetID, Kind: "route"})
	for i := 0; i < 14; i++ {
		ip := fmt.Sprintf("192.168.1.%d", 20+i)
		id := add(ip, fmt.Sprintf("00:11:22:33:44:%02x", i), func(h *model.Host) {
			switch i % 7 {
			case 0:
				h.TTL = 128
				h.AddName(fmt.Sprintf("DESKTOP-%02d", i))
				h.AddPort(model.Port{Proto: "tcp", Port: 445, State: "open"})
			case 1:
				h.TTL = 64
				h.AddName(fmt.Sprintf("srv-app%d", i))
				h.AddPort(model.Port{Proto: "tcp", Port: 22, State: "open"})
				h.AddPort(model.Port{Proto: "tcp", Port: 443, State: "open"})
			case 2:
				h.AddPort(model.Port{Proto: "tcp", Port: 9100, State: "open"})
			case 3:
				h.AddPort(model.Port{Proto: "tcp", Port: 554, State: "open"})
			case 4:
				h.Vendor = "Randomized MAC"
			case 5:
				h.Vendor = "VMware"
			case 6:
				h.TTL = 64
			}
		})
		if i < 8 {
			inv.AddLink(model.Link{A: sw1, B: id, Kind: "l2", Label: "Gi1/0/1"})
		} else if i < 11 {
			inv.AddLink(model.Link{A: sw2, B: id, Kind: "l2"})
		}
	}
	for i := 0; i < 5; i++ {
		add(fmt.Sprintf("10.10.0.%d", 50+i), "", func(h *model.Host) { h.TTL = 128 })
	}
	inv.UpdateIP("192.168.1.99", "", "dns-ptr", func(h *model.Host) { h.AddName("ghost"); h.Subnet = "192.168.1.0/24" })
	inv.Each(func(h *model.Host) { classify.Apply(h) })
	return inv.Snapshot()
}

func TestSample(t *testing.T) {
	out := filepath.Join(t.TempDir(), "sample.png")
	if err := PNG(sample(), out, Options{ShowUnconfirmed: true, ShowPorts: true}); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(out); err != nil || st.Size() < 10000 {
		t.Fatalf("png missing or too small: %v", err)
	}
}
