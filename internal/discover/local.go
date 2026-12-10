//go:build linux

package discover

import (
	"net/netip"
	"os"
	"strings"

	"topnet/internal/logx"
	"topnet/internal/model"
	"topnet/internal/netutil"
	"topnet/internal/oui"
)

// Local records this machine, the default gateway, other routers named in the
// routing table and everything already in the kernel ARP cache. Sends nothing.
func Local(e *Env) error {
	selfMAC := ""
	if e.Iface != nil {
		selfMAC = e.Iface.HardwareAddr.String()
	}
	host, _ := os.Hostname()
	selfID := e.Inv.UpdateIP(e.Self.String(), selfMAC, "local", func(h *model.Host) {
		h.Self = true
		h.AddName(host)
		h.OS = "linux"
		h.OSDetail = "this scanner"
		h.Vendor = oui.Lookup(model.NormMAC(selfMAC))
	})
	gwID := ""
	seenGW := map[netip.Addr]bool{}
	for _, r := range netutil.Routes() {
		if !r.Gateway.IsValid() || seenGW[r.Gateway] {
			continue
		}
		seenGW[r.Gateway] = true
		isDefault := r.Dest.Bits() == 0
		id := e.Inv.UpdateIP(r.Gateway.String(), "", "route-table", func(h *model.Host) {
			h.AddService("routes-traffic")
			if isDefault {
				h.Gateway = true
			}
		})
		if isDefault && gwID == "" {
			gwID = id
		}
		e.Inv.AddLink(model.Link{A: selfID, B: id, Kind: "gateway", Label: "next hop"})
	}
	if gwID != "" {
		e.Inv.Meta.Gateway = gwID
	}
	n := 0
	for _, a := range netutil.ARPCache() {
		if e.Iface != nil && a.Iface != e.Iface.Name {
			continue
		}
		e.Inv.UpdateIP(a.IP.String(), a.MAC, "arp-cache", nil)
		n++
	}
	logx.Infof("local: self=%s gateway=%s, %d entries in kernel ARP cache", e.Self, strings.TrimPrefix(gwID, ""), n)
	return nil
}
