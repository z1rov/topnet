// Package model holds the in-memory inventory (hosts, links, flows) that every
// discovery method writes into. It is safe for concurrent use.
package model

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// InternetID is the pseudo-node used for "everything outside the LAN".
const InternetID = "internet"

// Port is one observed TCP/UDP port on a host.
type Port struct {
	Proto  string `json:"proto"`
	Port   int    `json:"port"`
	State  string `json:"state"` // open | closed | filtered
	Banner string `json:"banner,omitempty"`
}

// Host is one device. The ID is the primary IP when known, otherwise
// "mac:aa:bb:..." or "name:xxx" for devices only seen through LLDP/STP/CDP.
type Host struct {
	ID          string    `json:"id"`
	IPs         []string  `json:"ips,omitempty"`
	MAC         string    `json:"mac,omitempty"`
	Vendor      string    `json:"vendor,omitempty"`
	Names       []string  `json:"names,omitempty"`
	OS          string    `json:"os,omitempty"`   // windows | linux | macos | ios | android | network | embedded | unknown
	Type        string    `json:"type,omitempty"` // pc | server | dc | router | firewall | switch | ap | printer | camera | phone | vm | iot | unknown
	OSDetail    string    `json:"os_detail,omitempty"`
	Domain      string    `json:"domain,omitempty"` // AD/Windows domain or Samba workgroup - kept separate from OSDetail so the diagram can show "Windows" and the domain as two distinct lines instead of "Windows (DOMAIN)"
	TTL         int       `json:"ttl,omitempty"`
	Ports       []Port    `json:"ports,omitempty"`
	Services    []string  `json:"services,omitempty"`
	SysDescr    string    `json:"sys_descr,omitempty"`
	SysName     string    `json:"sys_name,omitempty"`
	SysServices int       `json:"sys_services,omitempty"`
	Sources     []string  `json:"sources"`
	Subnet      string    `json:"subnet,omitempty"`
	Gateway     bool      `json:"gateway,omitempty"`
	Self        bool      `json:"self,omitempty"`
	Confirmed   bool      `json:"confirmed"`
	Label       string    `json:"label,omitempty"` // admin override
	Locked      bool      `json:"locked,omitempty"`
	FirstSeen   time.Time `json:"first_seen"`
}

// weakSources only say "a name/lease exists", not "the device is alive".
var weakSources = map[string]bool{"dns-ptr": true, "dhcp-lease": true, "import": true}

func addUnique(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func (h *Host) AddSource(s string) {
	h.Sources = addUnique(h.Sources, s)
	base := s
	if i := strings.IndexByte(s, ':'); i > 0 {
		base = s[:i]
	}
	if !weakSources[base] {
		h.Confirmed = true
	}
}

func (h *Host) AddName(n string) {
	n = strings.TrimSpace(strings.TrimSuffix(n, "."))
	if n == "" || n == "localhost" {
		return
	}
	h.Names = addUnique(h.Names, n)
}
func (h *Host) AddIP(ip string)     { h.IPs = addUnique(h.IPs, ip) }
func (h *Host) AddService(s string) { h.Services = addUnique(h.Services, s) }
func (h *Host) SetMAC(m string) {
	if m = NormMAC(m); m != "" && h.MAC == "" {
		h.MAC = m
	}
}

// AddPort records or upgrades a port state (open beats closed beats filtered).
func (h *Host) AddPort(p Port) {
	rank := map[string]int{"filtered": 0, "closed": 1, "open": 2}
	for i := range h.Ports {
		if h.Ports[i].Proto == p.Proto && h.Ports[i].Port == p.Port {
			if rank[p.State] > rank[h.Ports[i].State] {
				h.Ports[i].State = p.State
			}
			if p.Banner != "" {
				h.Ports[i].Banner = p.Banner
			}
			return
		}
	}
	h.Ports = append(h.Ports, p)
}

func (h *Host) HasOpen(proto string, port int) bool {
	for _, p := range h.Ports {
		if p.Proto == proto && p.Port == port && p.State == "open" {
			return true
		}
	}
	return false
}

func (h *Host) HasService(prefix string) bool {
	for _, s := range h.Services {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func (h *Host) PrimaryIP() string {
	if len(h.IPs) > 0 {
		return h.IPs[0]
	}
	return ""
}

// DisplayName is the best human label for the host.
func (h *Host) DisplayName() string {
	switch {
	case h.Label != "":
		return h.Label
	case h.SysName != "":
		return h.SysName
	case len(h.Names) > 0:
		return h.Names[0]
	}
	return ""
}

// Link is a topology edge between two host IDs.
type Link struct {
	A     string `json:"a"`
	B     string `json:"b"`
	Kind  string `json:"kind"` // l2 | lldp | route | gateway
	Label string `json:"label,omitempty"`
}

// Flow is aggregated passive traffic between two IPs ("internet" for public IPs).
type Flow struct {
	Src     string `json:"src"`
	Dst     string `json:"dst"`
	Proto   string `json:"proto"`
	Port    int    `json:"port,omitempty"`
	Packets int    `json:"packets"`
	Bytes   int    `json:"bytes"`
}

// FDBEntry is one row of a switch forwarding table (MAC -> port).
type FDBEntry struct {
	Switch string `json:"switch"`
	Port   string `json:"port"`
	MAC    string `json:"mac"`
}

// Meta describes the run that produced the inventory.
type Meta struct {
	Tool      string    `json:"tool"`
	Started   time.Time `json:"started"`
	Finished  time.Time `json:"finished"`
	Level     int       `json:"level,omitempty"`
	Profile   string    `json:"profile,omitempty"`
	Phases    []string  `json:"phases,omitempty"`
	Gateway   string    `json:"gateway,omitempty"`
	Interface []string  `json:"interfaces,omitempty"`
	Networks  []string  `json:"networks,omitempty"`
	Title     string    `json:"title,omitempty"`
	SelfIP    string    `json:"self_ip,omitempty"` // the scanning machine's own address, for the -socks5 pivot-chain diagram
	Pivots    []Pivot   `json:"pivots,omitempty"`
}

// Pivot records one -socks5 pivot path used across one or more scan runs
// against this same -out directory, and every subnet reached through it -
// a target network can be added to an existing entry by a later -resume run
// through the same proxy/near/far combo instead of needing its own pivot,
// which is exactly what a route already open to a second subnet lets you do.
type Pivot struct {
	ProxyAddr string   `json:"proxy_addr"`
	SelfIP    string   `json:"self_ip,omitempty"`
	NearIP    string   `json:"near_ip,omitempty"`
	FarIP     string   `json:"far_ip,omitempty"`
	Networks  []string `json:"networks,omitempty"`
}

// Snapshot is the serialisable form of an inventory.
type Snapshot struct {
	Meta  Meta       `json:"meta"`
	Hosts []*Host    `json:"hosts"`
	Links []Link     `json:"links"`
	Flows []Flow     `json:"flows"`
	FDB   []FDBEntry `json:"fdb,omitempty"`
}

// Inventory is the shared, mutex-protected store.
type Inventory struct {
	mu     sync.Mutex
	hosts  map[string]*Host
	ipIdx  map[string]string
	macIdx map[string]string
	links  map[string]Link
	flows  map[string]*Flow
	fdb    map[string]FDBEntry
	Meta   Meta
}

func NewInventory() *Inventory {
	return &Inventory{
		hosts: map[string]*Host{}, ipIdx: map[string]string{}, macIdx: map[string]string{},
		links: map[string]Link{}, flows: map[string]*Flow{}, fdb: map[string]FDBEntry{},
		Meta: Meta{Tool: "topnet"},
	}
}

// NormMAC returns aa:bb:cc:dd:ee:ff or "" when invalid/zero/broadcast.
func NormMAC(m string) string {
	m = strings.ToLower(strings.TrimSpace(m))
	m = strings.NewReplacer("-", ":", ".", "").Replace(m)
	if len(m) == 12 && !strings.Contains(m, ":") {
		var b strings.Builder
		for i := 0; i < 12; i += 2 {
			if i > 0 {
				b.WriteByte(':')
			}
			b.WriteString(m[i : i+2])
		}
		m = b.String()
	}
	if len(m) != 17 || m == "00:00:00:00:00:00" || m == "ff:ff:ff:ff:ff:ff" {
		return ""
	}
	return m
}

func (inv *Inventory) newHost(id string) *Host {
	h := &Host{ID: id, FirstSeen: time.Now()}
	inv.hosts[id] = h
	return h
}

// UpdateIP finds-or-creates the host owning ip and runs fn under the lock.
// A non-empty mac is stored on the host (we never merge two IPs by MAC, since
// proxy-ARP gateways answer for many IPs with one MAC). Returns the host ID.
func (inv *Inventory) UpdateIP(ip, mac, source string, fn func(h *Host)) string {
	if _, err := netip.ParseAddr(ip); err != nil {
		return ""
	}
	inv.mu.Lock()
	defer inv.mu.Unlock()
	id, ok := inv.ipIdx[ip]
	var h *Host
	if ok {
		h = inv.hosts[id]
	} else {
		// adopt a MAC-only host created earlier via LLDP/STP/CDP
		if m := NormMAC(mac); m != "" {
			if mid, ok2 := inv.macIdx[m]; ok2 && inv.hosts[mid] != nil && len(inv.hosts[mid].IPs) == 0 {
				h = inv.hosts[mid]
			}
		}
		if h == nil {
			h = inv.newHost(ip)
		}
		h.AddIP(ip)
		inv.ipIdx[ip] = h.ID
	}
	if m := NormMAC(mac); m != "" {
		h.SetMAC(m)
		if _, ok := inv.macIdx[m]; !ok {
			inv.macIdx[m] = h.ID
		}
	}
	if source != "" {
		h.AddSource(source)
	}
	if fn != nil {
		fn(h)
	}
	return h.ID
}

// UpdateMAC finds-or-creates a host by MAC (used for LLDP/STP/FDB-only devices).
func (inv *Inventory) UpdateMAC(mac, source string, fn func(h *Host)) string {
	m := NormMAC(mac)
	if m == "" {
		return ""
	}
	inv.mu.Lock()
	defer inv.mu.Unlock()
	var h *Host
	if id, ok := inv.macIdx[m]; ok {
		h = inv.hosts[id]
	} else {
		h = inv.newHost("mac:" + m)
		h.SetMAC(m)
		inv.macIdx[m] = h.ID
	}
	if source != "" {
		h.AddSource(source)
	}
	if fn != nil {
		fn(h)
	}
	return h.ID
}

// UpdateName finds-or-creates a host by (system) name when nothing else is known.
func (inv *Inventory) UpdateName(name, source string, fn func(h *Host)) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	id := "name:" + strings.ToLower(name)
	inv.mu.Lock()
	defer inv.mu.Unlock()
	for _, h := range inv.hosts {
		if strings.EqualFold(h.SysName, name) {
			id = h.ID
			break
		}
	}
	h := inv.hosts[id]
	if h == nil {
		h = inv.newHost(id)
		h.SysName = name
	}
	if source != "" {
		h.AddSource(source)
	}
	if fn != nil {
		fn(h)
	}
	return h.ID
}

// With runs fn on the host with this ID under the lock.
func (inv *Inventory) With(id string, fn func(h *Host)) {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	if h := inv.hosts[id]; h != nil {
		fn(h)
	}
}

func (inv *Inventory) IDByIP(ip string) (string, bool) {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	id, ok := inv.ipIdx[ip]
	return id, ok
}

func (inv *Inventory) IDByMAC(mac string) (string, bool) {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	id, ok := inv.macIdx[NormMAC(mac)]
	return id, ok
}

// KnownIP reports whether any method has seen this IP.
func (inv *Inventory) KnownIP(ip string) bool { _, ok := inv.IDByIP(ip); return ok }

// ConfirmedIP reports whether the IP was confirmed alive (not just listed in DNS/DHCP).
func (inv *Inventory) ConfirmedIP(ip string) bool {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	if id, ok := inv.ipIdx[ip]; ok {
		return inv.hosts[id].Confirmed
	}
	return false
}

// Counts returns (total hosts, confirmed hosts).
func (inv *Inventory) Counts() (int, int) {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	c := 0
	for _, h := range inv.hosts {
		if h.Confirmed {
			c++
		}
	}
	return len(inv.hosts), c
}

// Each runs fn on every host under the lock (fn may mutate).
func (inv *Inventory) Each(fn func(h *Host)) {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	for _, h := range inv.hosts {
		fn(h)
	}
}

func (inv *Inventory) AddLink(l Link) {
	if l.A == "" || l.B == "" || l.A == l.B {
		return
	}
	a, b := l.A, l.B
	if a > b {
		a, b = b, a
	}
	key := a + "|" + b + "|" + l.Kind
	inv.mu.Lock()
	defer inv.mu.Unlock()
	if _, ok := inv.links[key]; !ok {
		inv.links[key] = l
	}
}

func (inv *Inventory) AddFlow(f Flow) {
	key := f.Src + ">" + f.Dst + "|" + f.Proto + "|" + strconv.Itoa(f.Port)
	inv.mu.Lock()
	defer inv.mu.Unlock()
	if ex, ok := inv.flows[key]; ok {
		ex.Packets += f.Packets
		ex.Bytes += f.Bytes
		return
	}
	cp := f
	inv.flows[key] = &cp
}

func (inv *Inventory) AddFDB(e FDBEntry) {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	inv.fdb[e.Switch+"|"+e.Port+"|"+e.MAC] = e
}

func cloneHost(h *Host) *Host {
	c := *h
	c.IPs = append([]string(nil), h.IPs...)
	c.Names = append([]string(nil), h.Names...)
	c.Ports = append([]Port(nil), h.Ports...)
	c.Services = append([]string(nil), h.Services...)
	c.Sources = append([]string(nil), h.Sources...)
	return &c
}

func sortKey(h *Host) string {
	if ip := h.PrimaryIP(); ip != "" {
		if a, err := netip.ParseAddr(ip); err == nil && a.Is4() {
			b := a.As4()
			return "0" + string(b[:])
		}
	}
	return "1" + h.ID
}

// Snapshot returns a deep, sorted copy.
func (inv *Inventory) Snapshot() *Snapshot {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	s := &Snapshot{Meta: inv.Meta}
	for _, h := range inv.hosts {
		s.Hosts = append(s.Hosts, cloneHost(h))
	}
	sort.Slice(s.Hosts, func(i, j int) bool { return sortKey(s.Hosts[i]) < sortKey(s.Hosts[j]) })
	for _, l := range inv.links {
		s.Links = append(s.Links, l)
	}
	sort.Slice(s.Links, func(i, j int) bool {
		return s.Links[i].A+s.Links[i].B+s.Links[i].Kind < s.Links[j].A+s.Links[j].B+s.Links[j].Kind
	})
	for _, f := range inv.flows {
		s.Flows = append(s.Flows, *f)
	}
	sort.Slice(s.Flows, func(i, j int) bool { return s.Flows[i].Packets > s.Flows[j].Packets })
	for _, e := range inv.fdb {
		s.FDB = append(s.FDB, e)
	}
	sort.Slice(s.FDB, func(i, j int) bool {
		return s.FDB[i].Switch+s.FDB[i].Port+s.FDB[i].MAC < s.FDB[j].Switch+s.FDB[j].Port+s.FDB[j].MAC
	})
	return s
}

// Load replaces the inventory content with a snapshot (used by resume/render).
func (inv *Inventory) Load(s *Snapshot) {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	inv.Meta = s.Meta
	inv.hosts = map[string]*Host{}
	inv.ipIdx = map[string]string{}
	inv.macIdx = map[string]string{}
	inv.links = map[string]Link{}
	inv.flows = map[string]*Flow{}
	inv.fdb = map[string]FDBEntry{}
	for _, h := range s.Hosts {
		c := cloneHost(h)
		inv.hosts[c.ID] = c
		for _, ip := range c.IPs {
			inv.ipIdx[ip] = c.ID
		}
		if c.MAC != "" {
			if _, ok := inv.macIdx[c.MAC]; !ok {
				inv.macIdx[c.MAC] = c.ID
			}
		}
	}
	for _, l := range s.Links {
		a, b := l.A, l.B
		if a > b {
			a, b = b, a
		}
		inv.links[a+"|"+b+"|"+l.Kind] = l
	}
	for _, f := range s.Flows {
		cp := f
		inv.flows[f.Src+">"+f.Dst+"|"+f.Proto+"|"+strconv.Itoa(f.Port)] = &cp
	}
	for _, e := range s.FDB {
		inv.fdb[e.Switch+"|"+e.Port+"|"+e.MAC] = e
	}
}
