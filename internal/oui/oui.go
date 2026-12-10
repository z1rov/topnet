// Package oui maps MAC prefixes to vendor names. A tiny built-in table covers
// virtualisation and a few common vendors; a full database is loaded
// automatically from the usual Linux locations (ieee-data, nmap, wireshark)
// or from a file passed with -oui.
package oui

import (
	"bufio"
	"os"
	"strings"
	"sync"
)

var (
	mu    sync.RWMutex
	table = map[string]string{ // only prefixes I am certain about; load a full DB for real vendor coverage
		"005056": "VMware", "000c29": "VMware", "000569": "VMware", "001c14": "VMware",
		"080027": "VirtualBox", "525400": "QEMU/KVM", "00155d": "Microsoft Hyper-V", "00163e": "Xen",
		"b827eb": "Raspberry Pi", "dca632": "Raspberry Pi", "e45f01": "Raspberry Pi", "d83add": "Raspberry Pi",
		"000c42": "MikroTik", "00000c": "Cisco", "00e04c": "Realtek", "0017f2": "Apple",
	}
)

var autoPaths = []string{
	"/usr/share/ieee-data/oui.txt", "/var/lib/ieee-data/oui.txt",
	"/usr/share/nmap/nmap-mac-prefixes", "/usr/share/wireshark/manuf",
	"/usr/share/misc/oui.txt", "/etc/manuf",
}

// AutoLoad tries the well-known locations and returns how many prefixes were loaded.
func AutoLoad() int {
	for _, p := range autoPaths {
		if n, err := Load(p); err == nil && n > 100 {
			return n
		}
	}
	return 0
}

// Load parses IEEE oui.txt, nmap-mac-prefixes or Wireshark manuf files.
func Load(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	add := func(prefix, vendor string) {
		prefix = strings.ToLower(strings.NewReplacer("-", "", ":", "").Replace(strings.TrimSpace(prefix)))
		vendor = strings.TrimSpace(vendor)
		if len(prefix) != 6 || vendor == "" {
			return
		}
		mu.Lock()
		table[prefix] = vendor
		mu.Unlock()
		n++
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' || line[0] == ' ' && !strings.Contains(line, "(hex)") {
			continue
		}
		if i := strings.Index(line, "(hex)"); i > 0 {
			add(line[:i], line[i+5:])
			continue
		}
		if strings.Contains(line, "(base 16)") {
			continue
		}
		if strings.Contains(line, "\t") {
			p := strings.Split(line, "\t")
			if len(p) >= 2 && !strings.Contains(p[0], "/") {
				v := p[1]
				if len(p) >= 3 && strings.TrimSpace(p[2]) != "" {
					v = p[2]
				}
				add(p[0], v)
			}
			continue
		}
		if p := strings.SplitN(line, " ", 2); len(p) == 2 {
			add(p[0], p[1])
		}
	}
	return n, sc.Err()
}

// Lookup returns the vendor for a normalised MAC (aa:bb:cc:dd:ee:ff), "" if unknown.
func Lookup(mac string) string {
	if len(mac) < 8 {
		return ""
	}
	key := strings.ReplaceAll(strings.ToLower(mac[:8]), ":", "")
	mu.RLock()
	v := table[key]
	mu.RUnlock()
	if v != "" {
		return v
	}
	if b := hexByte(mac[:2]); b&0x02 != 0 {
		return "Randomized MAC"
	}
	return ""
}

func hexByte(s string) int {
	v := 0
	for _, c := range s {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= int(c - '0')
		case c >= 'a' && c <= 'f':
			v |= int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= int(c-'A') + 10
		}
	}
	return v
}
