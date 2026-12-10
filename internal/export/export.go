// Package export writes the inventory as JSON, CSV and Graphviz DOT.
package export

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"topnet/internal/model"
)

func JSON(s *model.Snapshot, path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func ReadJSON(path string) (*model.Snapshot, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s model.Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func CSV(s *model.Snapshot, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	w.Write([]string{"ip", "name", "mac", "vendor", "type", "os", "os_detail", "ttl", "open_ports", "services", "subnet", "confirmed", "sources"})
	for _, h := range s.Hosts {
		var ports []string
		for _, p := range h.Ports {
			if p.State == "open" {
				ports = append(ports, strconv.Itoa(p.Port))
			}
		}
		sort.Strings(ports)
		w.Write([]string{h.PrimaryIP(), h.DisplayName(), h.MAC, h.Vendor, h.Type, h.OS, h.OSDetail, strconv.Itoa(h.TTL),
			strings.Join(ports, " "), strings.Join(h.Services, " "), h.Subnet, strconv.FormatBool(h.Confirmed), strings.Join(h.Sources, " ")})
	}
	w.Flush()
	return w.Error()
}

func FlowsCSV(s *model.Snapshot, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	w.Write([]string{"src", "dst", "proto", "port", "packets", "bytes"})
	for _, fl := range s.Flows {
		w.Write([]string{fl.Src, fl.Dst, fl.Proto, strconv.Itoa(fl.Port), strconv.Itoa(fl.Packets), strconv.Itoa(fl.Bytes)})
	}
	w.Flush()
	return w.Error()
}

// DOT writes a Graphviz file (render with: dot -Tsvg topology.dot -o topology.svg).
func DOT(s *model.Snapshot, path string) error {
	var b strings.Builder
	b.WriteString("graph topnet {\n  rankdir=TB; node [shape=box, style=rounded, fontname=Helvetica];\n")
	q := func(x string) string { return strconv.Quote(x) }
	for _, h := range s.Hosts {
		if !h.Confirmed {
			continue
		}
		label := h.DisplayName()
		if label == "" {
			label = h.PrimaryIP()
		}
		if label == "" {
			label = h.MAC
		}
		fmt.Fprintf(&b, "  %s [label=%s];\n", q(h.ID), q(label+"\n"+h.PrimaryIP()+"\n"+h.Type))
	}
	fmt.Fprintf(&b, "  %s [label=\"Internet\", shape=cloud];\n", q(model.InternetID))
	for _, l := range s.Links {
		fmt.Fprintf(&b, "  %s -- %s [label=%s];\n", q(l.A), q(l.B), q(l.Kind+" "+l.Label))
	}
	b.WriteString("}\n")
	return os.WriteFile(path, []byte(b.String()), 0o644)
}
