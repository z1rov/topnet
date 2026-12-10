# topnet 

```mermaid
flowchart LR
    A[target network] -->|scan| B(topnet)
    B --> C[network-map.excalidraw]
    B --> D[network-map.png]
    B --> E["Summary.md + &lt;subnet&gt;/*.md"]
    B --> F["~/.topnet/inventories/*.json"]
```

## Build

```bash
go build -trimpath -ldflags "-s -w" -o topnet ./cmd/topnet
```

## Commands

| Command | What it does |
|---|---|
| `topnet scan` | scan and generate diagram + notes |
| `topnet render` | redraw the PNG from a previous `inventory.json` |
| `topnet ifaces` | list network interfaces |
| `topnet version` | version |

## Most used flags

| Flag | What for |
|---|---|
| `-targets` | CIDR/IP/range/@file |
| `-out <path>` | output directory (Obsidian vault) |
| `-level` | 1 passive · 2 +ARP/ICMP/mDNS · 3 +ports/NetBIOS · 4 +SNMP/traceroute |
| `-ports` | `common` \| `quick` \| `none` \| custom list |
| `-profile` | `paranoid` \| `gentle` \| `normal` \| `fast` |
| `-socks5 <host:port>` | pivot the scan through a SOCKS5 tunnel |
| `-socks5-timeout` / `-socks5-workers` | timeout and parallelism through the tunnel |
| `-self-ip` | your IP shown as "Attacker machine" in the diagram |
| `-pivot-ips near,far` | pivot IPs (your side, remote side) |
| `-resume` | continue on the same `-out` (builds on what's already scanned) |
| `-extra` | also write hosts.csv/flows.csv/topology.dot |
| `-no-png` | skip the PNG |
| `-q` / `-v` | quiet / verbose |

## The usual command

```bash
./topnet scan -targets 172.16.8.0/24 -socks5 127.0.0.1:1080 \
  -self-ip 10.10.14.23 -out <path> \
  -pivot-ips 10.129.229.147,172.16.8.120 \
  -ports quick -profile fast -socks5-timeout 3s -socks5-workers 25
```
