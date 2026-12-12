package protocols

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

// L2Record represents a Layer 2 ARP, LLDP, or CDP discovery record.
type L2Record struct {
	LocalIP      string `json:"local_ip"`
	RemoteDevice string `json:"remote_device"`
	RemotePort   string `json:"remote_port,omitempty"`
	VLANID       int    `json:"vlan_id,omitempty"`
	MACAddress   string `json:"mac_address,omitempty"`
	Proto        string `json:"proto"` // "arp", "lldp", "cdp"
}

var (
	reIPv4 = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reMAC  = regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b`)
)

// ParseL2Text parses passive/imported ARP tables or switch neighbor summaries (ARP/LLDP/CDP).
func ParseL2Text(text string) []L2Record {
	var records []L2Record
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		lower := strings.ToLower(line)
		// Structured key=value or CSV-like LLDP/CDP lines:
		// e.g. "lldp local=10.10.1.5 switch=OT-SW01 port=Gi1/0/4 vlan=20 mac=00:11:22:33:44:55"
		if strings.Contains(lower, "switch=") || strings.Contains(lower, "vlan=") || strings.HasPrefix(lower, "lldp") || strings.HasPrefix(lower, "cdp") {
			rec := parseKVNeighborLine(line)
			if rec.LocalIP != "" || rec.RemoteDevice != "" {
				records = append(records, rec)
				continue
			}
		}

		// Standard ARP output (`arp -a` or `/proc/net/arp`)
		ip := reIPv4.FindString(line)
		mac := reMAC.FindString(line)
		if ip != "" && mac != "" {
			macNorm := strings.ToLower(strings.ReplaceAll(mac, "-", ":"))
			records = append(records, L2Record{
				LocalIP:      ip,
				RemoteDevice: "arp-neighbor",
				MACAddress:   macNorm,
				Proto:        "arp",
			})
		}
	}
	return records
}

func parseKVNeighborLine(line string) L2Record {
	rec := L2Record{Proto: "lldp"}
	for _, tok := range strings.Fields(line) {
		low := strings.ToLower(tok)
		if low == "cdp" {
			rec.Proto = "cdp"
			continue
		}
		if low == "lldp" {
			rec.Proto = "lldp"
			continue
		}
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(k) {
		case "local", "ip", "host":
			rec.LocalIP = v
		case "switch", "device", "remote":
			rec.RemoteDevice = v
		case "port", "if":
			rec.RemotePort = v
		case "mac":
			rec.MACAddress = strings.ToLower(strings.ReplaceAll(v, "-", ":"))
		case "vlan":
			_, _ = fmt.Sscanf(v, "%d", &rec.VLANID)
		case "proto":
			rec.Proto = strings.ToLower(v)
		}
	}
	return rec
}

// ParseLLDPFrame decodes a raw IEEE 802.1AB LLDP TLV payload (excluding Ethernet header).
func ParseLLDPFrame(payload []byte) (*L2Record, error) {
	if len(payload) < 4 {
		return nil, fmt.Errorf("lldp: frame too short")
	}
	rec := &L2Record{Proto: "lldp"}
	pos := 0
	for pos+2 <= len(payload) {
		hdr := binary.BigEndian.Uint16(payload[pos : pos+2])
		tlvType := hdr >> 9
		tlvLen := int(hdr & 0x01ff)
		pos += 2
		if tlvType == 0 { // End of LLDPDU
			break
		}
		if pos+tlvLen > len(payload) {
			break
		}
		val := payload[pos : pos+tlvLen]
		pos += tlvLen

		switch tlvType {
		case 1: // Chassis ID
			if len(val) == 7 && val[0] == 4 { // MAC address subtype
				rec.MACAddress = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
					val[1], val[2], val[3], val[4], val[5], val[6])
			}
		case 2: // Port ID
			if len(val) > 1 {
				rec.RemotePort = strings.TrimSpace(string(val[1:]))
			}
		case 5: // System Name
			rec.RemoteDevice = strings.TrimSpace(string(val))
		case 127: // Organizationally Specific TLV (IEEE 802.1 VLAN ID = OUI 00-80-C2, subtype 1)
			if len(val) >= 6 && val[0] == 0x00 && val[1] == 0x80 && val[2] == 0xc2 && val[3] == 0x01 {
				rec.VLANID = int(binary.BigEndian.Uint16(val[4:6]))
			}
		}
	}
	return rec, nil
}

// ParseCDPFrame decodes a Cisco Discovery Protocol (CDP) TLV payload (after 4-byte CDP header).
func ParseCDPFrame(payload []byte) (*L2Record, error) {
	if len(payload) < 8 {
		return nil, fmt.Errorf("cdp: frame too short")
	}
	rec := &L2Record{Proto: "cdp"}
	pos := 4 // skip version (1), ttl (1), checksum (2)
	for pos+4 <= len(payload) {
		tlvType := binary.BigEndian.Uint16(payload[pos : pos+2])
		tlvLen := int(binary.BigEndian.Uint16(payload[pos+2 : pos+4]))
		if tlvLen < 4 || pos+tlvLen > len(payload) {
			break
		}
		val := payload[pos+4 : pos+tlvLen]
		pos += tlvLen

		switch tlvType {
		case 0x0001: // Device ID
			rec.RemoteDevice = strings.TrimSpace(string(val))
		case 0x0003: // Port ID
			rec.RemotePort = strings.TrimSpace(string(val))
		case 0x000a: // Native VLAN
			if len(val) >= 2 {
				rec.VLANID = int(binary.BigEndian.Uint16(val[0:2]))
			}
		}
	}
	return rec, nil
}

// TraceHop represents a single hop/probe result in Smart Traceroute.
type TraceHop struct {
	Hop       int     `json:"hop"`
	Target    string  `json:"target"`
	Port      int     `json:"port"`
	Proto     string  `json:"proto"`
	Reachable bool    `json:"reachable"`
	RTTMs     float64 `json:"rtt_ms"`
	Note      string  `json:"note"`
}

// SmartTraceroute performs pure-Go multi-port TCP/UDP reachability & latency path probing.
func SmartTraceroute(ctx context.Context, host string, port int, maxHops int, timeout time.Duration) ([]TraceHop, error) {
	if port <= 0 {
		port = 443
	}
	if maxHops <= 0 {
		maxHops = 5
	}
	var hops []TraceHop
	d := net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	for hop := 1; hop <= maxHops; hop++ {
		if ctx.Err() != nil {
			return hops, ctx.Err()
		}
		start := time.Now()
		conn, err := d.DialContext(ctx, "tcp", addr)
		rtt := float64(time.Since(start).Microseconds()) / 1000.0
		if err == nil {
			_ = conn.Close()
			hops = append(hops, TraceHop{
				Hop:       hop,
				Target:    host,
				Port:      port,
				Proto:     "tcp",
				Reachable: true,
				RTTMs:     rtt,
				Note:      "endpoint TCP handshake completed",
			})
			break
		}
		hops = append(hops, TraceHop{
			Hop:       hop,
			Target:    host,
			Port:      port,
			Proto:     "tcp",
			Reachable: false,
			RTTMs:     rtt,
			Note:      err.Error(),
		})
	}
	return hops, nil
}

// EgressPortResult reports whether outbound TCP traffic on a port is permitted or blocked.
type EgressPortResult struct {
	Target  string  `json:"target"`
	Port    int     `json:"port"`
	Allowed bool    `json:"allowed"`
	RTTMs   float64 `json:"rtt_ms"`
	Details string  `json:"details"`
}

// TestEgress probes a list of outbound ports against a target host cleanly in pure Go.
func TestEgress(ctx context.Context, target string, ports []int, timeout time.Duration) []EgressPortResult {
	if len(ports) == 0 {
		ports = []int{22, 53, 80, 443, 445, 1883, 8080, 8443}
	}
	results := make([]EgressPortResult, 0, len(ports))
	d := net.Dialer{Timeout: timeout}

	for _, p := range ports {
		start := time.Now()
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(target, fmt.Sprintf("%d", p)))
		rtt := float64(time.Since(start).Microseconds()) / 1000.0
		if err == nil {
			_ = conn.Close()
			results = append(results, EgressPortResult{
				Target:  target,
				Port:    p,
				Allowed: true,
				RTTMs:   rtt,
				Details: "egress TCP connection succeeded",
			})
		} else {
			results = append(results, EgressPortResult{
				Target:  target,
				Port:    p,
				Allowed: false,
				RTTMs:   rtt,
				Details: err.Error(),
			})
		}
	}
	return results
}

// DNSAuditResult summarizes DNS resolution and open recursion checks.
type DNSAuditResult struct {
	Server            string   `json:"server"`
	Port              int      `json:"port"`
	Responsive        bool     `json:"responsive"`
	RecursionEnabled  bool     `json:"recursion_enabled"`
	ReversePTR        []string `json:"reverse_ptr,omitempty"`
	Details           string   `json:"details"`
}

// AuditDNS sends a pure-Go DNS wire query to check responsiveness and recursion posture.
func AuditDNS(ctx context.Context, host string, port int, timeout time.Duration) (*DNSAuditResult, error) {
	if port <= 0 {
		port = 53
	}
	res := &DNSAuditResult{Server: host, Port: port}

	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Standard DNS query for "example.com" IN A with RD=1
	query := []byte{
		0xfa, 0x1c, // Transaction ID
		0x01, 0x00, // Flags: standard query, RD=1
		0x00, 0x01, // Questions: 1
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm',
		0x00,       // End of QNAME
		0x00, 0x01, // QTYPE = A
		0x00, 0x01, // QCLASS = IN
	}

	if _, err := conn.Write(query); err != nil {
		return nil, err
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		return nil, fmt.Errorf("dns: no response: %w", err)
	}

	res.Responsive = true
	flags := binary.BigEndian.Uint16(buf[2:4])
	ra := (flags & 0x0080) != 0 // RA bit (Recursion Available)
	res.RecursionEnabled = ra
	rcode := flags & 0x000f

	if ptrs, err := net.LookupAddr(host); err == nil && len(ptrs) > 0 {
		res.ReversePTR = ptrs
	}

	res.Details = fmt.Sprintf("DNS UDP %d Responsive | RA(Recursion)=%t | RCODE=%d", port, ra, rcode)
	return res, nil
}
