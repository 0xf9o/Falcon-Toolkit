package protocols

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf16"
)

// SMBInfo represents enterprise Windows/Samba metadata from NTLMSSP.
type SMBInfo struct {
	Protocol            string `json:"protocol"`
	NetBIOSComputerName string `json:"netbios_computer_name,omitempty"`
	NetBIOSDomainName   string `json:"netbios_domain_name,omitempty"`
	DNSComputerName     string `json:"dns_computer_name,omitempty"`
	DNSDomainName       string `json:"dns_domain_name,omitempty"`
	ForestName          string `json:"forest_name,omitempty"`
	OSVersion           string `json:"os_version,omitempty"`
	Details             string `json:"details"`
}

// ProbeSMB interrogates port 445 via SMB2 Negotiate + NTLMSSP Challenge parsing.
func ProbeSMB(ctx context.Context, host string, port int, timeout time.Duration) (*SMBInfo, error) {
	if port <= 0 {
		port = 445
	}

	d := net.Dialer{Timeout: timeout}
	targetAddr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := d.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// SMB2 Negotiate Protocol Request (68 bytes)
	smb2Negotiate := []byte{
		0x00, 0x00, 0x00, 0x44, // NetBIOS session header
		0xfe, 'S', 'M', 'B', // Protocol ID: \xFESMB
		0x40, 0x00, // Header length (64)
		0x00, 0x00, // Credit charge
		0x00, 0x00, // Status
		0x00, 0x00, // Command: NEGOTIATE (0)
		0x00, 0x00, // Credits requested
		0x00, 0x00, 0x00, 0x00, // Flags
		0x00, 0x00, 0x00, 0x00, // Next command
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Message ID
		0x00, 0x00, 0x00, 0x00, // Process ID
		0x00, 0x00, 0x00, 0x00, // Tree ID
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Session ID
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Signature
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		// Negotiate Request Body
		0x24, 0x00, // Structure size (36)
		0x02, 0x00, // Dialect count (2)
		0x01, 0x00, // Security mode (Signing enabled)
		0x00, 0x00, // Reserved
		0x00, 0x00, 0x00, 0x00, // Capabilities
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Client GUID
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, // Client start time
		0x02, 0x02, // Dialect: SMB 2.0.2
		0x10, 0x02, // Dialect: SMB 2.1
	}

	if _, err := conn.Write(smb2Negotiate); err != nil {
		return nil, fmt.Errorf("smb: write negotiate: %w", err)
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n < 68 {
		return nil, fmt.Errorf("smb: read negotiate error: %w", err)
	}

	// SMB2 Session Setup with NTLMSSP NEGOTIATE
	ntlmsspNeg := []byte{
		'N', 'T', 'L', 'M', 'S', 'S', 'P', 0x00,
		0x01, 0x00, 0x00, 0x00, // Type 1 (Negotiate)
		0x05, 0xb2, 0x08, 0xa2, // Flags: Unicode, OEM, Request Target, NTLM, Extended Security, Target Info
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x06, 0x01, 0xb1, 0x1d, 0x00, 0x00, 0x00, 0x0f, // OS Version: Win 7/2008 R2
	}

	secBlobLen := len(ntlmsspNeg)
	totalLen := 64 + 24 + secBlobLen
	netbiosLen := totalLen

	var req bytes.Buffer
	req.WriteByte(0x00)
	req.WriteByte(byte(netbiosLen >> 16))
	req.WriteByte(byte(netbiosLen >> 8))
	req.WriteByte(byte(netbiosLen))

	// SMB2 Header
	req.Write([]byte{0xfe, 'S', 'M', 'B'})
	req.Write([]byte{0x40, 0x00})             // Header len: 64
	req.Write([]byte{0x00, 0x00})             // Credit charge
	req.Write([]byte{0x00, 0x00, 0x00, 0x00}) // Status
	req.Write([]byte{0x01, 0x00})             // Command: SESSION_SETUP (1)
	req.Write([]byte{0x01, 0x00})             // Credits requested: 1
	req.Write([]byte{0x00, 0x00, 0x00, 0x00}) // Flags
	req.Write([]byte{0x00, 0x00, 0x00, 0x00}) // Next command
	req.Write([]byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}) // Message ID: 1
	req.Write([]byte{0x00, 0x00, 0x00, 0x00})                         // Process ID
	req.Write([]byte{0x00, 0x00, 0x00, 0x00})                         // Tree ID
	req.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}) // Session ID
	req.Write(make([]byte, 16))                                       // Signature

	// Session Setup Body
	req.Write([]byte{0x19, 0x00}) // Structure size: 25
	req.WriteByte(0x00)           // Flags
	req.WriteByte(0x01)           // Security mode
	req.Write([]byte{0x00, 0x00, 0x00, 0x00}) // Capabilities
	req.Write([]byte{0x00, 0x00, 0x00, 0x00}) // Channel
	req.Write([]byte{0x58, 0x00})             // SecurityBufferOffset: 88 (0x58)
	req.Write([]byte{byte(secBlobLen), byte(secBlobLen >> 8)})
	req.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}) // PreviousSessionID
	req.Write(ntlmsspNeg)

	if _, err := conn.Write(req.Bytes()); err != nil {
		return nil, fmt.Errorf("smb: write session setup: %w", err)
	}

	n, err = conn.Read(buf)
	if err != nil || n < 80 {
		return nil, fmt.Errorf("smb: read session setup error: %w", err)
	}

	return parseNTLMSSPChallenge(buf[:n])
}

func parseNTLMSSPChallenge(data []byte) (*SMBInfo, error) {
	idx := bytes.Index(data, []byte("NTLMSSP\x00"))
	if idx == -1 || idx+56 > len(data) {
		return &SMBInfo{Protocol: "SMB", Details: "SMB2 Listener Active"}, nil
	}

	ch := data[idx:]
	info := &SMBInfo{Protocol: "SMB"}

	// OS Version: offset 48, 8 bytes
	if len(ch) >= 56 {
		major := ch[48]
		minor := ch[49]
		build := binary.LittleEndian.Uint16(ch[50:52])
		info.OSVersion = fmt.Sprintf("Windows %d.%d (Build %d)", major, minor, build)
	}

	// Target Info Fields: offset 40 (len: 2, maxLen: 2, offset: 4)
	if len(ch) >= 48 {
		tiLen := int(binary.LittleEndian.Uint16(ch[40:42]))
		tiOffset := int(binary.LittleEndian.Uint32(ch[44:48]))

		if tiOffset+tiLen <= len(ch) {
			tiData := ch[tiOffset : tiOffset+tiLen]
			pos := 0
			for pos+4 <= len(tiData) {
				avID := binary.LittleEndian.Uint16(tiData[pos : pos+2])
				avLen := int(binary.LittleEndian.Uint16(tiData[pos+2 : pos+4]))
				pos += 4
				if avID == 0 || pos+avLen > len(tiData) {
					break
				}
				val := decodeUTF16LE(tiData[pos : pos+avLen])
				pos += avLen

				switch avID {
				case 1: // NetBIOS Computer Name
					info.NetBIOSComputerName = val
				case 2: // NetBIOS Domain Name
					info.NetBIOSDomainName = val
				case 3: // DNS Computer Name
					info.DNSComputerName = val
				case 4: // DNS Domain Name
					info.DNSDomainName = val
				case 5: // DNS Tree Name (Forest)
					info.ForestName = val
				}
			}
		}
	}

	parts := []string{}
	if info.NetBIOSComputerName != "" {
		parts = append(parts, "Host: "+info.NetBIOSComputerName)
	}
	if info.NetBIOSDomainName != "" {
		parts = append(parts, "Domain: "+info.NetBIOSDomainName)
	}
	if info.OSVersion != "" {
		parts = append(parts, "OS: "+info.OSVersion)
	}
	if len(parts) > 0 {
		info.Details = strings.Join(parts, " | ")
	} else {
		info.Details = "SMB2 / NTLM Challenge Verified"
	}

	return info, nil
}

func decodeUTF16LE(b []byte) string {
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(u16))
}

// SNMPProfile represents SNMP discovery info.
type SNMPProfile struct {
	Protocol    string `json:"protocol"`
	SysDescr    string `json:"sys_descr,omitempty"`
	SysName     string `json:"sys_name,omitempty"`
	Community   string `json:"community,omitempty"`
	Details     string `json:"details"`
}

// ProbeSNMP checks UDP 161 with SNMPv1/v2c GetRequest.
func ProbeSNMP(ctx context.Context, host string, port int, timeout time.Duration) (*SNMPProfile, error) {
	if port <= 0 {
		port = 161
	}

	communities := []string{"public", "private", "community"}
	for _, comm := range communities {
		profile, err := probeSNMPCommunity(ctx, host, port, comm, timeout)
		if err == nil && profile != nil {
			return profile, nil
		}
	}

	return nil, fmt.Errorf("snmp: no response across communities on %s:%d", host, port)
}

func probeSNMPCommunity(ctx context.Context, host string, port int, community string, timeout time.Duration) (*SNMPProfile, error) {
	d := net.Dialer{Timeout: timeout}
	targetAddr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := d.DialContext(ctx, "udp", targetAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// SNMPv1 GetRequest for sysDescr (1.3.6.1.2.1.1.1.0)
	oidBytes := []byte{0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}
	commBytes := []byte(community)

	var varbind []byte
	varbind = append(varbind, 0x30, byte(len(oidBytes)+4))
	varbind = append(varbind, 0x06, byte(len(oidBytes)))
	varbind = append(varbind, oidBytes...)
	varbind = append(varbind, 0x05, 0x00) // Null

	var varbindList []byte
	varbindList = append(varbindList, 0x30, byte(len(varbind)))
	varbindList = append(varbindList, varbind...)

	var pdu []byte
	pdu = append(pdu, 0xa0, byte(4+3+3+len(varbindList)))
	pdu = append(pdu, 0x02, 0x01, 0x01) // Request ID: 1
	pdu = append(pdu, 0x02, 0x01, 0x00) // Error: 0
	pdu = append(pdu, 0x02, 0x01, 0x00) // Error Index: 0
	pdu = append(pdu, varbindList...)

	var packet []byte
	packet = append(packet, 0x30, byte(3+(2+len(commBytes))+len(pdu)))
	packet = append(packet, 0x02, 0x01, 0x00) // Version: 0 (v1)
	packet = append(packet, 0x04, byte(len(commBytes)))
	packet = append(packet, commBytes...)
	packet = append(packet, pdu...)

	if _, err := conn.Write(packet); err != nil {
		return nil, err
	}

	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil || n < 10 {
		return nil, err
	}

	// Extract printable string
	printable := extractPrintable(buf[:n])
	if printable != "" {
		return &SNMPProfile{
			Protocol:  "SNMP",
			SysDescr:  printable,
			Community: community,
			Details:   fmt.Sprintf("SNMP (comm: %s): %s", community, printable),
		}, nil
	}

	return nil, fmt.Errorf("no printable string in SNMP response")
}

func extractPrintable(data []byte) string {
	var cur []byte
	var maxStr string
	for _, b := range data {
		if b >= 32 && b <= 126 {
			cur = append(cur, b)
		} else {
			if len(cur) > len(maxStr) && len(cur) > 5 {
				maxStr = string(cur)
			}
			cur = nil
		}
	}
	if len(cur) > len(maxStr) && len(cur) > 5 {
		maxStr = string(cur)
	}
	return maxStr
}

// TLSInfo represents X.509 certificate and cipher telemetry.
type TLSInfo struct {
	Protocol        string   `json:"protocol"`
	CommonName      string   `json:"common_name,omitempty"`
	DNSNames        []string `json:"dns_names,omitempty"`
	Issuer          string   `json:"issuer,omitempty"`
	Expiry          string   `json:"expiry,omitempty"`
	DaysUntilExpiry int      `json:"days_until_expiry"`
	IsExpired       bool     `json:"is_expired"`
	CertSHA256      string   `json:"cert_sha256,omitempty"`
	Version         string   `json:"version,omitempty"`
	CipherSuite     string   `json:"cipher_suite,omitempty"`
	WeakCipher      bool     `json:"weak_cipher"`
	Details         string   `json:"details"`
}

// ProbeTLS handshakes on TLS port to extract deep X.509 and cipher telemetry.
func ProbeTLS(ctx context.Context, host string, port int, timeout time.Duration) (*TLSInfo, error) {
	if port <= 0 {
		port = 443
	}

	d := net.Dialer{Timeout: timeout}
	targetAddr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	rawConn, err := d.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return nil, err
	}
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	conn := tls.Client(rawConn, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	defer conn.Close()

	cs := conn.ConnectionState()
	info := &TLSInfo{Protocol: "TLS"}

	if len(cs.PeerCertificates) > 0 {
		cert := cs.PeerCertificates[0]
		info.CommonName = cert.Subject.CommonName
		info.DNSNames = cert.DNSNames
		info.Issuer = cert.Issuer.CommonName
		info.Expiry = cert.NotAfter.Format("2006-01-02")
		info.DaysUntilExpiry = int(time.Until(cert.NotAfter).Hours() / 24)
		info.IsExpired = time.Now().UTC().After(cert.NotAfter)
		sum := sha256.Sum256(cert.Raw)
		info.CertSHA256 = hex.EncodeToString(sum[:])
	}

	info.Version = tlsVersionString(cs.Version)
	info.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	info.WeakCipher = isWeakTLS(cs.Version, cs.CipherSuite)

	flags := []string{}
	if info.WeakCipher {
		flags = append(flags, "WEAK_CIPHER")
	}
	if info.IsExpired {
		flags = append(flags, "EXPIRED")
	}
	flagStr := ""
	if len(flags) > 0 {
		flagStr = " [" + strings.Join(flags, ",") + "]"
	}

	shortFP := info.CertSHA256
	if len(shortFP) > 12 {
		shortFP = shortFP[:12]
	}
	info.Details = fmt.Sprintf("CN: %s | SANs: %v | Exp: %s | %s (%s) | SHA256: %s%s",
		info.CommonName, info.DNSNames, info.Expiry, info.Version, info.CipherSuite, shortFP, flagStr)

	return info, nil
}

func isWeakTLS(version uint16, cipher uint16) bool {
	if version < tls.VersionTLS12 {
		return true
	}
	name := strings.ToUpper(tls.CipherSuiteName(cipher))
	return strings.Contains(name, "RC4") ||
		strings.Contains(name, "3DES") ||
		strings.Contains(name, "DES") ||
		strings.Contains(name, "CBC") ||
		strings.Contains(name, "NULL")
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "Unknown TLS"
	}
}

// SSHInfo holds SSH banner details.
type SSHInfo struct {
	Protocol string `json:"protocol"`
	Banner   string `json:"banner"`
	Details  string `json:"details"`
}

// ProbeSSH reads SSH banner from port 22.
func ProbeSSH(ctx context.Context, host string, port int, timeout time.Duration) (*SSHInfo, error) {
	if port <= 0 {
		port = 22
	}

	d := net.Dialer{Timeout: timeout}
	targetAddr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := d.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return nil, fmt.Errorf("ssh: no banner: %w", err)
	}

	banner := strings.TrimSpace(string(buf[:n]))
	return &SSHInfo{
		Protocol: "SSH",
		Banner:   banner,
		Details:  banner,
	}, nil
}

// HTTPInfo represents HTTP service banner.
type HTTPInfo struct {
	Protocol   string `json:"protocol"`
	Server     string `json:"server,omitempty"`
	Title      string `json:"title,omitempty"`
	StatusCode int    `json:"status_code"`
	Details    string `json:"details"`
}

// ProbeHTTP queries HTTP endpoint for headers and title.
func ProbeHTTP(ctx context.Context, host string, port int, useTLS bool, timeout time.Duration) (*HTTPInfo, error) {
	scheme := "http"
	if useTLS || port == 443 || port == 8443 {
		scheme = "https"
	}

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	url := fmt.Sprintf("%s://%s:%d/", scheme, host, port)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Falcon-ToolKit/2.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	server := resp.Header.Get("Server")
	title := extractHTMLTitle(string(body))

	info := &HTTPInfo{
		Protocol:   strings.ToUpper(scheme),
		Server:     server,
		Title:      title,
		StatusCode: resp.StatusCode,
		Details:    fmt.Sprintf("HTTP %d | Server: %s | Title: %s", resp.StatusCode, server, title),
	}

	return info, nil
}

func extractHTMLTitle(body string) string {
	lower := strings.ToLower(body)
	start := strings.Index(lower, "<title>")
	if start == -1 {
		return ""
	}
	start += 7
	end := strings.Index(lower[start:], "</title>")
	if end == -1 {
		return ""
	}
	return strings.TrimSpace(body[start : start+end])
}
