package protocols

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// ServiceFingerprint is a uniform read-only identification payload returned by IT probes.
type ServiceFingerprint struct {
	Protocol string            `json:"protocol"`
	Port     int               `json:"port"`
	Details  string            `json:"details"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// ProbeLDAP performs a lightweight read-only LDAP RootDSE query (port 389 or 636).
func ProbeLDAP(ctx context.Context, host string, port int, timeout time.Duration) (*ServiceFingerprint, error) {
	if port <= 0 {
		port = 389
	}
	d := net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	var conn net.Conn
	var err error

	if port == 636 {
		raw, derr := d.DialContext(ctx, "tcp", addr)
		if derr != nil {
			return nil, derr
		}
		_ = raw.SetDeadline(time.Now().Add(timeout))
		tconn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
		if herr := tconn.HandshakeContext(ctx); herr != nil {
			_ = raw.Close()
			return nil, herr
		}
		conn = tconn
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	defer conn.Close()

	// ASN.1 BER LDAPv3 SearchRequest for RootDSE (base="", scope=baseObject, filter=(objectClass=*))
	rootDSESearch := []byte{
		0x30, 0x25, // SEQUENCE len 37
		0x02, 0x01, 0x01, // messageID = 1
		0x63, 0x20, // SearchRequest len 32
		0x04, 0x00, // baseObject = ""
		0x0a, 0x01, 0x00, // scope = baseObject (0)
		0x0a, 0x01, 0x00, // derefAliases = never (0)
		0x02, 0x01, 0x01, // sizeLimit = 1
		0x02, 0x01, 0x05, // timeLimit = 5
		0x01, 0x01, 0x00, // typesOnly = false
		0x87, 0x0b, 'o', 'b', 'j', 'e', 'c', 't', 'C', 'l', 'a', 's', 's', // present filter: objectClass
		0x30, 0x00, // attributes = all operational/user defaults
	}

	if _, err := conn.Write(rootDSESearch); err != nil {
		return nil, err
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n < 6 || buf[0] != 0x30 {
		return nil, fmt.Errorf("ldap: invalid or empty response")
	}

	printable := extractPrintableRuns(buf[:n])
	protoName := "LDAP"
	if port == 636 {
		protoName = "LDAPS"
	}
	details := fmt.Sprintf("%s RootDSE responsive (%d bytes)", protoName, n)
	if printable != "" {
		details = fmt.Sprintf("%s RootDSE: %s", protoName, printable)
	}

	return &ServiceFingerprint{
		Protocol: protoName,
		Port:     port,
		Details:  details,
	}, nil
}

// ProbeRDP sends an X.224 Connection Request with RDP Negotiation Request (port 3389).
func ProbeRDP(ctx context.Context, host string, port int, timeout time.Duration) (*ServiceFingerprint, error) {
	if port <= 0 {
		port = 3389
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// TPKT + X.224 COTP CR + RDP_NEG_REQ (TLS + CredSSP/NLA)
	rdpCR := []byte{
		0x03, 0x00, 0x00, 0x13, // TPKT len 19
		0x0e,       // X.224 len 14
		0xe0,       // CR
		0x00, 0x00, // dst-ref
		0x00, 0x01, // src-ref
		0x00,                   // class 0
		0x01, 0x00, 0x08, 0x00, // RDP_NEG_REQ len 8
		0x03, 0x00, 0x00, 0x00, // RequestedProtocols: TLS (1) | CredSSP/NLA (2)
	}
	if _, err := conn.Write(rdpCR); err != nil {
		return nil, err
	}

	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n < 11 || buf[0] != 0x03 || buf[5] != 0xd0 {
		return nil, fmt.Errorf("rdp: no X.224 CC response")
	}

	negMode := "Standard RDP"
	if n >= 19 && buf[11] == 0x02 { // TYPE_RDP_NEG_RSP
		selected := binary.LittleEndian.Uint32(buf[15:19])
		switch {
		case selected&0x02 != 0:
			negMode = "CredSSP/NLA + TLS"
		case selected&0x01 != 0:
			negMode = "TLS Security"
		}
	}

	return &ServiceFingerprint{
		Protocol: "RDP",
		Port:     port,
		Details:  fmt.Sprintf("RDP Listener Verified (%s)", negMode),
		Metadata: map[string]string{"security": negMode},
	}, nil
}

// ProbeWinRM performs a lightweight read-only WinRM /wsman HTTP(S) check (ports 5985/5986).
func ProbeWinRM(ctx context.Context, host string, port int, timeout time.Duration) (*ServiceFingerprint, error) {
	if port <= 0 {
		port = 5985
	}
	scheme := "http"
	if port == 5986 {
		scheme = "https"
	}

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s://%s:%d/wsman", scheme, host, port), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Falcon-ToolKit/4.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	auth := resp.Header.Get("WWW-Authenticate")
	server := resp.Header.Get("Server")
	if resp.StatusCode == http.StatusUnauthorized || strings.Contains(strings.ToLower(server), "httpapi") || auth != "" {
		proto := "WinRM"
		if scheme == "https" {
			proto = "WinRM-HTTPS"
		}
		return &ServiceFingerprint{
			Protocol: proto,
			Port:     port,
			Details:  fmt.Sprintf("WinRM /wsman HTTP %d | Auth: %s | Server: %s", resp.StatusCode, auth, server),
			Metadata: map[string]string{"auth": auth, "server": server},
		}, nil
	}

	return nil, fmt.Errorf("winrm: unexpected HTTP %d", resp.StatusCode)
}

// ProbeMSSQL sends a read-only TDS Pre-Login packet on port 1433.
func ProbeMSSQL(ctx context.Context, host string, port int, timeout time.Duration) (*ServiceFingerprint, error) {
	if port <= 0 {
		port = 1433
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// TDS Pre-Login (Type 0x12) asking for VERSION (0x00) + ENCRYPTION (0x01)
	prelogin := []byte{
		0x12, 0x01, 0x00, 0x1f, 0x00, 0x00, 0x01, 0x00, // TDS header (31 bytes)
		0x00, 0x00, 0x0b, 0x00, 0x06, // Token VERSION at offset 11, len 6
		0x01, 0x00, 0x11, 0x00, 0x01, // Token ENCRYPTION at offset 17, len 1
		0xff,                               // TERMINATOR
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Version placeholder
		0x00, // Encryption: off/on supported
		0x00, 0x00, 0x00, 0x00, 0x00,
	}
	if _, err := conn.Write(prelogin); err != nil {
		return nil, err
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 15 || buf[0] != 0x04 {
		return nil, fmt.Errorf("mssql: invalid TDS prelogin response")
	}

	version := "Microsoft SQL Server"
	if n >= 20 {
		// Look for VERSION token in response payload (starting at byte 8)
		major, minor := buf[n-6], buf[n-5]
		if n > 19 && buf[8] == 0x00 {
			off := int(binary.BigEndian.Uint16(buf[9:11])) + 8
			if off+4 <= n {
				major = buf[off]
				minor = buf[off+1]
				build := binary.BigEndian.Uint16(buf[off+2 : off+4])
				version = fmt.Sprintf("MSSQL v%d.%d.%d", major, minor, build)
			}
		}
	}

	return &ServiceFingerprint{
		Protocol: "MSSQL",
		Port:     port,
		Details:  fmt.Sprintf("%s TDS Pre-Login Verified", version),
	}, nil
}

// ProbePostgres sends a read-only PostgreSQL SSLRequest message on port 5432.
func ProbePostgres(ctx context.Context, host string, port int, timeout time.Duration) (*ServiceFingerprint, error) {
	if port <= 0 {
		port = 5432
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// PostgreSQL SSLRequest: length=8, code=80877103 (0x04d2162f)
	sslReq := []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}
	if _, err := conn.Write(sslReq); err != nil {
		return nil, err
	}

	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if err != nil || n < 1 {
		return nil, err
	}

	switch buf[0] {
	case 'S':
		return &ServiceFingerprint{
			Protocol: "PostgreSQL",
			Port:     port,
			Details:  "PostgreSQL Listener Active (TLS/SSL Supported)",
		}, nil
	case 'N':
		return &ServiceFingerprint{
			Protocol: "PostgreSQL",
			Port:     port,
			Details:  "PostgreSQL Listener Active (Plaintext / No SSL)",
		}, nil
	default:
		return nil, fmt.Errorf("postgres: unexpected response byte 0x%02x", buf[0])
	}
}

// ProbeRedis sends a safe read-only PING command on port 6379.
func ProbeRedis(ctx context.Context, host string, port int, timeout time.Duration) (*ServiceFingerprint, error) {
	if port <= 0 {
		port = 6379
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return nil, err
	}

	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return nil, err
	}
	resp := strings.TrimSpace(string(buf[:n]))
	if strings.HasPrefix(resp, "+PONG") {
		return &ServiceFingerprint{
			Protocol: "Redis",
			Port:     port,
			Details:  "Redis Unauthenticated (+PONG)",
		}, nil
	}
	if strings.HasPrefix(resp, "-NOAUTH") || strings.HasPrefix(resp, "-ERR") {
		return &ServiceFingerprint{
			Protocol: "Redis",
			Port:     port,
			Details:  fmt.Sprintf("Redis Auth Required (%s)", resp),
		}, nil
	}
	return nil, fmt.Errorf("redis: non-RESP reply %q", resp)
}

// ProbeDocker queries Docker Engine API /version read-only on port 2375/2376.
func ProbeDocker(ctx context.Context, host string, port int, timeout time.Duration) (*ServiceFingerprint, error) {
	if port <= 0 {
		port = 2375
	}
	scheme := "http"
	if port == 2376 {
		scheme = "https"
	}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s://%s:%d/version", scheme, host, port), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	s := string(body)
	if strings.Contains(s, "ApiVersion") || strings.Contains(s, "Docker") || resp.StatusCode == http.StatusUnauthorized {
		return &ServiceFingerprint{
			Protocol: "Docker-API",
			Port:     port,
			Details:  fmt.Sprintf("Docker Engine API HTTP %d (%s)", resp.StatusCode, strings.TrimSpace(truncateText(s, 100))),
		}, nil
	}
	return nil, fmt.Errorf("docker: endpoint did not return Docker metadata")
}

// ProbeKubernetes queries Kubernetes API /version or /healthz read-only on port 6443/10250.
func ProbeKubernetes(ctx context.Context, host string, port int, timeout time.Duration) (*ServiceFingerprint, error) {
	if port <= 0 {
		port = 6443
	}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://%s:%d/version", host, port), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	s := string(body)
	if strings.Contains(s, "gitVersion") || strings.Contains(s, "k8s") || strings.Contains(s, "kubernetes") || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return &ServiceFingerprint{
			Protocol: "Kubernetes-API",
			Port:     port,
			Details:  fmt.Sprintf("Kubernetes API HTTP %d (%s)", resp.StatusCode, strings.TrimSpace(truncateText(s, 100))),
		}, nil
	}
	return nil, fmt.Errorf("k8s: endpoint did not identify as Kubernetes API")
}

func extractPrintableRuns(data []byte) string {
	var parts []string
	var cur bytes.Buffer
	for _, b := range data {
		if b >= 32 && b <= 126 {
			cur.WriteByte(b)
		} else {
			if cur.Len() >= 4 {
				parts = append(parts, cur.String())
			}
			cur.Reset()
		}
	}
	if cur.Len() >= 4 {
		parts = append(parts, cur.String())
	}
	if len(parts) > 5 {
		parts = parts[:5]
	}
	return strings.Join(parts, " | ")
}

func truncateText(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
