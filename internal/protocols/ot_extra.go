package protocols

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

// OTProfile represents a safe read-only OT/ICS identification response.
type OTProfile struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Vendor   string `json:"vendor,omitempty"`
	Details  string `json:"details"`
}

// ProbeOPCUA sends an OPC-UA Binary Hello (HEL) message on port 4840 and parses ACK/ERR.
func ProbeOPCUA(ctx context.Context, host string, port int, timeout time.Duration) (*OTProfile, error) {
	if port <= 0 {
		port = 4840
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	endpoint := fmt.Sprintf("opc.tcp://%s:%d", host, port)
	epBytes := []byte(endpoint)
	msgLen := 8 + 20 + 4 + len(epBytes)

	pkt := make([]byte, msgLen)
	copy(pkt[0:4], []byte("HELF"))
	binary.LittleEndian.PutUint32(pkt[4:8], uint32(msgLen))
	binary.LittleEndian.PutUint32(pkt[8:12], 0)      // ProtocolVersion
	binary.LittleEndian.PutUint32(pkt[12:16], 65536) // ReceiveBufferSize
	binary.LittleEndian.PutUint32(pkt[16:20], 65536) // SendBufferSize
	binary.LittleEndian.PutUint32(pkt[20:24], 0)     // MaxMessageSize (no limit)
	binary.LittleEndian.PutUint32(pkt[24:28], 0)     // MaxChunkCount
	binary.LittleEndian.PutUint32(pkt[28:32], uint32(len(epBytes)))
	copy(pkt[32:], epBytes)

	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 8 {
		return nil, err
	}

	msgType := string(buf[0:3])
	if msgType == "ACK" && n >= 28 {
		protoVer := binary.LittleEndian.Uint32(buf[8:12])
		recvBuf := binary.LittleEndian.Uint32(buf[12:16])
		return &OTProfile{
			Protocol: "OPC-UA",
			Port:     port,
			Details:  fmt.Sprintf("OPC-UA Binary ACK (Proto v%d, RecvBuf: %d)", protoVer, recvBuf),
		}, nil
	}
	if msgType == "ERR" {
		return &OTProfile{
			Protocol: "OPC-UA",
			Port:     port,
			Details:  "OPC-UA Binary Listener Active (ERR returned to HEL)",
		}, nil
	}

	return nil, fmt.Errorf("opc-ua: unexpected response header %q", msgType)
}

// ProbeDNP3 sends a read-only DNP3 Data Link Layer Link Status Request (port 20000).
func ProbeDNP3(ctx context.Context, host string, port int, timeout time.Duration) (*OTProfile, error) {
	if port <= 0 {
		port = 20000
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// DNP3 Data Link Frame: Start=0x05 0x64, Len=5, Ctrl=0xC9 (PRM=1, FC=9 Request Link Status), Dst=1, Src=100
	frameNoCRC := []byte{0x05, 0x64, 0x05, 0xc9, 0x01, 0x00, 0x64, 0x00}
	crc := dnp3CRC(frameNoCRC)
	pkt := append(frameNoCRC, byte(crc&0xff), byte(crc>>8))

	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}

	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n < 10 {
		return nil, err
	}

	if buf[0] == 0x05 && buf[1] == 0x64 {
		dst := binary.LittleEndian.Uint16(buf[4:6])
		src := binary.LittleEndian.Uint16(buf[6:8])
		return &OTProfile{
			Protocol: "DNP3",
			Port:     port,
			Details:  fmt.Sprintf("DNP3 Outstation Verified (Src: %d -> Dst: %d, Ctrl: 0x%02X)", src, dst, buf[3]),
		}, nil
	}

	return nil, fmt.Errorf("dnp3: invalid start bytes 0x%02x 0x%02x", buf[0], buf[1])
}

func dnp3CRC(data []byte) uint16 {
	var crc uint16 = 0x0000
	for _, b := range data {
		crc ^= uint16(b)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0xA6BC
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

// ProbeIEC104 sends an IEC 60870-5-104 APCI STARTDT act U-frame (port 2404).
func ProbeIEC104(ctx context.Context, host string, port int, timeout time.Duration) (*OTProfile, error) {
	if port <= 0 {
		port = 2404
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// IEC-104 APCI: 0x68, Len=4, STARTDT act (0x07, 0x00, 0x00, 0x00)
	startDT := []byte{0x68, 0x04, 0x07, 0x00, 0x00, 0x00}
	if _, err := conn.Write(startDT); err != nil {
		return nil, err
	}

	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || n < 6 {
		return nil, err
	}

	if buf[0] == 0x68 && buf[1] >= 4 {
		state := "APCI Frame Received"
		if buf[2] == 0x0b {
			state = "STARTDT con Confirmed"
		}
		return &OTProfile{
			Protocol: "IEC-104",
			Port:     port,
			Details:  fmt.Sprintf("IEC 60870-5-104 RTU (%s)", state),
		}, nil
	}

	return nil, fmt.Errorf("iec-104: invalid APCI start byte 0x%02x", buf[0])
}

// ProbeMQTT sends an anonymous MQTT v3.1.1 CONNECT packet (port 1883/8883) and cleanly disconnects.
func ProbeMQTT(ctx context.Context, host string, port int, timeout time.Duration) (*OTProfile, error) {
	if port <= 0 {
		port = 1883
	}
	d := net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	var conn net.Conn
	var err error
	if port == 8883 {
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

	// MQTT 3.1.1 CONNECT packet: ClientID "falcon-probe", CleanSession=1
	clientID := "falcon-probe"
	varHeader := []byte{
		0x00, 0x04, 'M', 'Q', 'T', 'T', // Protocol Name
		0x04,       // Protocol Level 4 (v3.1.1)
		0x02,       // Connect Flags: Clean Session
		0x00, 0x05, // Keep Alive: 5s
		0x00, byte(len(clientID)),
	}
	varHeader = append(varHeader, []byte(clientID)...)
	pkt := append([]byte{0x10, byte(len(varHeader))}, varHeader...)

	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}

	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil || n < 4 || buf[0] != 0x20 {
		return nil, fmt.Errorf("mqtt: invalid CONNACK response")
	}

	// Send clean DISCONNECT if accepted
	if buf[3] == 0x00 {
		_, _ = conn.Write([]byte{0xe0, 0x00})
	}

	proto := "MQTT"
	if port == 8883 {
		proto = "MQTT-TLS"
	}
	rcDesc := mqttReturnCode(buf[3])
	return &OTProfile{
		Protocol: proto,
		Port:     port,
		Details:  fmt.Sprintf("%s Broker (%s)", proto, rcDesc),
	}, nil
}

func mqttReturnCode(rc byte) string {
	switch rc {
	case 0x00:
		return "Anonymous Access Accepted (RC=0)"
	case 0x04:
		return "Auth Required: Bad Credentials (RC=4)"
	case 0x05:
		return "Auth Required: Not Authorized (RC=5)"
	default:
		return strings.TrimSpace(fmt.Sprintf("CONNACK RC=%d", rc))
	}
}
