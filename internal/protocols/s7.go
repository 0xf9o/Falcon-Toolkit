package protocols

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// S7Profile represents Siemens Simatic S7 PLC identification.
type S7Profile struct {
	Protocol    string `json:"protocol"`
	Vendor      string `json:"vendor"`
	Model       string `json:"model,omitempty"`
	PDUSize     uint16 `json:"pdu_size"`
	MaxAMQCaller uint16 `json:"max_amq_caller"`
	MaxAMQCallee uint16 `json:"max_amq_callee"`
	Details     string `json:"details"`
}

// ProbeS7 interrogates a target on port 102 (ISO on TCP / S7comm).
func ProbeS7(ctx context.Context, host string, port int, timeout time.Duration) (*S7Profile, error) {
	if port <= 0 {
		port = 102
	}

	d := net.Dialer{Timeout: timeout}
	targetAddr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := d.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Step 1: ISO on TCP Connection Request (COTP CR)
	// TSAP Rack 0, Slot 2 (default for S7-300/400/1200/1500)
	cotpCR := []byte{
		0x03, 0x00, 0x00, 0x16, // TPKT Header (Version 3, Reserved 0, Length 22)
		0x11,       // COTP Header Length (17 bytes)
		0xe0,       // COTP PDU Type: CR (Connection Request)
		0x00, 0x00, // Destination Reference
		0x00, 0x01, // Source Reference
		0x00,                   // Class 0
		0xc1, 0x02, 0x01, 0x00, // Calling TSAP (0x0100)
		0xc2, 0x02, 0x01, 0x02, // Called TSAP (0x0102: Rack 0, Slot 2)
		0xc0, 0x01, 0x09, // TPDU Size (512)
	}

	if _, err := conn.Write(cotpCR); err != nil {
		return nil, fmt.Errorf("s7: writing COTP CR: %w", err)
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 7 || buf[5] != 0xd0 { // 0xD0 = COTP CC (Connection Confirm)
		return nil, fmt.Errorf("s7: invalid or missing COTP CC response")
	}

	// Step 2: S7comm Setup Communication (Function Code 0xF0)
	s7Setup := []byte{
		0x03, 0x00, 0x00, 0x19, // TPKT Header (Length 25)
		0x02, 0xf0, 0x80, // COTP DT (Data PDU)
		0x32,       // S7 Protocol ID: 0x32
		0x01,       // Message Type: JOB (1)
		0x00, 0x00, // Reserved
		0x00, 0x01, // PDU Reference: 1
		0x00, 0x08, // Parameter Length: 8
		0x00, 0x00, // Data Length: 0
		// Parameter: Setup Communication
		0xf0, 0x00, // Function: Setup Communication (0xF0)
		0x00, 0x01, // Max AMQ Caller: 1
		0x00, 0x01, // Max AMQ Callee: 1
		0x01, 0xe0, // PDU Length: 480
	}

	if _, err := conn.Write(s7Setup); err != nil {
		return nil, fmt.Errorf("s7: writing Setup Communication: %w", err)
	}

	n, err = conn.Read(buf)
	if err != nil || n < 19 || buf[7] != 0x32 {
		return nil, fmt.Errorf("s7: invalid S7comm Ack response")
	}

	// Response parsing
	// buf[7] = 0x32 (S7 Protocol ID)
	// buf[8] = 0x03 (ACK_DATA)
	pduLen := binary.BigEndian.Uint16(buf[17:19])
	maxCaller := binary.BigEndian.Uint16(buf[13:15])
	maxCallee := binary.BigEndian.Uint16(buf[15:17])

	profile := &S7Profile{
		Protocol:     "Siemens-S7",
		Vendor:       "Siemens",
		Model:        "Simatic S7 PLC",
		PDUSize:      pduLen,
		MaxAMQCaller: maxCaller,
		MaxAMQCallee: maxCallee,
		Details:      fmt.Sprintf("Siemens Simatic S7 PLC (Negotiated PDU: %d bytes, AMQ: %d/%d)", pduLen, maxCaller, maxCallee),
	}

	return profile, nil
}
