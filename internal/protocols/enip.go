package protocols

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// ENIPProfile represents EtherNet/IP (CIP) industrial device telemetry.
type ENIPProfile struct {
	Protocol    string `json:"protocol"`
	Vendor      string `json:"vendor,omitempty"`
	VendorID    uint16 `json:"vendor_id"`
	DeviceType  uint16 `json:"device_type"`
	ProductCode uint16 `json:"product_code"`
	Revision    string `json:"revision,omitempty"`
	Serial      uint32 `json:"serial"`
	ProductName string `json:"product_name,omitempty"`
	State       byte   `json:"state"`
	Details     string `json:"details"`
}

var knownENIPVendors = map[uint16]string{
	1:   "Rockwell Automation / Allen-Bradley",
	44:  "Eaton Electrical",
	47:  "Omron Corporation",
	50:  "Phoenix Contact",
	73:  "WAGO Corporation",
	100: "ABB Robotics",
	283: "Schneider Electric",
	808: "Mitsubishi Electric",
}

// ProbeENIP interrogates a target on port 44818 (EtherNet/IP ListIdentity).
func ProbeENIP(ctx context.Context, host string, port int, timeout time.Duration) (*ENIPProfile, error) {
	if port <= 0 {
		port = 44818
	}

	d := net.Dialer{Timeout: timeout}
	targetAddr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := d.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// EtherNet/IP Encapsulation Header (24 bytes) for Command 0x0065 (ListIdentity)
	// Command: 0x0065 (2), Length: 0x0000 (2), SessionHandle: 0 (4), Status: 0 (4),
	// SenderContext: 'FALCON01' (8), Options: 0 (4)
	listIdentityReq := []byte{
		0x65, 0x00, // Command: ListIdentity (0x0065)
		0x00, 0x00, // Length: 0
		0x00, 0x00, 0x00, 0x00, // Session Handle: 0
		0x00, 0x00, 0x00, 0x00, // Status: 0
		'F', 'A', 'L', 'C', 'O', 'N', '0', '1', // Sender Context (8 bytes)
		0x00, 0x00, 0x00, 0x00, // Options: 0
	}

	if _, err := conn.Write(listIdentityReq); err != nil {
		return nil, fmt.Errorf("enip: write error: %w", err)
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n < 24 {
		return nil, fmt.Errorf("enip: no response: %w", err)
	}

	// Validate Encapsulation Header
	cmd := binary.LittleEndian.Uint16(buf[0:2])
	if cmd != 0x0065 {
		return nil, fmt.Errorf("enip: invalid response command 0x%04x", cmd)
	}

	profile := &ENIPProfile{
		Protocol: "EtherNet/IP",
		Details:  fmt.Sprintf("EtherNet/IP Device (Port %d)", port),
	}

	if n > 26 {
		itemCount := binary.LittleEndian.Uint16(buf[24:26])
		offset := 26
		for i := 0; i < int(itemCount) && offset+4 <= n; i++ {
			itemType := binary.LittleEndian.Uint16(buf[offset : offset+2])
			itemLen := binary.LittleEndian.Uint16(buf[offset+2 : offset+4])
			offset += 4

			if itemType == 0x000c && offset+int(itemLen) <= n { // CIP Identity Item
				// Encapsulation version (2) + Socket address (16) = 18 bytes
				idOffset := offset + 18
				if idOffset+14 <= n {
					profile.VendorID = binary.LittleEndian.Uint16(buf[idOffset : idOffset+2])
					profile.DeviceType = binary.LittleEndian.Uint16(buf[idOffset+2 : idOffset+4])
					profile.ProductCode = binary.LittleEndian.Uint16(buf[idOffset+4 : idOffset+6])
					major := buf[idOffset+6]
					minor := buf[idOffset+7]
					profile.Revision = fmt.Sprintf("%d.%d", major, minor)
					// Device status (2 bytes at idOffset+8)
					profile.Serial = binary.LittleEndian.Uint32(buf[idOffset+10 : idOffset+14])

					// Product Name: length byte + ASCII characters
					nameOffset := idOffset + 14
					if nameOffset < n {
						nameLen := int(buf[nameOffset])
						nameOffset++
						if nameOffset+nameLen <= n {
							profile.ProductName = string(buf[nameOffset : nameOffset+nameLen])
							nameOffset += nameLen
							if nameOffset < n {
								profile.State = buf[nameOffset]
							}
						}
					}
				}
			}
			offset += int(itemLen)
		}
	}

	if vendorName, ok := knownENIPVendors[profile.VendorID]; ok {
		profile.Vendor = vendorName
	}

	if profile.ProductName != "" || profile.Vendor != "" {
		profile.Details = fmt.Sprintf("Vendor: %s | Product: %s | Rev: %s | Serial: 0x%08X",
			profile.Vendor, profile.ProductName, profile.Revision, profile.Serial)
	}

	return profile, nil
}
