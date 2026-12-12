package protocols

import (
	"context"
	"fmt"
	"net"
	"time"
)

// ModbusProfile represents Modbus TCP identity and registers metadata.
type ModbusProfile struct {
	Protocol    string `json:"protocol"`
	Vendor      string `json:"vendor,omitempty"`
	ProductCode string `json:"product_code,omitempty"`
	Revision    string `json:"revision,omitempty"`
	UnitID      byte   `json:"unit_id"`
	Details     string `json:"details"`
}

// ProbeModbus interrogates a target on port 502 (Modbus TCP) via Function Code 43 (0x2B) MEI Read Device ID.
func ProbeModbus(ctx context.Context, host string, port int, timeout time.Duration) (*ModbusProfile, error) {
	if port <= 0 {
		port = 502
	}

	d := net.Dialer{Timeout: timeout}
	targetAddr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := d.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Modbus Application Protocol (MBAP) Header (7 bytes) + PDU (Function Code 43 MEI Read Device ID)
	// Transaction ID (2) + Protocol ID 0x0000 (2) + Length 0x0005 (2) + Unit ID 0x01 (1)
	unitIDs := []byte{0x01, 0x00, 0xff}
	for _, unitID := range unitIDs {
		req := []byte{
			0x00, 0x01, // Transaction ID
			0x00, 0x00, // Protocol ID: Modbus
			0x00, 0x05, // Length: 5 bytes
			unitID, // Unit ID
			0x2b,   // Function Code: 43 (Encapsulated Interface Transport)
			0x0e,   // MEI Type: 14 (Read Device Identification)
			0x01,   // Read Device ID code: Basic (0x01)
			0x00,   // Object ID: VendorName (0x00)
		}

		if _, err := conn.Write(req); err != nil {
			continue
		}

		resp := make([]byte, 512)
		n, err := conn.Read(resp)
		if err != nil || n < 10 {
			continue
		}

		// Validate MBAP header and function code
		if resp[7] == 0x2b && n > 14 {
			profile := &ModbusProfile{
				Protocol: "Modbus-TCP",
				UnitID:   unitID,
			}

			numObjects := int(resp[13])
			offset := 14
			for i := 0; i < numObjects && offset+2 < n; i++ {
				objID := resp[offset]
				objLen := int(resp[offset+1])
				offset += 2
				if offset+objLen <= n {
					val := string(resp[offset : offset+objLen])
					offset += objLen
					switch objID {
					case 0:
						profile.Vendor = val
					case 1:
						profile.ProductCode = val
					case 2:
						profile.Revision = val
					}
				}
			}

			if profile.Vendor != "" || profile.ProductCode != "" {
				profile.Details = fmt.Sprintf("Vendor: %s | Product: %s | Rev: %s (Unit ID: %d)",
					profile.Vendor, profile.ProductCode, profile.Revision, unitID)
				return profile, nil
			}
		}

		// Fallback: If device answered with Modbus Exception or active listener
		if resp[7] == (0x2b | 0x80) || resp[7] != 0 {
			return &ModbusProfile{
				Protocol: "Modbus-TCP",
				UnitID:   unitID,
				Details:  fmt.Sprintf("Modbus-TCP Listener Active (Port %d, Unit ID: %d)", port, unitID),
			}, nil
		}
	}

	return nil, fmt.Errorf("modbus: no valid response from %s:%d", host, port)
}
