package protocols

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// BACnetProfile represents BACnet building automation device telemetry.
type BACnetProfile struct {
	Protocol    string `json:"protocol"`
	Vendor      string `json:"vendor,omitempty"`
	VendorID    uint16 `json:"vendor_id"`
	DeviceID    uint32 `json:"device_id"`
	MaxAPDU     uint16 `json:"max_apdu"`
	Details     string `json:"details"`
}

var knownBACnetVendors = map[uint16]string{
	0:   "ASHRAE",
	5:   "Johnson Controls Inc.",
	7:   "Siemens Industry Inc.",
	8:   "Honeywell International",
	9:   "Delta Controls",
	10:  "Trane",
	18:  "Alerton / Honeywell",
	24:  "Schneider Electric",
	25:  "Automated Logic",
	31:  "KMC Controls",
	38:  "Carrier Corporation",
	55:  "Distech Controls",
	64:  "Reliable Controls",
	127: "Contemporary Control Systems",
	147: "Tridium Inc.",
}

// ProbeBACnet interrogates a target on UDP port 47808 (BACnet/IP Who-Is).
func ProbeBACnet(ctx context.Context, host string, port int, timeout time.Duration) (*BACnetProfile, error) {
	if port <= 0 {
		port = 47808
	}

	d := net.Dialer{Timeout: timeout}
	targetAddr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := d.DialContext(ctx, "udp", targetAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// BVLL (BACnet Virtual Link Layer) + NPDU + APDU
	// BVLL: 0x81 (Type BACnet/IP), 0x0A (Original-Unicast-NPDU), Length 12 (0x000C)
	// NPDU: Version 1 (0x01), Control 0x20 (DNET broadcast), HopCount 255 (0xFF)
	// APDU: Unconfirmed Request (0x10), Service: Who-Is (0x08)
	whoIsPacket := []byte{
		0x81, 0x0a, 0x00, 0x0c, // BVLL
		0x01, 0x20, 0xff, 0xff, 0x00, 0xff, // NPDU
		0x10, 0x08, // APDU: Who-Is
	}

	if _, err := conn.Write(whoIsPacket); err != nil {
		return nil, fmt.Errorf("bacnet: write error: %w", err)
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n < 10 {
		return nil, fmt.Errorf("bacnet: no response: %w", err)
	}

	// Validate BVLL Header: 0x81
	if buf[0] != 0x81 {
		return nil, fmt.Errorf("bacnet: invalid BVLL type 0x%02x", buf[0])
	}

	profile := &BACnetProfile{
		Protocol: "BACnet/IP",
		Details:  fmt.Sprintf("BACnet Building Automation Device (UDP %d)", port),
	}

	// Try extracting I-Am (APDU Service 0x00)
	// Scan for APDU 0x10 0x00 (I-Am unconfirmed service)
	for i := 4; i < n-6; i++ {
		if buf[i] == 0x10 && buf[i+1] == 0x00 { // I-Am service
			offset := i + 2
			// Object Identifier (tag 0xC4 = context tag 12, length 4)
			if offset+4 <= n && buf[offset] == 0xc4 {
				devID := binary.BigEndian.Uint32(buf[offset+1:offset+5]) & 0x003fffff
				profile.DeviceID = devID
				offset += 5
			}
			// Max APDU length (tag 0x21 or 0x22 = Unsigned Int)
			if offset+2 <= n && (buf[offset] == 0x21 || buf[offset] == 0x22) {
				apduLen := int(buf[offset] & 0x07)
				offset++
				if offset+apduLen <= n {
					if apduLen == 1 {
						profile.MaxAPDU = uint16(buf[offset])
					} else if apduLen == 2 {
						profile.MaxAPDU = binary.BigEndian.Uint16(buf[offset : offset+2])
					}
					offset += apduLen
				}
			}
			// Segmentation (tag 0x91 = Enumerated length 1)
			if offset+2 <= n && buf[offset] == 0x91 {
				offset += 2
			}
			// Vendor ID (tag 0x21 or 0x22 = Unsigned Int)
			if offset+2 <= n && (buf[offset] == 0x21 || buf[offset] == 0x22) {
				vendorLen := int(buf[offset] & 0x07)
				offset++
				if offset+vendorLen <= n {
					if vendorLen == 1 {
						profile.VendorID = uint16(buf[offset])
					} else if vendorLen >= 2 {
						profile.VendorID = binary.BigEndian.Uint16(buf[offset : offset+2])
					}
				}
			}
			break
		}
	}

	if vendorName, ok := knownBACnetVendors[profile.VendorID]; ok {
		profile.Vendor = vendorName
	}

	if profile.DeviceID > 0 || profile.Vendor != "" {
		profile.Details = fmt.Sprintf("BACnet Device ID: %d | Vendor: %s (ID: %d) | Max APDU: %d",
			profile.DeviceID, profile.Vendor, profile.VendorID, profile.MaxAPDU)
	}

	return profile, nil
}
