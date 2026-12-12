package protocols

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseNTLMSSPChallenge(t *testing.T) {
	var raw []byte
	raw = append(raw, []byte("NTLMSSP\x00")...)
	raw = append(raw, 0x02, 0x00, 0x00, 0x00)
	raw = append(raw, 0x00, 0x00, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00)
	raw = append(raw, 0x05, 0xb2, 0x89, 0xa2)
	raw = append(raw, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08)
	raw = append(raw, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	raw = append(raw, 0x10, 0x00, 0x10, 0x00, 0x38, 0x00, 0x00, 0x00)
	raw = append(raw, 0x0a, 0x00, 0x69, 0x4a, 0x00, 0x00, 0x00, 0x0f)
	for len(raw) < 56 {
		raw = append(raw, 0x00)
	}
	raw = append(raw, 0x01, 0x00, 0x08, 0x00)
	raw = append(raw, 'D', 0x00, 'C', 0x00, '0', 0x00, '1', 0x00)
	raw = append(raw, 0x00, 0x00, 0x00, 0x00)

	info, err := parseNTLMSSPChallenge(raw)
	if err != nil {
		t.Fatalf("parseNTLMSSPChallenge failed: %v", err)
	}
	if info.NetBIOSComputerName != "DC01" {
		t.Errorf("expected computer name DC01, got %s", info.NetBIOSComputerName)
	}
}

func TestKnownVendorLookups(t *testing.T) {
	if knownBACnetVendors[7] != "Siemens Industry Inc." {
		t.Errorf("expected Siemens for BACnet vendor 7")
	}
	if knownENIPVendors[1] != "Rockwell Automation / Allen-Bradley" {
		t.Errorf("expected Rockwell Automation for ENIP vendor 1")
	}
}

func TestParseL2TextAndFrames(t *testing.T) {
	sample := `
10.10.1.5     00-11-22-33-44-55     dynamic
lldp local=10.10.1.10 switch=OT-CORE-SW01 port=Gi1/0/12 vlan=30 mac=aa:bb:cc:dd:ee:ff
cdp local=10.10.1.11 device=IT-DIST-SW02 port=Te1/1 vlan=10
`
	recs := ParseL2Text(sample)
	if len(recs) != 3 {
		t.Fatalf("expected 3 L2 records, got %d", len(recs))
	}
	if recs[1].RemoteDevice != "OT-CORE-SW01" || recs[1].VLANID != 30 {
		t.Fatalf("unexpected LLDP parsed record: %+v", recs[1])
	}
	if recs[2].Proto != "cdp" || recs[2].VLANID != 10 {
		t.Fatalf("unexpected CDP parsed record: %+v", recs[2])
	}

	// Synthetic LLDP frame: System Name (Type 5) "OT-SW01" + End TLV
	lldp := []byte{
		(5 << 1), 7, 'O', 'T', '-', 'S', 'W', '0', '1',
		0, 0,
	}
	lrec, err := ParseLLDPFrame(lldp)
	if err != nil || lrec.RemoteDevice != "OT-SW01" {
		t.Fatalf("ParseLLDPFrame failed: %+v, err=%v", lrec, err)
	}

	// Synthetic CDP frame: Version(1) TTL(180) Checksum(0) + DeviceID TLV(0x0001) "CAT-9300"
	cdp := []byte{0x02, 0xb4, 0x00, 0x00, 0x00, 0x01, 0x00, 0x0c, 'C', 'A', 'T', '-', '9', '3', '0', '0'}
	crec, err := ParseCDPFrame(cdp)
	if err != nil || crec.RemoteDevice != "CAT-9300" {
		t.Fatalf("ParseCDPFrame failed: %+v, err=%v", crec, err)
	}
}

func TestLocalLoopbackProbes(t *testing.T) {
	// 1. Redis loopback mock
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 32)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("+PONG\r\n"))
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	res, err := ProbeRedis(context.Background(), "127.0.0.1", port, time.Second)
	if err != nil || !strings.Contains(res.Details, "+PONG") {
		t.Fatalf("ProbeRedis failed: %+v, err=%v", res, err)
	}

	// 2. OPC-UA loopback mock
	lnOPC, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen opc failed: %v", err)
	}
	defer lnOPC.Close()
	go func() {
		conn, err := lnOPC.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 128)
		_, _ = conn.Read(buf)
		ack := make([]byte, 28)
		copy(ack[0:4], []byte("ACKF"))
		binary.LittleEndian.PutUint32(ack[4:8], 28)
		binary.LittleEndian.PutUint32(ack[12:16], 65536)
		_, _ = conn.Write(ack)
	}()

	opcPort := lnOPC.Addr().(*net.TCPAddr).Port
	opcProf, err := ProbeOPCUA(context.Background(), "127.0.0.1", opcPort, time.Second)
	if err != nil || opcProf.Protocol != "OPC-UA" {
		t.Fatalf("ProbeOPCUA failed: %+v, err=%v", opcProf, err)
	}

	// 3. IEC-104 loopback mock
	ln104, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 104 failed: %v", err)
	}
	defer ln104.Close()
	go func() {
		conn, err := ln104.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 16)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte{0x68, 0x04, 0x0b, 0x00, 0x00, 0x00})
	}()

	p104 := ln104.Addr().(*net.TCPAddr).Port
	prof104, err := ProbeIEC104(context.Background(), "127.0.0.1", p104, time.Second)
	if err != nil || !strings.Contains(prof104.Details, "STARTDT con") {
		t.Fatalf("ProbeIEC104 failed: %+v, err=%v", prof104, err)
	}
}
