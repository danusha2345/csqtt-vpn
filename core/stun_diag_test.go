package core

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func startMockSTUNServer(t *testing.T, mappedIP net.IP, mappedPort int) string {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil || n < stunHeaderSize {
				return
			}
			resp := make([]byte, stunHeaderSize+12)
			binary.BigEndian.PutUint16(resp[0:2], stunBindingSuccess)
			binary.BigEndian.PutUint16(resp[2:4], 12)
			binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
			copy(resp[8:20], buf[8:20])
			binary.BigEndian.PutUint16(resp[20:22], stunAttrXorMappedAddr)
			binary.BigEndian.PutUint16(resp[22:24], 8)
			resp[24] = 0
			resp[25] = 0x01
			binary.BigEndian.PutUint16(resp[26:28], uint16(mappedPort)^uint16(stunMagicCookie>>16))
			var cookie [4]byte
			binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)
			ip4 := mappedIP.To4()
			for i := 0; i < 4; i++ {
				resp[28+i] = ip4[i] ^ cookie[i]
			}
			_, _ = pc.WriteToUDP(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestDiagnoseSTUNConeNAT(t *testing.T) {
	s1 := startMockSTUNServer(t, net.IPv4(203, 0, 113, 5), 51234)
	s2 := startMockSTUNServer(t, net.IPv4(203, 0, 113, 5), 51234)
	report := diagnoseSTUNWithServers(context.Background(), []string{s1, s2}, time.Second)
	if !strings.Contains(report.NATType, "Cone NAT") {
		t.Fatalf("expected Cone NAT, got %+v", report)
	}
	if report.MappedA != "203.0.113.5:51234" {
		t.Fatalf("unexpected mapped address: %+v", report)
	}
}

func TestDiagnoseSTUNSymmetricNAT(t *testing.T) {
	s1 := startMockSTUNServer(t, net.IPv4(203, 0, 113, 5), 51234)
	s2 := startMockSTUNServer(t, net.IPv4(203, 0, 113, 5), 51235)
	report := diagnoseSTUNWithServers(context.Background(), []string{s1, s2}, time.Second)
	if report.NATType != "Symmetric NAT" {
		t.Fatalf("expected Symmetric NAT, got %+v", report)
	}
}

func TestDiagnoseSTUNBlocked(t *testing.T) {
	// Слушаем UDP-сокет, который никогда не отвечает.
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	report := diagnoseSTUNWithServers(context.Background(), []string{pc.LocalAddr().String()}, 120*time.Millisecond)
	if report.NATType != "UDP Blocked" {
		t.Fatalf("expected UDP Blocked, got %+v", report)
	}
}

func TestClassifySTUNOpenInternet(t *testing.T) {
	localIP := net.IPv4(198, 51, 100, 10)
	localPort := 54321
	mapped := &net.UDPAddr{IP: localIP, Port: localPort}
	report := classifySTUNResults(localIP, localPort, []stunProbeResult{
		{server: "s1", mapped: mapped},
		{server: "s2", mapped: mapped},
	})
	if report.NATType != "Open Internet (No NAT)" {
		t.Fatalf("expected Open Internet (No NAT), got %+v", report)
	}
}

func TestLocalEgressIPv4AndResolveSTUNServer(t *testing.T) {
	addr, err := resolveSTUNServerIPv4(context.Background(), "127.0.0.1:19302")
	if err != nil {
		t.Fatalf("resolveSTUNServerIPv4 literal: %v", err)
	}
	if !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) || addr.Port != 19302 {
		t.Fatalf("unexpected addr: %+v", addr)
	}
	egress := localEgressIPv4(addr)
	if egress == nil || egress.IsUnspecified() {
		t.Fatalf("expected non-unspecified egress IPv4, got %v", egress)
	}
	if _, err := resolveSTUNServerIPv4(context.Background(), "127.0.0.1:99999"); err == nil {
		t.Fatal("expected error for invalid port")
	}
	if _, err := resolveSTUNServerIPv4(context.Background(), "[::1]:19302"); err == nil {
		t.Fatal("expected error for IPv6 literal")
	}
}

func TestFormatSTUNSectionLabelsMode(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	direct := formatSTUNSection(ctx, false)
	if !strings.Contains(direct, "[direct]") {
		t.Fatalf("expected direct label, got %q", direct)
	}
	vpn := formatSTUNSection(ctx, true)
	if !strings.Contains(vpn, "[VPN active") {
		t.Fatalf("expected VPN label, got %q", vpn)
	}
}
