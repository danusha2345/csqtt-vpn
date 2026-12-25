package core

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"
)

const (
	stunMagicCookie         uint32 = 0x2112A442
	stunBindingRequest      uint16 = 0x0001
	stunBindingSuccess      uint16 = 0x0101
	stunAttrMappedAddress   uint16 = 0x0001
	stunAttrXorMappedAddr   uint16 = 0x0020
	stunHeaderSize                 = 20
	stunDefaultProbeTimeout        = 2500 * time.Millisecond
	stunOverallTimeout             = 8 * time.Second
)

var defaultSTUNServers = []string{
	"stun.l.google.com:19302",
	"stun1.l.google.com:19302",
	"stun.cloudflare.com:3478",
}

// STUNReport — результат диагностики NAT по RFC 5389.
type STUNReport struct {
	NATType string
	MappedA string
	MappedB string
	ServerA string
	ServerB string
	Details string
}

func (r STUNReport) String() string {
	if r.Details != "" {
		return fmt.Sprintf("STUN NAT: %s (%s)", r.NATType, r.Details)
	}
	return fmt.Sprintf("STUN NAT: %s", r.NATType)
}

type stunProbeResult struct {
	server string
	remote *net.UDPAddr
	mapped *net.UDPAddr
}

func formatSTUNSection(ctx context.Context, vpnActive bool) string {
	mode := "direct"
	if vpnActive {
		mode = "VPN active — measures tunnel egress, not direct ISP NAT"
	}
	return fmt.Sprintf("\n$ stun-nat-check [%s]\n%s\n", mode, DiagnoseSTUN(ctx).String())
}

func isInterfaceUp(name string) bool {
	iface, err := net.InterfaceByName(name)
	return err == nil && iface.Flags&net.FlagUp != 0
}

// DiagnoseSTUN определяет тип NAT, отправляя STUN Binding Request с одного
// локального UDP-сокета на два разных STUN-сервера.
func DiagnoseSTUN(ctx context.Context) STUNReport {
	return diagnoseSTUNWithServers(ctx, defaultSTUNServers, stunDefaultProbeTimeout)
}

func diagnoseSTUNWithServers(ctx context.Context, servers []string, timeout time.Duration) STUNReport {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return STUNReport{NATType: "Unknown", Details: fmt.Sprintf("udp socket error: %v", err)}
	}
	defer conn.Close()

	var results []stunProbeResult
	for _, srv := range servers {
		if len(results) >= 2 || ctx.Err() != nil {
			break
		}
		remote, mapped, err := stunProbe(ctx, conn, srv, timeout)
		if err == nil && mapped != nil {
			results = append(results, stunProbeResult{server: srv, remote: remote, mapped: mapped})
		}
	}

	if len(results) == 0 {
		return STUNReport{
			NATType: "UDP Blocked",
			Details: "ни один STUN-сервер не ответил",
		}
	}

	var localIP net.IP
	var localPort int
	if localAddr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		localPort = localAddr.Port
		if localAddr.IP != nil && !localAddr.IP.IsUnspecified() {
			localIP = localAddr.IP.To4()
		}
	}
	if localIP == nil {
		localIP = localEgressIPv4(results[0].remote)
	}
	return classifySTUNResults(localIP, localPort, results)
}

func classifySTUNResults(localIP net.IP, localPort int, results []stunProbeResult) STUNReport {
	first := results[0]
	if len(results) == 1 {
		return STUNReport{
			NATType: "NAT Detected (partial)",
			ServerA: first.server,
			MappedA: first.mapped.String(),
			Details: fmt.Sprintf("ответил только %s → %s", first.server, first.mapped.String()),
		}
	}

	second := results[1]
	if localIP != nil && !localIP.IsUnspecified() && localPort > 0 &&
		first.mapped.IP.Equal(localIP) && first.mapped.Port == localPort &&
		second.mapped.IP.Equal(localIP) && second.mapped.Port == localPort {
		return STUNReport{
			NATType: "Open Internet (No NAT)",
			ServerA: first.server,
			ServerB: second.server,
			MappedA: first.mapped.String(),
			MappedB: second.mapped.String(),
			Details: fmt.Sprintf("%s / %s", first.mapped.String(), second.mapped.String()),
		}
	}

	if first.mapped.IP.Equal(second.mapped.IP) && first.mapped.Port == second.mapped.Port {
		return STUNReport{
			NATType: "Endpoint-Independent NAT (Cone NAT)",
			ServerA: first.server,
			ServerB: second.server,
			MappedA: first.mapped.String(),
			MappedB: second.mapped.String(),
			Details: fmt.Sprintf("внешний адрес стабилен: %s", first.mapped.String()),
		}
	}

	return STUNReport{
		NATType: "Symmetric NAT",
		ServerA: first.server,
		ServerB: second.server,
		MappedA: first.mapped.String(),
		MappedB: second.mapped.String(),
		Details: fmt.Sprintf("%s → %s, %s → %s", first.server, first.mapped.String(), second.server, second.mapped.String()),
	}
}

func resolveSTUNServerIPv4(ctx context.Context, server string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(server)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid STUN port %q", portStr)
	}
	if ip := net.ParseIP(host); ip != nil {
		ip4 := ip.To4()
		if ip4 == nil {
			return nil, fmt.Errorf("STUN host %q is not IPv4", host)
		}
		return &net.UDPAddr{IP: ip4, Port: port}, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ipAddr := range ips {
		if ip4 := ipAddr.IP.To4(); ip4 != nil {
			return &net.UDPAddr{IP: ip4, Port: port}, nil
		}
	}
	return nil, fmt.Errorf("no IPv4 address for STUN host %q", host)
}

func localEgressIPv4(remote *net.UDPAddr) net.IP {
	if remote == nil || remote.IP == nil || remote.IP.To4() == nil {
		return nil
	}
	dialConn, err := net.DialUDP("udp4", nil, remote)
	if err != nil {
		return nil
	}
	defer dialConn.Close()
	addr, ok := dialConn.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP == nil {
		return nil
	}
	return addr.IP.To4()
}

func stunProbe(ctx context.Context, conn *net.UDPConn, server string, timeout time.Duration) (*net.UDPAddr, *net.UDPAddr, error) {
	resolveCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	remote, err := resolveSTUNServerIPv4(resolveCtx, server)
	if err != nil {
		return nil, nil, err
	}
	req, txID, err := buildSTUNBindingRequest()
	if err != nil {
		return nil, nil, err
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, nil, err
	}
	if _, err := conn.WriteToUDP(req, remote); err != nil {
		return nil, nil, err
	}
	buf := make([]byte, 512)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return nil, nil, err
		}
		mapped, err := parseSTUNBindingResponse(buf[:n], txID)
		if err == nil {
			return remote, mapped, nil
		}
	}
}

func buildSTUNBindingRequest() ([]byte, [12]byte, error) {
	var txID [12]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return nil, txID, err
	}
	pkt := make([]byte, stunHeaderSize)
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(pkt[2:4], 0)
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	return pkt, txID, nil
}

func parseSTUNBindingResponse(pkt []byte, expectedTx [12]byte) (*net.UDPAddr, error) {
	if len(pkt) < stunHeaderSize {
		return nil, errors.New("short STUN packet")
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != stunBindingSuccess {
		return nil, errors.New("not a STUN binding success response")
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != stunMagicCookie {
		return nil, errors.New("invalid STUN magic cookie")
	}
	for i := 0; i < 12; i++ {
		if pkt[8+i] != expectedTx[i] {
			return nil, errors.New("STUN transaction ID mismatch")
		}
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if stunHeaderSize+msgLen > len(pkt) {
		return nil, errors.New("truncated STUN payload")
	}

	var fallbackMapped *net.UDPAddr
	offset := stunHeaderSize
	end := stunHeaderSize + msgLen
	for offset+4 <= end {
		attrType := binary.BigEndian.Uint16(pkt[offset : offset+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[offset+2 : offset+4]))
		offset += 4
		if offset+attrLen > end {
			break
		}
		val := pkt[offset : offset+attrLen]
		switch attrType {
		case stunAttrXorMappedAddr:
			if addr, ok := decodeSTUNAddress(val, true); ok {
				return addr, nil
			}
		case stunAttrMappedAddress:
			if addr, ok := decodeSTUNAddress(val, false); ok && fallbackMapped == nil {
				fallbackMapped = addr
			}
		}
		// STUN attributes are padded to 4-byte boundaries.
		if rem := attrLen % 4; rem != 0 {
			offset += attrLen + (4 - rem)
		} else {
			offset += attrLen
		}
	}
	if fallbackMapped != nil {
		return fallbackMapped, nil
	}
	return nil, errors.New("STUN response missing mapped address")
}

func decodeSTUNAddress(val []byte, xor bool) (*net.UDPAddr, bool) {
	if len(val) < 8 || val[1] != 0x01 { // IPv4 only
		return nil, false
	}
	port := binary.BigEndian.Uint16(val[2:4])
	ip := make(net.IP, 4)
	copy(ip, val[4:8])
	if xor {
		port ^= uint16(stunMagicCookie >> 16)
		var cookie [4]byte
		binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)
		for i := 0; i < 4; i++ {
			ip[i] ^= cookie[i]
		}
	}
	return &net.UDPAddr{IP: ip, Port: int(port)}, true
}
