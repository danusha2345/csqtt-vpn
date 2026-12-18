//go:build darwin

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	darwinTunMTU    = 1300
	darwinTunOffset = 4 // BSD utun 4-byte address family header
)

var darwinBypassCIDRs = []string{
	"87.240.128.0/18", "95.142.192.0/20", "95.213.0.0/18", "185.32.248.0/22",
	"94.100.176.0/20", "217.20.144.0/20", "217.69.128.0/20", "185.6.244.0/22",
}

type darwinBridge struct {
	device   tun.Device
	name     string
	conn     *net.UDPConn
	closing  atomic.Bool
	onError  func(error)
	wg       sync.WaitGroup
	traffic  trafficCounters
	dnsSvc   string
	origDNS  []string
	origSave bool
}

func newDarwinBridge(remote string, onError func(error)) (*darwinBridge, error) {
	endpoint, err := net.ResolveUDPAddr("udp4", remote)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp4", nil, endpoint)
	if err != nil {
		return nil, err
	}
	device, err := tun.CreateTUN("utun", darwinTunMTU)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	name, err := device.Name()
	if err != nil {
		_ = device.Close()
		_ = conn.Close()
		return nil, err
	}
	bridge := &darwinBridge{device: device, name: name, conn: conn, onError: onError}
	bridge.wg.Add(2)
	go bridge.tunToUDP()
	go bridge.udpToTUN()
	return bridge, nil
}

func (b *darwinBridge) fail(err error) {
	if err != nil && !b.closing.Load() && b.onError != nil {
		go b.onError(err)
	}
}

func (b *darwinBridge) tunToUDP() {
	defer b.wg.Done()
	batch := b.device.BatchSize()
	if batch < 1 {
		batch = 1
	}
	bufs := make([][]byte, batch)
	sizes := make([]int, batch)
	for i := range bufs {
		bufs[i] = make([]byte, darwinTunOffset+65535)
	}
	for !b.closing.Load() {
		n, err := b.device.Read(bufs, sizes, darwinTunOffset)
		if err != nil {
			b.fail(err)
			return
		}
		for i := 0; i < n; i++ {
			if sizes[i] <= 0 || darwinTunOffset+sizes[i] > len(bufs[i]) {
				continue
			}
			payload := bufs[i][darwinTunOffset : darwinTunOffset+sizes[i]]
			if _, err := b.conn.Write(payload); err != nil {
				b.fail(err)
				return
			}
			b.traffic.up.Add(int64(sizes[i]))
		}
	}
}

func (b *darwinBridge) udpToTUN() {
	defer b.wg.Done()
	buf := make([]byte, darwinTunOffset+65535)
	for !b.closing.Load() {
		n, err := b.conn.Read(buf[darwinTunOffset:])
		if err != nil {
			b.fail(err)
			return
		}
		forwarded, err := forwardIPPacket(buf[darwinTunOffset:darwinTunOffset+n], func(_ []byte) (int, error) {
			return b.device.Write([][]byte{buf[:darwinTunOffset+n]}, darwinTunOffset)
		}, func(err error) bool {
			return errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EMSGSIZE)
		})
		if err != nil {
			b.fail(err)
			return
		}
		if forwarded {
			b.traffic.down.Add(int64(n))
		}
	}
}

func (b *darwinBridge) Close() error {
	if b.closing.Swap(true) {
		return nil
	}
	_ = b.conn.Close()
	err := b.device.Close()
	b.wg.Wait()
	return err
}

func runDarwinCmd(name string, args ...string) (string, error) {
	return runDarwinCmdContext(context.Background(), name, args...)
}

func runDarwinCmdContext(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func platformClientName() string { return "csqtt-client" }

func (m *Manager) platformPreflight() error { return nil }

func (m *Manager) platformClientArgs() []string { return []string{"--listen", innerListen} }

func (m *Manager) addDarwinBypass(cidr string) error {
	m.routeMu.Lock()
	defer m.routeMu.Unlock()
	m.mu.Lock()
	gw := m.physGW
	already := m.routes[cidr]
	m.mu.Unlock()
	if gw == "" || cidr == "" || already {
		return nil
	}
	out, err := runDarwinCmd("route", "-n", "add", "-net", cidr, gw)
	if err != nil && !strings.Contains(strings.ToLower(out), "file exists") {
		return fmt.Errorf("route add %s: %w: %s", cidr, err, out)
	}
	m.mu.Lock()
	m.routes[cidr] = true
	m.mu.Unlock()
	return nil
}

func (m *Manager) startSystemRouting(ctx context.Context, serverHost, excludesCSV string, assigned tunnelConfig) error {
	routeOut, err := runDarwinCmdContext(ctx, "route", "-n", "get", "default")
	if err != nil {
		return fmt.Errorf("route get default: %w: %s", err, routeOut)
	}
	physical, err := parseDarwinDefaultRoute(routeOut)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.physGW, m.physIf, m.routes = physical.Gateway, physical.Dev, map[string]bool{}
	m.mu.Unlock()

	serverIP := resolveHost(serverHost)
	if serverIP == "" {
		return fmt.Errorf("не разрешён адрес сервера %s", serverHost)
	}
	if err := m.addDarwinBypass(serverIP + "/32"); err != nil {
		return err
	}
	for _, cidr := range darwinBypassCIDRs {
		if err := m.addDarwinBypass(cidr); err != nil {
			return err
		}
	}

	var domains []string
	for _, value := range strings.Split(excludesCSV, ",") {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if strings.Contains(value, "/") {
			if err := m.addDarwinBypass(value); err != nil {
				return err
			}
		} else if ip := net.ParseIP(value); ip != nil && ip.To4() != nil {
			if err := m.addDarwinBypass(ip.String() + "/32"); err != nil {
				return err
			}
		} else {
			domains = append(domains, expandBypassDomain(value)...)
			for _, cidr := range providerBypassCIDRs(value) {
				if err := m.addDarwinBypass(cidr); err != nil {
					return err
				}
			}
		}
	}

	bridge, err := newDarwinBridge(innerListen, func(cause error) {
		m.darwinBridgeFailed(cause)
	})
	if err != nil {
		return fmt.Errorf("macOS utun: %w", err)
	}
	m.mu.Lock()
	m.bridge = bridge
	m.mu.Unlock()

	if out, err := runDarwinCmdContext(ctx, "ifconfig", bridge.name, "inet", assigned.IP, assigned.IP, "mtu", strconv.Itoa(darwinTunMTU), "up"); err != nil {
		return fmt.Errorf("ifconfig %s: %w: %s", bridge.name, err, out)
	}
	for _, prefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if out, err := runDarwinCmdContext(ctx, "route", "-n", "add", "-net", prefix, "-interface", bridge.name); err != nil &&
			!strings.Contains(strings.ToLower(out), "file exists") {
			return fmt.Errorf("split route %s: %w: %s", prefix, err, out)
		}
	}
	m.log("✓ Системные маршруты направлены в %s", bridge.name)

	var bypassUpstream string
	if hwOut, err := runDarwinCmdContext(ctx, "networksetup", "-listallhardwareports"); err == nil {
		if svc := parseDarwinHardwarePort(hwOut, physical.Dev); svc != "" {
			bridge.dnsSvc = svc
			if dnsOut, err := runDarwinCmdContext(ctx, "networksetup", "-getdnsservers", svc); err == nil {
				bridge.origDNS = parseDarwinDNSServers(dnsOut)
				bridge.origSave = true
				for _, s := range bridge.origDNS {
					if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
						bypassUpstream = ip.String() + ":53"
						break
					}
				}
			}
		}
	}
	if err := m.startDNS(assigned.IP+":53", domains, bypassUpstream, assigned.DNS); err != nil {
		return err
	}
	if bridge.dnsSvc != "" {
		if out, err := runDarwinCmdContext(ctx, "networksetup", "-setdnsservers", bridge.dnsSvc, assigned.IP); err != nil {
			return fmt.Errorf("networksetup DNS (%s): %w: %s", bridge.dnsSvc, err, out)
		}
	}

	m.mu.Lock()
	m.sysActive = true
	m.mu.Unlock()
	return nil
}

func (m *Manager) darwinBridgeFailed(err error) {
	m.mu.Lock()
	intentional, callback, cmd := m.shuttingDown, m.onDown, m.client
	if !intentional {
		m.shuttingDown = true
	}
	m.mu.Unlock()
	if intentional {
		return
	}
	m.log("⛔ macOS utun bridge завершился: %v", err)
	m.stopSystemRouting()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	if callback != nil {
		callback()
	}
}

func (m *Manager) excludeHost(ip string) {
	if ip != "" {
		_ = m.addDarwinBypass(ip + "/32")
	}
}

func (m *Manager) stopSystemRouting() {
	m.stopDNS()
	m.routeMu.Lock()
	m.mu.Lock()
	bridge, _ := m.bridge.(*darwinBridge)
	routes := m.routes
	m.bridge, m.routes, m.sysActive = nil, map[string]bool{}, false
	m.physGW, m.physIf = "", ""
	m.mu.Unlock()

	if bridge != nil && bridge.dnsSvc != "" && bridge.origSave {
		args := []string{"-setdnsservers", bridge.dnsSvc}
		if len(bridge.origDNS) == 0 {
			args = append(args, "Empty")
		} else {
			args = append(args, bridge.origDNS...)
		}
		_, _ = runDarwinCmd("networksetup", args...)
	}
	for _, prefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		_, _ = runDarwinCmd("route", "-n", "delete", "-net", prefix)
	}
	for cidr := range routes {
		_, _ = runDarwinCmd("route", "-n", "delete", "-net", cidr)
	}
	m.routeMu.Unlock()
	if bridge != nil {
		_ = bridge.Close()
	}
}

func (m *Manager) cleanupStale(_ context.Context) {
	for _, prefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		_, _ = runDarwinCmd("route", "-n", "delete", "-net", prefix)
	}
}

func (m *Manager) Stats() (down, up int64, ok bool) {
	m.mu.Lock()
	bridge, isBridge := m.bridge.(*darwinBridge)
	active := m.sysActive
	m.mu.Unlock()
	if !active || !isBridge || bridge == nil {
		return 0, 0, false
	}
	down, up = bridge.traffic.snapshot()
	return down, up, true
}
