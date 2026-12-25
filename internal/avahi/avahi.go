// Package avahi implements the real Avahi D-Bus transports behind the
// discovery.Transport/discovery.Resolver and publish.ServiceTransport
// interfaces. Live-daemon behavior (AV-07/AV-08, PUB-07) is not
// verifiable without Linux + Avahi; the parsing and signal-mapping
// logic is unit-tested here and the D-Bus call shapes follow the
// upstream Avahi interface definitions.
package avahi

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/platten/taildiscovery/internal/discovery"
	"github.com/platten/taildiscovery/internal/publish"
)

const (
	serverDest   = "org.freedesktop.Avahi"
	serverPath   = dbus.ObjectPath("/") // Avahi 0.8 registers the Server object at the root path
	serverIface  = "org.freedesktop.Avahi.Server"
	server2Iface = "org.freedesktop.Avahi.Server2" // GetNetworkInterfaceIndexByName lives here
	browserIface = "org.freedesktop.Avahi.ServiceBrowser"
	groupIface   = "org.freedesktop.Avahi.EntryGroup"
	protoIPv4    = int32(0) // AVAHI_PROTO_INET, not the IP version
	// publishNoReverse (AVAHI_PUBLISH_NO_REVERSE) suppresses the reverse
	// PTR: the daemon already owns the reverse record for each
	// interface address under its own hostname, so publishing one
	// would collide. SRV resolution only needs the forward A record.
	publishNoReverse = uint32(16)
)

// Transport implements discovery.Transport against the system D-Bus.
type Transport struct{}

func (Transport) Start(ctx context.Context, ifindex int, types []string, ch chan<- discovery.RawEvent) error {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return fmt.Errorf("avahi: system bus: %w", err)
	}
	defer conn.Close()
	server := conn.Object(serverDest, serverPath)
	var browsers []dbus.ObjectPath
	freeAll := func() {
		for _, b := range browsers {
			_ = conn.Object(serverDest, b).Call(browserIface+".Free", 0).Store()
		}
	}
	for _, t := range types {
		var path dbus.ObjectPath
		if err := server.Call(serverIface+".ServiceBrowserNew", 0,
			int32(ifindex), protoIPv4, t, "local", uint32(0)).Store(&path); err != nil {
			freeAll()
			return fmt.Errorf("avahi: browser for %s: %w", t, err)
		}
		browsers = append(browsers, path)
	}
	_ = conn.AddMatchSignal(
		dbus.WithMatchSender(serverDest),
		dbus.WithMatchInterface(browserIface),
	)
	sigCh := make(chan *dbus.Signal, 64)
	conn.Signal(sigCh)
	done := make(chan error, 1)
	go func() {
		for sig := range sigCh {
			short := sig.Name
			if i := strings.LastIndex(short, "."); i >= 0 {
				short = short[i+1:]
			}
			if short != "ItemNew" && short != "ItemRemove" {
				continue
			}
			ev, ok := browserEvent(short, sig.Body)
			if !ok {
				continue
			}
			select {
			case ch <- ev:
			case <-ctx.Done():
				return
			}
		}
		done <- errors.New("avahi: D-Bus connection closed")
	}()
	select {
	case <-ctx.Done():
		freeAll()
		return nil
	case err := <-done:
		freeAll()
		return err
	}
}

func browserEvent(member string, body []any) (discovery.RawEvent, bool) {
	if len(body) != 6 {
		return discovery.RawEvent{}, false
	}
	ifindex, ok1 := body[0].(int32)
	proto, ok2 := body[1].(int32)
	name, ok3 := body[2].(string)
	typ, ok4 := body[3].(string)
	domain, ok5 := body[4].(string)
	_, ok6 := body[5].(uint32)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || ifindex <= 0 || proto != protoIPv4 || name == "" || typ == "" || !localDomain(domain) {
		return discovery.RawEvent{}, false
	}
	var kind discovery.Kind
	switch member {
	case "ItemNew":
		kind = discovery.Added
	case "ItemRemove":
		kind = discovery.Removed
	default:
		return discovery.RawEvent{}, false
	}
	return discovery.RawEvent{
		Kind: kind, ServiceType: typ, Instance: name,
		IfIndex: int(ifindex), Protocol: 4,
	}, true
}

// Resolver implements discovery.Resolver via ResolveService.
type Resolver struct{}

func (Resolver) Resolve(ctx context.Context, ifindex int, serviceType, instance string) (discovery.Resolved, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return discovery.Resolved{}, fmt.Errorf("avahi: system bus: %w", err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	call := conn.Object(serverDest, serverPath).CallWithContext(ctx, serverIface+".ResolveService", 0,
		int32(ifindex), protoIPv4, instance, serviceType, "local", protoIPv4, uint32(0))
	if call.Err != nil {
		return discovery.Resolved{}, fmt.Errorf("avahi: resolve %s: %w", instance, call.Err)
	}
	res, err := parseResolveBody(call.Body)
	if err == nil && (res.IfIndex != ifindex || call.Body[2] != instance || call.Body[3] != serviceType) {
		return discovery.Resolved{}, errors.New("avahi: resolve identity mismatch")
	}
	return res, err
}

func localDomain(domain string) bool {
	return strings.EqualFold(strings.TrimSuffix(domain, "."), "local")
}

// parseResolveBody decodes Avahi's exact ResolveService wire tuple.
func parseResolveBody(body []any) (discovery.Resolved, error) {
	if len(body) != 11 {
		return discovery.Resolved{}, errors.New("avahi: invalid resolve reply length")
	}
	ifindex, ok1 := body[0].(int32)
	proto, ok2 := body[1].(int32)
	name, ok3 := body[2].(string)
	typ, ok4 := body[3].(string)
	domain, ok5 := body[4].(string)
	host, ok6 := body[5].(string)
	addrProto, ok7 := body[6].(int32)
	addrText, ok8 := body[7].(string)
	port, ok9 := body[8].(uint16)
	txt, ok10 := body[9].([][]byte)
	_, ok11 := body[10].(uint32)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 || !ok9 || !ok10 || !ok11 ||
		ifindex <= 0 || proto != protoIPv4 || addrProto != protoIPv4 || name == "" || typ == "" || !localDomain(domain) || host == "" || port == 0 || len(txt) > 256 {
		return discovery.Resolved{}, errors.New("avahi: invalid resolve reply")
	}
	addr, err := netip.ParseAddr(addrText)
	if err != nil || !addr.Is4() {
		return discovery.Resolved{}, errors.New("avahi: invalid IPv4 resolve address")
	}
	return discovery.Resolved{Addresses: []netip.Addr{addr}, Port: int(port), TXT: parseTXT(txt), IfIndex: int(ifindex)}, nil
}

func parseTXT(raw [][]byte) map[string]string {
	out := make(map[string]string, len(raw))
	for _, b := range raw {
		entry := string(b)
		if k, v, ok := strings.Cut(entry, "="); ok {
			out[k] = v
		} else {
			out[entry] = ""
		}
	}
	return out
}

// txtBytes encodes a TXT map deterministically (sorted keys) as
// [][]byte, the daemon's aay type.
func txtBytes(txt map[string]string) [][]byte {
	keys := make([]string, 0, len(txt))
	for k := range txt {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([][]byte, 0, len(keys))
	for _, k := range keys {
		out = append(out, []byte(k+"="+txt[k]))
	}
	return out
}

// entryGroupClient is the daemon-call boundary for entry groups. It
// mirrors the upstream interface signatures exactly: interface and
// protocol are int32, AddService port is uint16 (D-Bus 'q'), TXT is
// aay, and AddAddress takes flags before the host name.
type entryGroupClient interface {
	NewEntryGroup() (dbus.ObjectPath, error)
	AddService(group dbus.ObjectPath, ifindex int32, name, typ, domain, host string, port uint16, txt [][]byte) error
	AddAddress(group dbus.ObjectPath, ifindex int32, flags uint32, name, address string) error
	Commit(group dbus.ObjectPath) error
	Reset(group dbus.ObjectPath) error
	Free(group dbus.ObjectPath) error
	Close() error
}

type dbusEntryGroupClient struct{ conn *dbus.Conn }

func (c *dbusEntryGroupClient) call(group dbus.ObjectPath, method string, args ...any) error {
	return c.conn.Object(serverDest, group).Call(groupIface+"."+method, 0, args...).Store()
}
func (c *dbusEntryGroupClient) NewEntryGroup() (dbus.ObjectPath, error) {
	var path dbus.ObjectPath
	if err := c.conn.Object(serverDest, serverPath).Call(serverIface+".EntryGroupNew", 0).Store(&path); err != nil {
		return "", err
	}
	return path, nil
}
func (c *dbusEntryGroupClient) AddService(group dbus.ObjectPath, ifindex int32, name, typ, domain, host string, port uint16, txt [][]byte) error {
	return c.call(group, "AddService", ifindex, protoIPv4, uint32(0), name, typ, domain, host, port, txt)
}
func (c *dbusEntryGroupClient) AddAddress(group dbus.ObjectPath, ifindex int32, flags uint32, name, address string) error {
	return c.call(group, "AddAddress", ifindex, protoIPv4, flags, name, address)
}
func (c *dbusEntryGroupClient) Commit(group dbus.ObjectPath) error { return c.call(group, "Commit") }
func (c *dbusEntryGroupClient) Reset(group dbus.ObjectPath) error  { return c.call(group, "Reset") }
func (c *dbusEntryGroupClient) Free(group dbus.ObjectPath) error   { return c.call(group, "Free") }
func (c *dbusEntryGroupClient) Close() error                       { return c.conn.Close() }

// EntryGroupTransport implements publish.ServiceTransport and
// discovery.InterfaceResolver against Avahi entry groups. Entry groups
// are owned by the D-Bus connection that created them, so one
// connection is held for the transport's lifetime; closing it would
// withdraw every live publication.
type EntryGroupTransport struct {
	mu      sync.Mutex
	conn    entryGroupClient
	factory func() (entryGroupClient, error)
}

func NewEntryGroupTransport() *EntryGroupTransport {
	return &EntryGroupTransport{factory: func() (entryGroupClient, error) {
		conn, err := dbus.ConnectSystemBus()
		if err != nil {
			return nil, err
		}
		return &dbusEntryGroupClient{conn: conn}, nil
	}}
}

func NewEntryGroupTransportWithFactory(factory func() (entryGroupClient, error)) *EntryGroupTransport {
	return &EntryGroupTransport{factory: factory}
}

// client returns the persistent client, connecting on first use or
// after a dropped connection.
func (t *EntryGroupTransport) getClient() (entryGroupClient, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conn != nil {
		return t.conn, nil
	}
	c, err := t.factory()
	if err != nil {
		return nil, fmt.Errorf("avahi: system bus: %w", err)
	}
	t.conn = c
	return c, nil
}

// drop discards the current client so the next operation reconnects.
func (t *EntryGroupTransport) drop() {
	t.mu.Lock()
	if t.conn != nil {
		_ = t.conn.Close()
		t.conn = nil
	}
	t.mu.Unlock()
}

// Close releases the persistent connection, withdrawing all groups.
func (t *EntryGroupTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conn == nil {
		return nil
	}
	err := t.conn.Close()
	t.conn = nil
	return err
}

// Index is a read-only lookup; a short-lived connection is safe here.
func (t *EntryGroupTransport) Index(name string) (int, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return 0, fmt.Errorf("avahi: system bus: %w", err)
	}
	defer conn.Close()
	var idx int32
	if err := conn.Object(serverDest, serverPath).Call(
		server2Iface+".GetNetworkInterfaceIndexByName", 0, name).Store(&idx); err != nil {
		return 0, fmt.Errorf("avahi: interface %q: %w", name, err)
	}
	if idx <= 0 {
		return 0, fmt.Errorf("avahi: interface %q has invalid index %d", name, idx)
	}
	return int(idx), nil
}

func (t *EntryGroupTransport) Add(ctx context.Context, ifindex int, p publish.Publication) (string, error) {
	c, err := t.getClient()
	if err != nil {
		return "", err
	}
	group, err := c.NewEntryGroup()
	if err != nil {
		t.drop() // connection may be dead; reconnect next time
		return "", fmt.Errorf("avahi: entry group: %w", err)
	}
	cleanup := func() {
		if err := c.Free(group); err != nil {
			t.drop()
		}
	}
	if err := c.AddService(group, int32(ifindex), p.Instance, p.Type, "", p.Target, uint16(p.Port), txtBytes(p.TXT)); err != nil {
		cleanup()
		return "", fmt.Errorf("avahi: add service %s: %w", p.Instance, err)
	}
	for _, addr := range p.Addresses {
		if err := c.AddAddress(group, int32(ifindex), publishNoReverse, p.Target, addr.String()); err != nil {
			cleanup()
			return "", fmt.Errorf("avahi: add address %s: %w", addr, err)
		}
	}
	if err := c.Commit(group); err != nil {
		cleanup()
		return "", fmt.Errorf("avahi: commit %s: %w", p.Instance, err)
	}
	return string(group), nil
}

func (t *EntryGroupTransport) Remove(ctx context.Context, group string) error {
	c, err := t.getClient()
	if err != nil {
		return err
	}
	path := dbus.ObjectPath(group)
	_ = c.Reset(path) // best effort: goodbye, then free
	if err := c.Free(path); err != nil {
		t.drop()
		return fmt.Errorf("avahi: free group %s: %w", group, err)
	}
	return nil
}
