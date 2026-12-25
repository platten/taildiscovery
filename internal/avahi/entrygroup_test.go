package avahi

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/platten/taildiscovery/internal/publish"
)

// fakeEntryGroupClient records the exact wire-level arguments the
// transport passes, so type/order regressions (port q, TXT aay,
// AddAddress flags+name) fail here even without a daemon.
type fakeEntryGroupClient struct {
	events     []string
	addService []any // ifindex, name, type, domain, host, port, txt
	addAddress []any // ifindex, name, address
	newErr     error
	addAddrErr error
	closed     bool
	groupCount int
}

func (f *fakeEntryGroupClient) NewEntryGroup() (dbus.ObjectPath, error) {
	if f.newErr != nil {
		return "", f.newErr
	}
	f.groupCount++
	return dbus.ObjectPath("/org/freedesktop/Avahi/EntryGroup/" + string(rune('0'+f.groupCount))), nil
}
func (f *fakeEntryGroupClient) AddService(group dbus.ObjectPath, ifindex int32, name, typ, domain, host string, port uint16, txt [][]byte) error {
	f.events = append(f.events, "addservice")
	f.addService = []any{ifindex, name, typ, domain, host, port, txt}
	return nil
}
func (f *fakeEntryGroupClient) AddAddress(group dbus.ObjectPath, ifindex int32, flags uint32, name, address string) error {
	f.events = append(f.events, "addaddress")
	f.addAddress = []any{ifindex, flags, name, address}
	return f.addAddrErr
}
func (f *fakeEntryGroupClient) Commit(group dbus.ObjectPath) error {
	f.events = append(f.events, "commit")
	return nil
}
func (f *fakeEntryGroupClient) Reset(group dbus.ObjectPath) error {
	f.events = append(f.events, "reset")
	return nil
}
func (f *fakeEntryGroupClient) Free(group dbus.ObjectPath) error {
	f.events = append(f.events, "free")
	return nil
}
func (f *fakeEntryGroupClient) Close() error { f.closed = true; return nil }

func testPublication() publish.Publication {
	return publish.Publication{
		ID: "home-pi", Type: "_ssh._tcp", Instance: "home-pi",
		Target: "pi.local", Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")},
		Port: 22, TXT: map[string]string{"desc": "x"},
	}
}

// PUB-07 lifetime: Add must not close the connection that owns the
// committed group; Remove must use the same connection.
func TestEntryGroupTransportKeepsConnectionAcrossAddAndRemove(t *testing.T) {
	fake := &fakeEntryGroupClient{}
	factoryCalls := 0
	tr := NewEntryGroupTransportWithFactory(func() (entryGroupClient, error) {
		factoryCalls++
		return fake, nil
	})
	group, err := tr.Add(context.Background(), 3, testPublication())
	if err != nil {
		t.Fatal(err)
	}
	if fake.closed {
		t.Fatal("Add closed the owning D-Bus connection")
	}
	if err := tr.Remove(context.Background(), group); err != nil {
		t.Fatal(err)
	}
	if factoryCalls != 1 {
		t.Fatalf("factory calls = %d, want 1 (one persistent connection)", factoryCalls)
	}
	if !reflect.DeepEqual(fake.events, []string{"addservice", "addaddress", "commit", "reset", "free"}) {
		t.Fatalf("events = %v", fake.events)
	}
}

// Wire shape: AddAddress binds the host name, AddService uses the
// daemon's port/TXT types.
func TestEntryGroupTransportWireShape(t *testing.T) {
	fake := &fakeEntryGroupClient{}
	tr := NewEntryGroupTransportWithFactory(func() (entryGroupClient, error) { return fake, nil })
	if _, err := tr.Add(context.Background(), 3, testPublication()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(fake.addAddress, []any{int32(3), uint32(16), "pi.local", "192.168.50.10"}) {
		t.Fatalf("AddAddress = %v, want [3 16 pi.local 192.168.50.10]", fake.addAddress)
	}
	if !reflect.DeepEqual(fake.addService, []any{int32(3), "home-pi", "_ssh._tcp", "", "pi.local", uint16(22), [][]byte{[]byte("desc=x")}}) {
		t.Fatalf("AddService = %v", fake.addService)
	}
}

// A failed Add frees the half-built group and returns the error.
func TestEntryGroupTransportFailureFreesGroup(t *testing.T) {
	fake := &fakeEntryGroupClient{addAddrErr: errors.New("boom")}
	tr := NewEntryGroupTransportWithFactory(func() (entryGroupClient, error) { return fake, nil })
	if _, err := tr.Add(context.Background(), 3, testPublication()); err == nil {
		t.Fatal("Add succeeded despite AddAddress failure")
	}
	if !reflect.DeepEqual(fake.events, []string{"addservice", "addaddress", "free"}) {
		t.Fatalf("events = %v", fake.events)
	}
}

// If NewEntryGroup fails the transport drops the client and the next
// Add reconnects through the factory.
func TestEntryGroupTransportReconnectsAfterNewFailure(t *testing.T) {
	bad := &fakeEntryGroupClient{newErr: errors.New("bus down")}
	good := &fakeEntryGroupClient{}
	clients := []entryGroupClient{bad, good}
	i := 0
	tr := NewEntryGroupTransportWithFactory(func() (entryGroupClient, error) {
		c := clients[i]
		i++
		return c, nil
	})
	if _, err := tr.Add(context.Background(), 3, testPublication()); err == nil {
		t.Fatal("first Add succeeded with failing client")
	}
	if _, err := tr.Add(context.Background(), 3, testPublication()); err != nil {
		t.Fatalf("second Add after reconnect: %v", err)
	}
	if i != 2 {
		t.Fatalf("factory calls = %d, want 2", i)
	}
}
