package avahi

import "testing"

func TestAvahiIPv4WireTypes(t *testing.T) {
	for _, member := range []string{"ItemNew", "ItemRemove"} {
		event, ok := browserEvent(member, []any{int32(3), int32(0), "pi", "_ssh._tcp", "local", uint32(0)})
		if !ok || event.Protocol != 4 || event.IfIndex != 3 {
			t.Errorf("%s: IPv4 event was not translated: %+v", member, event)
		}
	}
	body := []any{int32(3), int32(0), "pi", "_ssh._tcp", "local", "pi.local", int32(0), "192.168.50.10", uint16(22), [][]byte{[]byte("desc=pi")}, uint32(0)}
	got, err := parseResolveBody(body)
	if err != nil || len(got.Addresses) != 1 || got.Addresses[0].String() != "192.168.50.10" || got.Port != 22 || got.TXT["desc"] != "pi" {
		t.Fatalf("IPv4 ResolveService reply: %+v, %v", got, err)
	}
	body[6] = int32(1)
	if _, err = parseResolveBody(body); err == nil {
		t.Fatal("IPv6 address protocol accepted")
	}
}
