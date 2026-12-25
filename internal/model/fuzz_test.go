package model

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

// FuzzDecodeService feeds arbitrary bytes through JSON decode + Validate.
// Invariants: never panic; Validate is deterministic; a record that
// validates must re-validate after a clone round-trip.
func FuzzDecodeService(f *testing.F) {
	f.Add([]byte(`{"id":"x","site":"home","type":"_ssh._tcp","instance":"pi","target":"home-pi.local","addresses":["192.168.50.10"],"port":22,"lease_remaining_ns":60000000000}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Add([]byte(`{"addresses":["::ffff:8.8.8.8"]}`))
	f.Add([]byte(`{"type":"_http._udp"}`))
	allowed := []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24"), netip.MustParsePrefix("10.0.0.0/8")}
	lims := Limits{MaxAddresses: 4, MaxTXTBytes: 1024, MaxLease: 300 * time.Second}
	f.Fuzz(func(t *testing.T, data []byte) {
		var rec ServiceRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			return // malformed JSON is rejected at decode, no panic expected
		}
		err1 := rec.Validate(allowed, lims)
		err2 := rec.Validate(allowed, lims)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("Validate non-deterministic for %q: %v vs %v", data, err1, err2)
		}
		if err1 == nil {
			if err := rec.Clone().Validate(allowed, lims); err != nil {
				t.Fatalf("clone of valid record %q rejected: %v", data, err)
			}
			if rec.ID != ComputeID(rec.Site, rec.Type, rec.Instance) {
				t.Fatalf("valid record %q has non-derived ID", data)
			}
		}
	})
}

func FuzzNormalizeServiceType(f *testing.F) {
	f.Add("_ssh._tcp")
	f.Add("_http._udp")
	f.Add("")
	f.Fuzz(func(t *testing.T, in string) {
		got, err := NormalizeServiceType(in)
		if err == nil {
			again, err2 := NormalizeServiceType(got)
			if err2 != nil || again != got {
				t.Fatalf("normalized type %q not idempotent: %q, %v", got, again, err2)
			}
		}
	})
}
