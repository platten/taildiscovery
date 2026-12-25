package protocol

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/platten/taildiscovery/internal/model"
)

func sampleSnapshot() Snapshot {
	return Snapshot{
		SchemaVersion: SchemaVersion, Site: "home", Epoch: "epoch-1", Revision: 7,
		GeneratedAt: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
		Records: []model.ServiceRecord{{
			ID: model.ComputeID("home", "_ssh._tcp", "pi"), Site: "home",
			Type: "_ssh._tcp", Instance: "pi", Target: "home-abc123.local",
			Addresses: []netip.Addr{netip.MustParseAddr("192.168.50.10")},
			Port:      22, TXT: map[string]string{"desc": "home pi"}, LeaseRemaining: 60 * time.Second,
		}},
	}
}

// API-01/10: encode/decode round-trip; oversized input rejected before decode.
func TestRoundTrip(t *testing.T) {
	data, err := Encode(sampleSnapshot())
	if err != nil {
		t.Fatalf("Encode() = %v", err)
	}
	got, err := Decode(data, MaxSnapshotBytes)
	if err != nil {
		t.Fatalf("Decode() = %v", err)
	}
	if got.Revision != 7 || got.Epoch != "epoch-1" || len(got.Records) != 1 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	if got.Records[0].LeaseRemaining != 60*time.Second {
		t.Fatalf("lease = %v, want 60s", got.Records[0].LeaseRemaining)
	}
	if got.Records[0].Addresses[0].String() != "192.168.50.10" {
		t.Fatalf("address = %v", got.Records[0].Addresses)
	}
}

func TestDecodeRejectsMalformed(t *testing.T) {
	valid, err := Encode(sampleSnapshot())
	if err != nil {
		t.Fatalf("Encode fixture: %v", err)
	}
	rep := func(old, new string) []byte {
		return bytes.Replace(valid, []byte(old), []byte(new), 1)
	}
	cases := map[string][]byte{
		"garbage":          []byte("{nope"),
		"empty":            []byte(``),
		"trailing":         append(append([]byte{}, valid...), []byte(" {}")...),
		"unknown field":    rep(`"site":`, `"surprise": 1, "site":`),
		"wrong schema":     rep(`"schema_version":1`, `"schema_version":2`),
		"empty epoch":      rep(`"epoch":"epoch-1"`, `"epoch":""`),
		"bad id":           rep(`"id":"`, `"id":"deadbeef`),
		"negative lease":   rep(`"lease_remaining_seconds":60`, `"lease_remaining_seconds":-1`),
		"huge lease":       rep(`"lease_remaining_seconds":60`, `"lease_remaining_seconds":99999`),
		"public addr":      rep(`"192.168.50.10"`, `"8.8.8.8"`),
		"bad port":         rep(`"port":22`, `"port":0`),
		"bad type":         rep(`"_ssh._tcp"`, `"_http._udp"`),
		"bad generated_at": rep(`"generated_at":"`, `"generated_at":"not-a-date`),
	}
	// Duplicate record IDs: duplicate the first record in the JSON.
	var doc map[string]any
	if err := json.Unmarshal(valid, &doc); err != nil {
		t.Fatal(err)
	}
	recs := doc["records"].([]any)
	doc["records"] = append(recs, recs[0])
	dup, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	cases["duplicate ids"] = dup
	for name, data := range cases {
		if _, err := Decode(data, MaxSnapshotBytes); err == nil {
			t.Errorf("%s: Decode succeeded, want error", name)
		}
	}
}

func TestEncodeRejectsInvalid(t *testing.T) {
	base := sampleSnapshot()
	mut := func(f func(*Snapshot)) Snapshot { s := base; f(&s); return s }
	cases := map[string]Snapshot{
		"wrong schema":      mut(func(s *Snapshot) { s.SchemaVersion = 2 }),
		"empty epoch":       mut(func(s *Snapshot) { s.Epoch = "" }),
		"duplicate ids":     mut(func(s *Snapshot) { s.Records = append(s.Records, s.Records[0]) }),
		"wrong record site": mut(func(s *Snapshot) { s.Records[0].Site = "remote" }),
		"bad id":            mut(func(s *Snapshot) { s.Records[0].ID = "deadbeef" }),
		"negative lease":    mut(func(s *Snapshot) { s.Records[0].LeaseRemaining = -time.Second }),
		"huge lease":        mut(func(s *Snapshot) { s.Records[0].LeaseRemaining = time.Hour * 10 }),
		"bad port":          mut(func(s *Snapshot) { s.Records[0].Port = 0 }),
		"bad type":          mut(func(s *Snapshot) { s.Records[0].Type = "_http._udp" }),
		"no generated_at":   mut(func(s *Snapshot) { s.GeneratedAt = time.Time{} }),
	}
	for name, s := range cases {
		if _, err := Encode(s); err == nil {
			t.Errorf("%s: Encode succeeded, want error", name)
		}
	}
}

func TestDecodeEnforcesSizeBoundFirst(t *testing.T) {
	data := bytes.Repeat([]byte(" "), MaxSnapshotBytes+1)
	if _, err := Decode(data, MaxSnapshotBytes); err == nil {
		t.Fatal("oversized input decoded, want size error")
	}
	valid, err := Encode(sampleSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(valid, 10); err == nil {
		t.Fatal("Decode with tiny limit succeeded, want error")
	}
}

func TestEmptySnapshotRoundTrip(t *testing.T) {
	s := Snapshot{SchemaVersion: SchemaVersion, Site: "home", Epoch: "e2", Revision: 0,
		GeneratedAt: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC), Records: nil}
	data, err := Encode(s)
	if err != nil {
		t.Fatalf("Encode empty: %v", err)
	}
	got, err := Decode(data, MaxSnapshotBytes)
	if err != nil || len(got.Records) != 0 {
		t.Fatalf("Decode empty: %v %+v", err, got)
	}
}
