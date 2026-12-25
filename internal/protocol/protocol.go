// Package protocol defines the versioned JSON snapshot exchanged over
// the authenticated catalogue API. Decoding enforces the size bound
// before parsing, rejects unknown and trailing fields, and validates
// every record. Leases travel as whole seconds so negative or overflow
// values are rejected at decode time.
package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/platten/taildiscovery/internal/model"
)

const (
	// SchemaVersion is the only supported snapshot schema.
	SchemaVersion = 1
	// MaxSnapshotBytes is the absolute snapshot size bound.
	MaxSnapshotBytes = 1 << 20
	// MaxRecords is the absolute snapshot record-count bound.
	MaxRecords = 1000
	// MaxLeaseSeconds bounds lease_remaining_seconds on the wire.
	MaxLeaseSeconds = 3600
)

// Snapshot is one catalogue view for one authorized peer.
type Snapshot struct {
	SchemaVersion int
	Site          string
	Epoch         string
	Revision      uint64
	GeneratedAt   time.Time
	Records       []model.ServiceRecord
}

type wireRecord struct {
	ID             string            `json:"id"`
	Site           string            `json:"site"`
	Type           string            `json:"type"`
	Instance       string            `json:"instance"`
	Target         string            `json:"target"`
	Addresses      []string          `json:"addresses"`
	Port           int               `json:"port"`
	TXT            map[string]string `json:"txt,omitempty"`
	LeaseRemaining int               `json:"lease_remaining_seconds"`
}

type wireSnapshot struct {
	SchemaVersion int          `json:"schema_version"`
	Site          string       `json:"site"`
	Epoch         string       `json:"epoch"`
	Revision      uint64       `json:"revision"`
	GeneratedAt   string       `json:"generated_at"`
	Records       []wireRecord `json:"records"`
}

// Encode validates and serializes a snapshot, enforcing the size bound.
func Encode(s Snapshot) ([]byte, error) {
	if err := validateSnapshot(s); err != nil {
		return nil, err
	}
	ws := wireSnapshot{
		SchemaVersion: s.SchemaVersion, Site: s.Site, Epoch: s.Epoch,
		Revision: s.Revision, GeneratedAt: s.GeneratedAt.UTC().Format(time.RFC3339Nano),
	}
	for _, r := range s.Records {
		addrs := make([]string, len(r.Addresses))
		for i, a := range r.Addresses {
			addrs[i] = a.Unmap().String()
		}
		ws.Records = append(ws.Records, wireRecord{
			ID: r.ID, Site: r.Site, Type: r.Type, Instance: r.Instance,
			Target: r.Target, Addresses: addrs, Port: r.Port, TXT: r.TXT,
			LeaseRemaining: int(r.LeaseRemaining / time.Second),
		})
	}
	data, err := json.Marshal(ws)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSnapshotBytes {
		return nil, fmt.Errorf("encoded snapshot %d bytes exceeds %d", len(data), MaxSnapshotBytes)
	}
	return data, nil
}

// Decode parses and fully validates a snapshot. The size bound is
// enforced before any allocation or parsing.
func Decode(data []byte, maxBytes int) (Snapshot, error) {
	if maxBytes <= 0 {
		maxBytes = MaxSnapshotBytes
	}
	if len(data) > maxBytes {
		return Snapshot{}, fmt.Errorf("snapshot %d bytes exceeds limit %d", len(data), maxBytes)
	}
	var ws wireSnapshot
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ws); err != nil {
		return Snapshot{}, fmt.Errorf("decode snapshot: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Snapshot{}, errors.New("snapshot has trailing data")
	}
	gen, err := time.Parse(time.RFC3339Nano, ws.GeneratedAt)
	if err != nil {
		return Snapshot{}, fmt.Errorf("generated_at %q is not RFC3339Nano", ws.GeneratedAt)
	}
	if len(ws.Records) > MaxRecords {
		return Snapshot{}, fmt.Errorf("record count %d exceeds %d", len(ws.Records), MaxRecords)
	}
	s := Snapshot{
		SchemaVersion: ws.SchemaVersion, Site: ws.Site, Epoch: ws.Epoch,
		Revision: ws.Revision, GeneratedAt: gen,
	}
	seen := map[string]bool{}
	for _, wr := range ws.Records {
		rec, err := decodeRecord(wr, ws.Site)
		if err != nil {
			return Snapshot{}, err
		}
		if seen[rec.ID] {
			return Snapshot{}, fmt.Errorf("duplicate record id %q", rec.ID)
		}
		seen[rec.ID] = true
		s.Records = append(s.Records, rec)
	}
	if err := validateSnapshot(s); err != nil {
		return Snapshot{}, err
	}
	return s, nil
}

func decodeRecord(wr wireRecord, site string) (model.ServiceRecord, error) {
	if wr.Site != site {
		return model.ServiceRecord{}, fmt.Errorf("record %q has site %q, snapshot site is %q", wr.ID, wr.Site, site)
	}
	if wr.LeaseRemaining < 0 || wr.LeaseRemaining > MaxLeaseSeconds {
		return model.ServiceRecord{}, fmt.Errorf("record %q lease %d out of range 0..%d", wr.ID, wr.LeaseRemaining, MaxLeaseSeconds)
	}
	if len(wr.Addresses) == 0 || len(wr.Addresses) > 8 {
		return model.ServiceRecord{}, fmt.Errorf("record %q address count %d out of range", wr.ID, len(wr.Addresses))
	}
	addrs := make([]netip.Addr, 0, len(wr.Addresses))
	seenAddr := map[netip.Addr]bool{}
	for _, as := range wr.Addresses {
		a, err := netip.ParseAddr(as)
		if err != nil {
			return model.ServiceRecord{}, fmt.Errorf("record %q: invalid address %q", wr.ID, as)
		}
		if err := model.ValidatePrivateIPv4(a); err != nil {
			return model.ServiceRecord{}, fmt.Errorf("record %q: %w", wr.ID, err)
		}
		canon := a.Unmap()
		if seenAddr[canon] {
			return model.ServiceRecord{}, fmt.Errorf("record %q: duplicate address %s", wr.ID, canon)
		}
		seenAddr[canon] = true
		addrs = append(addrs, canon)
	}
	txt, err := model.NormalizeTXT(wr.TXT, 8192)
	if err != nil {
		return model.ServiceRecord{}, fmt.Errorf("record %q: %w", wr.ID, err)
	}
	rec := model.ServiceRecord{
		ID: wr.ID, Site: wr.Site, Type: wr.Type, Instance: wr.Instance,
		Target: wr.Target, Addresses: addrs, Port: wr.Port, TXT: txt,
		LeaseRemaining: time.Duration(wr.LeaseRemaining) * time.Second,
	}
	if err := validateRecordShape(rec); err != nil {
		return model.ServiceRecord{}, fmt.Errorf("record %q: %w", wr.ID, err)
	}
	return rec, nil
}

func validateRecordShape(r model.ServiceRecord) error {
	if err := model.ValidateSite(r.Site); err != nil {
		return err
	}
	nt, err := model.NormalizeServiceType(r.Type)
	if err != nil || nt != r.Type {
		return fmt.Errorf("service type %q is not canonical", r.Type)
	}
	if err := model.ValidateInstance(r.Instance); err != nil {
		return err
	}
	if err := model.ValidateTarget(r.Target); err != nil {
		return err
	}
	if r.Port < 1 || r.Port > 65535 {
		return fmt.Errorf("port %d out of range", r.Port)
	}
	if r.ID != model.ComputeID(r.Site, r.Type, r.Instance) {
		return fmt.Errorf("id %q does not match derived id", r.ID)
	}
	if r.LeaseRemaining < 0 || r.LeaseRemaining > MaxLeaseSeconds*time.Second {
		return fmt.Errorf("lease %v out of range", r.LeaseRemaining)
	}
	return nil
}

func validateSnapshot(s Snapshot) error {
	if s.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported schema version %d", s.SchemaVersion)
	}
	if err := model.ValidateSite(s.Site); err != nil {
		return err
	}
	if s.Epoch == "" || len(s.Epoch) > 128 {
		return errors.New("epoch is empty or too long")
	}
	if s.GeneratedAt.IsZero() {
		return errors.New("generated_at is required")
	}
	if len(s.Records) > MaxRecords {
		return fmt.Errorf("record count %d exceeds %d", len(s.Records), MaxRecords)
	}
	seen := map[string]bool{}
	for _, r := range s.Records {
		if err := validateRecordShape(r); err != nil {
			return err
		}
		if seen[r.ID] {
			return fmt.Errorf("duplicate record id %q", r.ID)
		}
		seen[r.ID] = true
	}
	return nil
}
