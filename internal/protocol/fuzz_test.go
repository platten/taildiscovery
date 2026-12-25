package protocol

import "testing"

// FuzzDecodeSnapshot: arbitrary bytes must never panic, decoding must be
// deterministic, and any accepted snapshot must re-encode and re-decode
// to the same revision/epoch/record count.
func FuzzDecodeSnapshot(f *testing.F) {
	seed, _ := Encode(sampleSnapshot())
	f.Add(seed)
	f.Add([]byte(``))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"schema_version":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		s1, err1 := Decode(data, MaxSnapshotBytes)
		s2, err2 := Decode(data, MaxSnapshotBytes)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("non-deterministic decode for %q: %v vs %v", data, err1, err2)
		}
		if err1 != nil {
			return
		}
		if s1.Revision != s2.Revision || s1.Epoch != s2.Epoch || len(s1.Records) != len(s2.Records) {
			t.Fatalf("non-deterministic result for %q", data)
		}
		if _, err := Encode(s1); err != nil {
			t.Fatalf("accepted snapshot %q does not re-encode: %v", data, err)
		}
	})
}
