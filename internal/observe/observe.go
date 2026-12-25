// Package observe provides structured logging and bounded counters.
// Log helpers never accept TXT values, credentials, or catalogue
// contents; callers pass only reason codes and identifiers.
package observe

import (
	"io"
	"log/slog"
	"sync/atomic"
)

// Counters tracks operational events with atomic counters.
type Counters struct {
	Published          atomic.Int64
	Denied             atomic.Int64
	Expired            atomic.Int64
	SyncErrors         atomic.Int64
	PublicationFailure atomic.Int64
	AuthDenied         atomic.Int64
}

// View is a point-in-time copy of the counters.
type View struct {
	Published          int64
	Denied             int64
	Expired            int64
	SyncErrors         int64
	PublicationFailure int64
	AuthDenied         int64
}

// Snapshot returns a consistent copy of the counters.
func (c *Counters) Snapshot() View {
	return View{
		Published: c.Published.Load(), Denied: c.Denied.Load(),
		Expired: c.Expired.Load(), SyncErrors: c.SyncErrors.Load(),
		PublicationFailure: c.PublicationFailure.Load(), AuthDenied: c.AuthDenied.Load(),
	}
}

// NewLogger returns a JSON slog logger writing to w.
func NewLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// LogDenied records a policy/authorization denial with a reason code
// only — never include service TXT or peer secrets.
func LogDenied(log *slog.Logger, counters *Counters, reason string) {
	if counters != nil {
		counters.Denied.Add(1)
	}
	log.Info("denied", "reason", reason)
}
