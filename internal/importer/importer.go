// Package importer fetches the authenticated catalogue over HTTPS and
// drives the reconcile engine. Fetch errors are classified so the sync
// loop can distinguish authorization loss (withdraw immediately) from
// transient transport failure (withdraw only at the sync-loss cutoff).
package importer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/platten/taildiscovery/internal/catalog"
	"github.com/platten/taildiscovery/internal/protocol"
	"github.com/platten/taildiscovery/internal/reconcile"
)

var (
	// ErrUnauthorized means the exporter denied this peer (403).
	ErrUnauthorized = errors.New("unauthorized")
	// ErrInvalidSnapshot means a response was received but is not a
	// valid snapshot; the loop withdraws rather than trust it.
	ErrInvalidSnapshot = errors.New("invalid snapshot")
	// ErrTransport means a network/HTTP failure with no usable response.
	ErrTransport = errors.New("transport error")
)

// Fetcher fetches one catalogue snapshot.
type Fetcher interface {
	Fetch(ctx context.Context) (protocol.Snapshot, error)
}

// HTTPClient fetches snapshots over HTTPS from one fixed URL. Redirects
// are never followed and responses are size-bounded before decoding.
type HTTPClient struct {
	URL      string
	Client   *http.Client
	MaxBytes int
}

func NewHTTPClient(rawURL string, client *http.Client, maxBytes int) (*HTTPClient, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("importer: URL %q must be an absolute https:// URL", rawURL)
	}
	if !strings.HasSuffix(u.Path, "/v1/catalog") {
		return nil, fmt.Errorf("importer: URL path %q must end in /v1/catalog", u.Path)
	}
	if client == nil {
		client = &http.Client{}
	}
	if client.CheckRedirect == nil {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	if maxBytes <= 0 {
		maxBytes = protocol.MaxSnapshotBytes
	}
	return &HTTPClient{URL: rawURL, Client: client, MaxBytes: maxBytes}, nil
}

func (c *HTTPClient) Fetch(ctx context.Context) (protocol.Snapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		return protocol.Snapshot{}, fmt.Errorf("%w: build request: %v", ErrTransport, err)
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return protocol.Snapshot{}, fmt.Errorf("%w: %v", ErrTransport, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		// fall through to bounded decode
	case http.StatusForbidden, http.StatusUnauthorized:
		return protocol.Snapshot{}, fmt.Errorf("%w: HTTP %d", ErrUnauthorized, resp.StatusCode)
	default:
		return protocol.Snapshot{}, fmt.Errorf("%w: HTTP %d", ErrTransport, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(c.MaxBytes)+1))
	if err != nil {
		return protocol.Snapshot{}, fmt.Errorf("%w: read body: %v", ErrTransport, err)
	}
	if len(data) > c.MaxBytes {
		return protocol.Snapshot{}, fmt.Errorf("%w: response %d bytes exceeds %d", ErrInvalidSnapshot, len(data), c.MaxBytes)
	}
	snap, err := protocol.Decode(data, c.MaxBytes)
	if err != nil {
		return protocol.Snapshot{}, fmt.Errorf("%w: %v", ErrInvalidSnapshot, err)
	}
	return snap, nil
}

// Options configures a Syncer.
type Options struct {
	Clock          catalog.Clock
	Interval       time.Duration
	SyncLossCutoff time.Duration
	Jitter         func(time.Duration) time.Duration // nil = up to +50%
	Sleep          func(ctx context.Context, d time.Duration) error
}

// Syncer polls a Fetcher and applies snapshots through a reconcile
// Engine. It runs one fetch at a time.
type Syncer struct {
	fetcher Fetcher
	engine  *reconcile.Engine
	opts    Options
}

// NewSyncer builds a Syncer with sane defaults.
func NewSyncer(f Fetcher, e *reconcile.Engine, opts Options) *Syncer {
	if opts.Interval <= 0 {
		opts.Interval = 5 * time.Second
	}
	if opts.SyncLossCutoff <= 0 {
		opts.SyncLossCutoff = 30 * time.Second
	}
	if opts.Clock == nil {
		opts.Clock = catalog.RealClock{}
	}
	if opts.Sleep == nil {
		opts.Sleep = func(ctx context.Context, d time.Duration) error {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
				return nil
			}
		}
	}
	if opts.Jitter == nil {
		opts.Jitter = func(d time.Duration) time.Duration {
			return d + time.Duration(rand.Int64N(int64(d/2)+1))
		}
	}
	return &Syncer{fetcher: f, engine: e, opts: opts}
}

// Run polls until ctx is cancelled, then withdraws best-effort and
// returns nil.
func (s *Syncer) Run(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			break
		}
		s.pollOnce(ctx)
		if err := s.opts.Sleep(ctx, s.opts.Jitter(s.opts.Interval)); err != nil {
			break
		}
	}
	_ = s.engine.WithdrawAll(context.Background())
	return nil
}

func (s *Syncer) pollOnce(ctx context.Context) {
	now := s.opts.Clock.Now()
	snap, err := s.fetcher.Fetch(ctx)
	switch {
	case err == nil:
		if aerr := s.engine.Apply(ctx, snap, now); aerr != nil {
			// Invalid snapshot (schema/site/rollback): fail closed.
			_ = s.engine.WithdrawAll(ctx)
		}
	case errors.Is(err, ErrUnauthorized), errors.Is(err, ErrInvalidSnapshot):
		// Authorization loss or untrustworthy data: withdraw now.
		_ = s.engine.WithdrawAll(ctx)
	case errors.Is(err, ErrTransport):
		// Transient failure: keep state until the sync-loss cutoff.
		_, _ = s.engine.CheckSyncLoss(ctx, now, s.opts.SyncLossCutoff)
	default:
		_ = s.engine.WithdrawAll(ctx)
	}
	// Lease expiry is driven by this poll cadence, not by the fetch.
	_ = s.engine.Expire(ctx, now)
}
