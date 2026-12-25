// Real tsnet transport for the catalogue API. Authorization resolves the
// accepted TCP remote address to a stable node identity via WhoIs; HTTP
// headers are never consulted. The listener exists only on the tailnet
// (ListenTLS) — there is no public or LAN listener in this package.
package tailnet

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/platten/taildiscovery/internal/catalog"
	"github.com/platten/taildiscovery/internal/config"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tsnet"
)

// whoIs is the subset of local.Client used for authorization.
type whoIs interface {
	WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
}

// PeerAuthorizer authorizes peers by stable node ID and ACL tag.
type PeerAuthorizer struct {
	whois whoIs
	site  string
	peers map[string]config.Peer // keyed by stable node ID
}

func NewPeerAuthorizer(w whoIs, site string, peers []config.Peer) *PeerAuthorizer {
	m := make(map[string]config.Peer, len(peers))
	for _, p := range peers {
		m[p.ID] = p
	}
	return &PeerAuthorizer{whois: w, site: site, peers: m}
}

// Authorize fails closed on lookup error, unknown node, missing tag, or
// site mismatch. Every request re-resolves identity, so revocation
// takes effect on the next request.
func (a *PeerAuthorizer) Authorize(ctx context.Context, remoteAddr string) (catalog.Scope, error) {
	resp, err := a.whois.WhoIs(ctx, remoteAddr)
	if err != nil || resp == nil || resp.Node == nil {
		return catalog.Scope{}, errors.New("tailnet: identity lookup failed")
	}
	peer, ok := a.peers[string(resp.Node.StableID)]
	if !ok {
		return catalog.Scope{}, errors.New("tailnet: unknown peer")
	}
	if !slices.Contains(resp.Node.Tags, peer.Tag) {
		return catalog.Scope{}, errors.New("tailnet: peer missing required tag")
	}
	if peer.Site != a.site {
		return catalog.Scope{}, errors.New("tailnet: peer site mismatch")
	}
	return catalog.Scope{
		ID: peer.ID, Tag: peer.Tag, Site: peer.Site, MaxServices: peer.MaxServices,
	}, nil
}

// StartServer creates a tsnet server with state in cfg.StateDir (0700)
// and brings it up. TS_AUTHKEY, when set in the environment, is used
// once for enrollment and never appears in config or logs.
func StartServer(ctx context.Context, cfg config.Config, log *slog.Logger) (*tsnet.Server, error) {
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("tsnet: state dir: %w", err)
	}
	srv := &tsnet.Server{
		Dir:      cfg.StateDir,
		Hostname: cfg.Site,
		UserLogf: func(format string, args ...any) {
			if log != nil {
				log.Info("tsnet", "msg", fmt.Sprintf(format, args...))
			}
		},
	}
	if key := os.Getenv("TS_AUTHKEY"); key != "" {
		srv.AuthKey = key
	}
	upCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if _, err := srv.Up(upCtx); err != nil {
		return nil, fmt.Errorf("tsnet: bring up: %w", err)
	}
	return srv, nil
}

// ServeTLS serves handler over tsnet ListenTLS on :443 until ctx is
// done. ListenTLS requires MagicDNS and HTTPS certificates enabled in
// the tailnet admin panel; it fails rather than falling back to plain
// HTTP.
func ServeTLS(ctx context.Context, srv *tsnet.Server, handler http.Handler) error {
	ln, err := srv.ListenTLS("tcp", ":443")
	if err != nil {
		return fmt.Errorf("tsnet: listen TLS: %w", err)
	}
	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()
	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("tsnet: serve: %w", err)
	}
	return nil
}

// DialClient returns an HTTPS client that dials through the tailnet.
// TLS is verified against system roots with ServerName taken from each
// request's host; redirects are never followed (set by the caller via
// importer.NewHTTPClient).
func DialClient(srv *tsnet.Server) *http.Client {
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: newDialTransport(srv.Dial, &tls.Config{MinVersion: tls.VersionTLS12}),
	}
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

type dialTransport struct {
	dial dialFunc
	base *tls.Config
}

func newDialTransport(dial dialFunc, base *tls.Config) *dialTransport {
	return &dialTransport{dial: dial, base: base}
}

func (t *dialTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	host, _, err := net.SplitHostPort(req.URL.Host)
	if err != nil {
		host = req.URL.Host
	}
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := t.dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			cfg := t.base.Clone()
			cfg.ServerName = host
			tlsConn := tls.Client(conn, cfg)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return tlsConn, nil
		},
		ForceAttemptHTTP2: true,
	}
	resp, err := tr.RoundTrip(req)
	tr.CloseIdleConnections()
	return resp, err
}

// LocalClient returns the server's local API client for WhoIs lookups.
func LocalClient(srv *tsnet.Server) (whoIs, error) {
	lc, err := srv.LocalClient()
	if err != nil {
		return nil, fmt.Errorf("tsnet: local client: %w", err)
	}
	return lc, nil
}
