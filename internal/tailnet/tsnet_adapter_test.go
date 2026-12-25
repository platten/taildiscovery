package tailnet

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/platten/taildiscovery/internal/catalog"
	"github.com/platten/taildiscovery/internal/config"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

type fakeWhoIs struct {
	resp *apitype.WhoIsResponse
	err  error
}

func (f fakeWhoIs) WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error) {
	return f.resp, f.err
}

func authorizerWith(whois *apitype.WhoIsResponse, err error) *PeerAuthorizer {
	return NewPeerAuthorizer(fakeWhoIs{resp: whois, err: err}, "home", []config.Peer{
		{ID: "node-1", Tag: "tag:importer", Site: "home", MaxServices: 42},
	})
}

func node(stableID string, tags ...string) *apitype.WhoIsResponse {
	return &apitype.WhoIsResponse{Node: &tailcfg.Node{StableID: tailcfg.StableNodeID(stableID), Tags: tags}}
}

// API-02: only a stable-ID match with the configured tag and site authorizes.
func TestPeerAuthorizerAllowsExactPeer(t *testing.T) {
	a := authorizerWith(node("node-1", "tag:importer"), nil)
	scope, err := a.Authorize(context.Background(), "100.64.0.1:1234")
	if err != nil {
		t.Fatal(err)
	}
	if scope.ID != "node-1" || scope.Site != "home" || scope.MaxServices != 42 {
		t.Fatalf("scope = %+v", scope)
	}
}

func TestPeerAuthorizerDenies(t *testing.T) {
	cases := []struct {
		name string
		who  *apitype.WhoIsResponse
		err  error
	}{
		{"unknown stable id", node("node-99", "tag:importer"), nil},
		{"missing tag", node("node-1", "tag:other"), nil},
		{"nil node", &apitype.WhoIsResponse{}, nil},
		{"lookup error", nil, errors.New("whois failed")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := authorizerWith(tc.who, tc.err)
			if _, err := a.Authorize(context.Background(), "100.64.0.1:1234"); err == nil {
				t.Fatal("Authorize succeeded, want denial")
			}
		})
	}
}

// Dial transport: the connection goes through the injected dialer with
// the request's host:port, and TLS uses the request host as ServerName.
// (InsecureSkipVerify here only because httptest uses a self-signed
// cert; production DialClient uses system roots.)
func TestDialTransportUsesRequestHostForTLS(t *testing.T) {
	var gotAddr string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer ts.Close()
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		gotAddr = addr
		return (&net.Dialer{}).DialContext(ctx, network, ts.Listener.Addr().String())
	}
	tr := newDialTransport(dialer, &tls.Config{InsecureSkipVerify: true})
	client := &http.Client{Transport: tr}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com:443/v1/catalog", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("dial via transport: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok" || gotAddr != "example.com:443" {
		t.Fatalf("body=%q dialed=%q", body, gotAddr)
	}
}

func TestDialTransportRejectsBadAddress(t *testing.T) {
	tr := newDialTransport(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("dial failed")
	}, &tls.Config{InsecureSkipVerify: true})
	client := &http.Client{Transport: tr}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/v1/catalog", nil)
	if _, err := client.Do(req); err == nil || !strings.Contains(err.Error(), "dial failed") {
		t.Fatalf("err = %v, want dial failure", err)
	}
}

var _ = catalog.Scope{}
