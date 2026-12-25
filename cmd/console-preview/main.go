// Command console-preview runs the TailDiscovery console locally only,
// behind one-time HTTP Basic credentials, injecting a synthetic admin
// identity. It is a preview harness, not a production listener.
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/platten/taildiscovery/internal/web"
)

const (
	previewUsername   = "console-preview"
	previewPrincipal  = "preview.operator@example.ts.net"
	previewOriginFlag = "https://console.example.ts.net"
)

type previewCreds struct {
	username string
	password string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// parseAddr accepts only 127.0.0.1:<port 0-65535>. Port 0 is ephemeral.
func parseAddr(addr string) (string, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid -addr %q: %w", addr, err)
	}
	if host != "127.0.0.1" {
		return "", fmt.Errorf("-addr host must be exactly 127.0.0.1, got %q", host)
	}
	if portStr == "" || strconv.Itoa(mustAtoi(portStr)) != portStr {
		return "", fmt.Errorf("invalid -addr port %q", portStr)
	}
	if p := mustAtoi(portStr); p < 0 || p > 65535 {
		return "", fmt.Errorf("-addr port must be 0..65535, got %d", p)
	}
	return addr, nil
}

func mustAtoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func generatePassword() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func generateCSRFKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// previewMiddleware: strip proxy headers, check Host and loopback
// peer, constant-time Basic auth, then inject the synthetic identity
// and rewrite Host/Origin to the configured origin for the web handler.
func previewMiddleware(creds previewCreds, expectedHost, originHost, origin string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name := range r.Header {
			lower := strings.ToLower(name)
			switch {
			case lower == "x-forwarded-for" || lower == "x-forwarded-host" ||
				lower == "x-forwarded-proto" || lower == "forwarded":
				r.Header.Del(name)
			case strings.HasPrefix(lower, "x-tailscale-") || strings.HasPrefix(lower, "tailscale-user-"):
				r.Header.Del(name)
			}
		}
		if r.Host != expectedHost {
			web.SetSecurityHeaders(w)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			web.SetSecurityHeaders(w)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		user, pass, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(user), []byte(creds.username)) != 1 ||
			subtle.ConstantTimeCompare([]byte(pass), []byte(creds.password)) != 1 {
			web.SetSecurityHeaders(w)
			w.Header().Set("WWW-Authenticate", `Basic realm="console-preview"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// After auth: any supplied Origin must be exactly the one actual
		// loopback HTTP origin; absent Origin is allowed.
		if origins := r.Header.Values("Origin"); len(origins) > 1 || (len(origins) == 1 && origins[0] != "http://"+expectedHost) {
			web.SetSecurityHeaders(w)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		r.Header.Del("Authorization")
		r.Header.Set("Tailscale-User-Login", previewPrincipal)
		r.Header.Set("Origin", origin)
		r.Host = originHost
		next.ServeHTTP(w, r)
	})
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("console-preview", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "127.0.0.1:0", "loopback listen address")
	origin := fs.String("origin", previewOriginFlag, "synthetic .ts.net origin")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if _, err := parseAddr(*addr); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	originURL, err := url.Parse(*origin)
	if err != nil || originURL.Scheme != "https" {
		fmt.Fprintln(stderr, "invalid -origin")
		return 2
	}
	listener, err := net.Listen("tcp4", *addr)
	if err != nil {
		fmt.Fprintf(stderr, "listen: %v\n", err)
		return 1
	}
	defer listener.Close()
	local, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !local.IP.IsLoopback() || local.IP.To4() == nil {
		fmt.Fprintln(stderr, "listener is not IPv4 loopback")
		return 1
	}
	actualAddr := listener.Addr().String()
	password, err := generatePassword()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	key, err := generateCSRFKey()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	cfg, err := web.NewConfig(web.Config{
		Address:    actualAddr,
		Origin:     *origin,
		Principals: map[string]web.Role{previewPrincipal: web.RoleAdmin},
		CSRFKey:    key,
	})
	if err != nil {
		fmt.Fprintf(stderr, "config: %v\n", err)
		return 1
	}
	handler := previewMiddleware(
		previewCreds{username: previewUsername, password: password},
		actualAddr, cfg.OriginHost(), cfg.Origin, web.NewServer(cfg))
	srv := web.NewHTTPServer(cfg, handler)
	fmt.Fprintf(stdout, "TailDiscovery Console preview (synthetic only, do not use in production)\n")
	fmt.Fprintf(stdout, "URL: http://127.0.0.1:%d/\n", local.Port)
	fmt.Fprintf(stdout, "Username: %s\n", previewUsername)
	fmt.Fprintf(stdout, "Password: %s\n", password)
	go func() {
		<-ctx.Done()
		_ = srv.Shutdown(context.Background())
	}()
	// NOTE: srv.Serve behavior and the real Serve/header contract (live
	// listener, header handling, timeouts) remain unverified; only the
	// handler/middleware contract is covered by tests.
	if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return 1
	}
	return 0
}
