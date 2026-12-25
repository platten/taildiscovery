package web

import (
	"net/http"
	"strings"
	"testing"
)

func TestServiceSearchInterface(t *testing.T) {
	h := NewServer(testConfig(t, nil))
	r := doRequest(t, h, http.MethodGet, "/services?q=ssh&per_page=1", testAdmin, nil)
	for _, want := range []string{`action="/services"`, `name="q"`, `value="ssh"`, `q=ssh&amp;per_page=1&amp;page=2`} {
		if r.Code != 200 || !strings.Contains(r.Body.String(), want) {
			t.Errorf("status %d; missing %q", r.Code, want)
		}
	}
}
