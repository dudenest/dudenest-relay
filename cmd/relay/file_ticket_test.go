package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/dudenest/dudenest-relay/internal/auth"
)

func ticketHandler(t *testing.T) http.HandlerFunc {
	t.Helper()
	auth.SetJWTSecret("test-jwt-secret")
	t.Setenv("RELAY_SECRET", "relay-secret")
	lr := &lazyRegistrar{}
	lr.setOwner("owner-1")
	fs := &fileServer{}
	download := func(w http.ResponseWriter, _ *http.Request, id string) { w.Write([]byte("bytes of " + id)) } //nolint:errcheck
	return withFileTicket(lr, download, requireAuthWithReg(lr, fs.handleFile))
}

func TestFileTicketFlow(t *testing.T) {
	h := ticketHandler(t)
	issue := func(sub, relayTok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/files/f1/ticket", nil)
		req.Header.Set("Authorization", "Bearer "+testJWT(t, sub))
		req.Header.Set("X-Relay-Token", relayTok)
		rr := httptest.NewRecorder()
		h(rr, req)
		return rr
	}
	if rr := issue("foreign-1", testRelayToken("foreign-1", "relay-secret")); rr.Code != http.StatusForbidden {
		t.Fatalf("foreign user: %d", rr.Code)
	}
	if rr := issue("owner-1", ""); rr.Code != http.StatusForbidden {
		t.Fatalf("no relay token: %d", rr.Code)
	}
	rr := issue("owner-1", testRelayToken("owner-1", "relay-secret"))
	var body struct {
		Ticket string `json:"ticket"`
	}
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &body) != nil || body.Ticket == "" {
		t.Fatalf("issue: %d %s", rr.Code, rr.Body)
	}
	get := func(method, path, ticket string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h(rr, httptest.NewRequest(method, path+"?ticket="+url.QueryEscape(ticket), nil))
		return rr
	}
	if rr := get("GET", "/files/f1", body.Ticket); rr.Code != http.StatusOK || rr.Body.String() != "bytes of f1" {
		t.Errorf("own file: %d %s", rr.Code, rr.Body)
	}
	for name, c := range map[string][3]string{
		"other file":    {"GET", "/files/f2", body.Ticket},
		"other route":   {"GET", "/files/f1/map", body.Ticket},
		"manifest":      {"GET", "/files/manifest", body.Ticket},
		"delete":        {"DELETE", "/files/f1", body.Ticket},
		"tampered":      {"GET", "/files/f1", body.Ticket + "x"},
		"session token": {"GET", "/files/f1", testJWT(t, "owner-1")},
	} {
		if rr := get(c[0], c[1], c[2]); rr.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, rr.Code)
		}
	}
	if rr := get("GET", "/files/f1", auth.SignFileTicket("foreign-1", "f1", time.Now())); rr.Code != http.StatusForbidden {
		t.Errorf("ticket of another user: %d", rr.Code)
	}
}

func TestFileTicketNeedsHeaders(t *testing.T) {
	h := ticketHandler(t)
	rr := httptest.NewRecorder()
	h(rr, httptest.NewRequest(http.MethodPost, "/files/f1/ticket?token="+testJWT(t, "owner-1"), nil))
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("token in URL traded for a ticket: %d", rr.Code)
	}
}
