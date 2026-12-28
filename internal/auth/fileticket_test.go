package auth

import (
	"testing"
	"time"
)

func TestFileTicket(t *testing.T) {
	SetJWTSecret("test-secret")
	now := time.Now()
	tk := SignFileTicket("u1", "f1", now)
	if sub, ok := VerifyFileTicket(tk, "f1", now); !ok || sub != "u1" { t.Fatalf("got %q %v", sub, ok) }
	if _, ok := VerifyFileTicket(tk, "f1", now.Add(FileTicketTTL+2*time.Second)); ok { t.Error("expired ticket accepted") }
	if _, err := ValidateJWT(tk); err == nil { t.Error("ticket accepted as a session token") }
	SetJWTSecret("")
	defer SetJWTSecret("test-secret")
	if SignFileTicket("u1", "f1", now) != "" { t.Error("ticket issued without a secret") }
	if _, ok := VerifyFileTicket(tk, "f1", now); ok { t.Error("ticket accepted without a secret") }
}
