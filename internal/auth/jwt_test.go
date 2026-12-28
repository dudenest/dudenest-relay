package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// tokenFor signs a valid, unexpired token with the given secret, then restores the previous secret.
func tokenFor(t *testing.T, secret string) string {
	t.Helper()
	prev := string(jwtSecret)
	defer SetJWTSecret(prev)
	SetJWTSecret(secret)
	payload, err := json.Marshal(Claims{Sub: "user-1", Exp: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	msg := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload)
	return msg + "." + sign(msg)
}

func TestValidateJWTRejectsEverythingWithoutSecret(t *testing.T) {
	prev := string(jwtSecret)
	defer SetJWTSecret(prev)
	for _, signedWith := range []string{"", "dev-secret-change-in-prod", "another-secret"} {
		token := tokenFor(t, signedWith)
		SetJWTSecret("")
		if _, err := ValidateJWT(token); !errors.Is(err, ErrNoSecret) {
			t.Errorf("token signed with %q: expected ErrNoSecret, got %v", signedWith, err)
		}
	}
}

func TestValidateJWTWithSecret(t *testing.T) {
	prev := string(jwtSecret)
	defer SetJWTSecret(prev)
	good, bad := tokenFor(t, "configured-secret"), tokenFor(t, "another-secret")
	SetJWTSecret("configured-secret")
	claims, err := ValidateJWT(good)
	if err != nil || claims.Sub != "user-1" {
		t.Errorf("valid token rejected: claims=%v err=%v", claims, err)
	}
	if _, err := ValidateJWT(bad); err == nil {
		t.Error("token signed with another secret was accepted")
	}
}
