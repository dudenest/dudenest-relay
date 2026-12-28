package auth

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

// FileTicketTTL covers playback of one long video: the browser sends a new range request on every seek.
const FileTicketTTL = 2 * time.Hour

// A file ticket lets a <video> element, which cannot send headers, read one file without the session JWT in the URL.
// The signed message is domain-separated from session JWTs, so neither can be used in place of the other.
type fileTicket struct {
	Sub  string `json:"s"`
	File string `json:"f"`
	Exp  int64  `json:"x"`
}

// SignFileTicket returns a ticket for reading fileID as user sub, or "" while no JWT secret is configured.
func SignFileTicket(sub, fileID string, now time.Time) string {
	if !hasSecret() { return "" }
	raw, _ := json.Marshal(fileTicket{Sub: sub, File: fileID, Exp: now.Add(FileTicketTTL).Unix()})
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + sign("file-ticket."+payload)
}

// VerifyFileTicket returns the user of a valid ticket for fileID.
func VerifyFileTicket(ticket, fileID string, now time.Time) (sub string, ok bool) {
	payload, sig, found := strings.Cut(ticket, ".")
	if !found || !hasSecret() || !hmac.Equal([]byte(sig), []byte(sign("file-ticket."+payload))) { return "", false }
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil { return "", false }
	var t fileTicket
	if json.Unmarshal(raw, &t) != nil || t.Sub == "" || t.File != fileID || now.Unix() > t.Exp { return "", false }
	return t.Sub, true
}

func hasSecret() bool {
	jwtMu.RLock()
	defer jwtMu.RUnlock()
	return len(jwtSecret) > 0
}
