package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/dudenest/dudenest-relay/internal/auth"
)

// withFileTicket serves GET /files/{id}?ticket=… for the holder of a valid ticket; every other request goes to next.
func withFileTicket(lr *lazyRegistrar, download func(w http.ResponseWriter, r *http.Request, fileID string), next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ticket := r.URL.Query().Get("ticket")
		if ticket == "" || r.Method != http.MethodGet {
			next(w, r)
			return
		}
		fileID := strings.TrimPrefix(r.URL.Path, "/files/")
		sub, ok := auth.VerifyFileTicket(ticket, fileID, time.Now())
		if !ok {
			jsonErr(w, "invalid or expired ticket", http.StatusUnauthorized)
			return
		}
		if owner := lr.getOwner(); owner != "" && sub != owner {
			jsonErr(w, "forbidden: this relay belongs to a different user", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		download(w, r, fileID)
	}
}

// handleFileTicket issues a ticket: POST /files/{id}/ticket → {ticket, expires_in}. The caller must send the session
// token and the relay token in headers, so a leaked media URL cannot be traded for a fresh ticket.
func handleFileTicket(w http.ResponseWriter, r *http.Request, fileID string) {
	claims, err := auth.ValidateJWT(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if err != nil || fileID == "" {
		jsonErr(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{"ticket": auth.SignFileTicket(claims.Sub, fileID, time.Now()), "expires_in": int(auth.FileTicketTTL.Seconds())}) //nolint:errcheck
}
