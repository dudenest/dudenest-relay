package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestGetKeySource(t *testing.T) {
	prev := masterKey
	defer func() { masterKey = prev }()
	envKey, flagKey := strings.Repeat("ab", 32), strings.Repeat("cd", 32)

	masterKey = ""
	t.Setenv("RELAY_KEY", "")
	if _, err := getKey(); err == nil {
		t.Error("expected an error when neither --key nor RELAY_KEY is set")
	}
	t.Setenv("RELAY_KEY", envKey)
	if key, err := getKey(); err != nil || !bytes.Equal(key, bytes.Repeat([]byte{0xab}, 32)) {
		t.Errorf("RELAY_KEY not used: err=%v", err)
	}
	masterKey = flagKey // existing units still pass --key
	if key, err := getKey(); err != nil || !bytes.Equal(key, bytes.Repeat([]byte{0xcd}, 32)) {
		t.Errorf("--key must take precedence over RELAY_KEY: err=%v", err)
	}
}
