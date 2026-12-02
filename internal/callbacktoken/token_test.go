package callbacktoken

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestToken(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	now := time.Unix(1_800_000_000, 0)
	tok, err := Issue(key, "req-1", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(key, tok, "req-1", now.Add(30*time.Minute)); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if err := Verify(key, tok, "req-2", now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("token for another request accepted: %v", err)
	}
	if err := Verify(key, tok, "req-1", now.Add(2*time.Hour)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired token accepted: %v", err)
	}
	// Extending the expiry invalidates the MAC.
	if err := Verify(key, "9999999999"+tok[10:], "req-1", now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tampered expiry accepted: %v", err)
	}
	if _, err := Issue([]byte("short"), "req-1", time.Hour, now); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestReportTokenIsDomainSeparated(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	now := time.Unix(1_800_000_000, 0)
	rep, err := IssueReport(key, "req-1", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyReport(key, rep, "req-1", now); err != nil {
		t.Fatalf("valid report token rejected: %v", err)
	}
	cb, _ := Issue(key, "req-1", time.Hour, now)
	if err := VerifyReport(key, cb, "req-1", now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("callback token accepted as report token: %v", err)
	}
	if err := Verify(key, rep, "req-1", now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("report token accepted as callback token: %v", err)
	}
}
