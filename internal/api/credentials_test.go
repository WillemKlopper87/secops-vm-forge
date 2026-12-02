package api

import (
	"bytes"
	"encoding/base32"
	"testing"
	"time"
)

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(h, "correct horse battery staple") || VerifyPassword(h, "correct horse battery stapl") {
		t.Fatal("verify")
	}
	h2, _ := HashPassword("correct horse battery staple")
	if h == h2 {
		t.Fatal("hashes are not salted")
	}
	for _, bad := range []string{"", "$argon2id$v=19$m=0,t=2,p=1$AA$AA", "$argon2i$v=19$m=19456,t=2,p=1$AAAA$AAAA", "plain"} {
		if VerifyPassword(bad, "") {
			t.Fatalf("malformed hash %q verified", bad)
		}
	}
	if CheckPassword("short", "a@b.io") == nil || CheckPassword("a@corp.io.long", "A@corp.io.long") == nil ||
		CheckPassword("twelve chars", "a@b.io") != nil {
		t.Fatal("CheckPassword rules")
	}
}

func TestTOTPRFC6238(t *testing.T) {
	// RFC 6238 appendix B, SHA-1 seed, truncated to 6 digits.
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	for _, c := range []struct {
		unix int64
		code string
	}{{59, "287082"}, {1111111109, "081804"}, {1234567890, "005924"}, {2000000000, "279037"}} {
		now := time.Unix(c.unix, 0)
		step, ok := VerifyTOTP(secret, c.code, now, 0)
		if !ok || step != c.unix/30 {
			t.Fatalf("t=%d: ok=%v step=%d", c.unix, ok, step)
		}
		if _, ok := VerifyTOTP(secret, c.code, now, step); ok {
			t.Fatalf("t=%d: code accepted twice", c.unix)
		}
		if _, ok := VerifyTOTP(secret, c.code, now.Add(2*time.Minute), 0); ok {
			t.Fatalf("t=%d: stale code accepted", c.unix)
		}
	}
}

func TestSeal(t *testing.T) {
	k := bytes.Repeat([]byte{1}, 32)
	s, err := seal(k, "JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatal(err)
	}
	if p, err := unseal(k, s); err != nil || p != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("unseal: %q %v", p, err)
	}
	if _, err := unseal(bytes.Repeat([]byte{2}, 32), s); err == nil {
		t.Fatal("unsealed with the wrong key")
	}
}
