// Package callbacktoken issues and verifies the short-lived token a new VM
// uses to call back to forge-api. Tokens are HMACs over (request ID, expiry)
// so the worker can mint them without the plaintext ever being stored or
// written into workflow history. Single use is enforced by the API.
//
// Report tokens authenticate a VM's weekly compliance reports. They are
// domain-separated from callback tokens (one never verifies as the other),
// handed over in the callback response rather than user-data (which any
// local process can read from the cloud metadata service), and renewed with
// every accepted report.
package callbacktoken

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var (
	ErrMalformed = errors.New("callback token: malformed")
	ErrExpired   = errors.New("callback token: expired")
	ErrInvalid   = errors.New("callback token: invalid")
)

const (
	purposeCallback = "forge-callback"
	purposeReport   = "forge-report"
)

func mac(key []byte, purpose, requestID string, exp int64) []byte {
	h := hmac.New(sha256.New, key)
	fmt.Fprintf(h, "%s|%s|%d", purpose, requestID, exp)
	return h.Sum(nil)
}

// Issue returns a callback token: "<expiry-unix>.<base64url-hmac>".
func Issue(key []byte, requestID string, ttl time.Duration, now time.Time) (string, error) {
	return issue(key, purposeCallback, requestID, ttl, now)
}

// Verify checks a callback token's signature and expiry for the request ID.
func Verify(key []byte, token, requestID string, now time.Time) error {
	return verify(key, purposeCallback, token, requestID, now)
}

// IssueReport returns a compliance report token for the request ID.
func IssueReport(key []byte, requestID string, ttl time.Duration, now time.Time) (string, error) {
	return issue(key, purposeReport, requestID, ttl, now)
}

// VerifyReport checks a compliance report token.
func VerifyReport(key []byte, token, requestID string, now time.Time) error {
	return verify(key, purposeReport, token, requestID, now)
}

func issue(key []byte, purpose, requestID string, ttl time.Duration, now time.Time) (string, error) {
	if len(key) < 32 {
		return "", errors.New("callback token: key must be at least 32 bytes")
	}
	exp := now.Add(ttl).Unix()
	return strconv.FormatInt(exp, 10) + "." + base64.RawURLEncoding.EncodeToString(mac(key, purpose, requestID, exp)), nil
}

func verify(key []byte, purpose, token, requestID string, now time.Time) error {
	expStr, sigStr, ok := strings.Cut(token, ".")
	if !ok {
		return ErrMalformed
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil {
		return ErrMalformed
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil {
		return ErrMalformed
	}
	if !hmac.Equal(sig, mac(key, purpose, requestID, exp)) {
		return ErrInvalid
	}
	if now.Unix() > exp {
		return ErrExpired
	}
	return nil
}
