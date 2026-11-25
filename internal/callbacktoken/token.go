// Package callbacktoken issues and verifies the short-lived token a new VM
// uses to call back to forge-api. Tokens are HMACs over (request ID, expiry)
// so the worker can mint them without the plaintext ever being stored or
// written into workflow history. Single use is enforced by the API.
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

func mac(key []byte, requestID string, exp int64) []byte {
	h := hmac.New(sha256.New, key)
	fmt.Fprintf(h, "forge-callback|%s|%d", requestID, exp)
	return h.Sum(nil)
}

// Issue returns "<expiry-unix>.<base64url-hmac>".
func Issue(key []byte, requestID string, ttl time.Duration, now time.Time) (string, error) {
	if len(key) < 32 {
		return "", errors.New("callback token: key must be at least 32 bytes")
	}
	exp := now.Add(ttl).Unix()
	return strconv.FormatInt(exp, 10) + "." + base64.RawURLEncoding.EncodeToString(mac(key, requestID, exp)), nil
}

// Verify checks signature and expiry for the given request ID.
func Verify(key []byte, token, requestID string, now time.Time) error {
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
	if !hmac.Equal(sig, mac(key, requestID, exp)) {
		return ErrInvalid
	}
	if now.Unix() > exp {
		return ErrExpired
	}
	return nil
}
