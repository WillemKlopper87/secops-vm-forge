package vaultssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fakeVault signs with a real CA key; misbehave lets a test simulate a
// misconfigured role that adds principals or extensions.
func fakeVault(t *testing.T, misbehave string) *httptest.Server {
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caPriv)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ssh-client-signer/sign/forge-user" || r.Header.Get("X-Vault-Token") != "vt" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var body struct {
			PublicKey  string            `json:"public_key"`
			Principals string            `json:"valid_principals"`
			Extensions map[string]string `json:"extensions"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(body.PublicKey))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		principals := strings.Split(body.Principals, ",")
		ext := body.Extensions
		switch misbehave {
		case "principals":
			principals = append(principals, "root")
		case "extensions":
			ext = map[string]string{"permit-pty": "", "permit-agent-forwarding": ""}
		}
		c := &ssh.Certificate{
			Key: pk, CertType: ssh.UserCert, KeyId: "forge", ValidPrincipals: principals,
			ValidAfter: uint64(time.Now().Unix()), ValidBefore: uint64(time.Now().Add(8 * time.Hour).Unix()),
			Permissions: ssh.Permissions{Extensions: ext},
		}
		if err := c.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"signed_key": string(ssh.MarshalAuthorizedKey(c))}})
	}))
}

func userKey(t *testing.T) string {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func TestSign(t *testing.T) {
	srv := fakeVault(t, "")
	defer srv.Close()
	s := &Signer{Addr: srv.URL, Mount: "ssh-client-signer", Role: "forge-user", Token: "vt"}
	c, err := s.Sign(context.Background(), userKey(t), "a-van-der-merwe", true)
	if err != nil {
		t.Fatal(err)
	}
	if c.Principal != "a-van-der-merwe" || time.Until(c.ValidBefore) < 7*time.Hour || !strings.Contains(c.Certificate, "-cert-v01@openssh.com") {
		t.Fatalf("cert = %+v", c)
	}
}

func TestRejectsOverbroadCertificates(t *testing.T) {
	for _, mode := range []string{"principals", "extensions"} {
		srv := fakeVault(t, mode)
		s := &Signer{Addr: srv.URL, Mount: "ssh-client-signer", Role: "forge-user", Token: "vt"}
		if _, err := s.Sign(context.Background(), userKey(t), "dev", false); err == nil {
			t.Errorf("%s: over-broad certificate accepted", mode)
		}
		srv.Close()
	}
	s := &Signer{Addr: "http://unused", Mount: "../sys", Role: "x"}
	if _, err := s.Sign(context.Background(), userKey(t), "dev", false); err == nil {
		t.Error("path traversal in mount accepted")
	}
}
