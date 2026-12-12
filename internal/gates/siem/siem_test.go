package siem

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeSearcher struct {
	hit Hit
	err error
}

func (f fakeSearcher) FindNonce(context.Context, string, string, string) (Hit, error) {
	return f.hit, f.err
}
func (f fakeSearcher) LastEvent(context.Context, string, time.Time) (time.Time, error) {
	return time.Time{}, f.err
}

func TestNonceLine(t *testing.T) {
	if got, want := NonceLine("req-1", "abc"), "request_id=req-1 nonce=abc"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestVerify(t *testing.T) {
	other := errors.New("backend down")
	tests := []struct {
		name    string
		s       fakeSearcher
		wantErr error
		anyErr  bool
	}{
		{name: "match", s: fakeSearcher{hit: Hit{Host: "h1", Raw: "r"}}},
		{name: "host unreported ok", s: fakeSearcher{hit: Hit{}}},
		{name: "not indexed", s: fakeSearcher{err: ErrNotFound}, wantErr: ErrNotFound},
		{name: "backend error", s: fakeSearcher{err: other}, wantErr: other},
		{name: "wrong host", s: fakeSearcher{hit: Hit{Host: "evil"}}, anyErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, err := Verify(context.Background(), tc.s, "h1", "req", "n")
			switch {
			case tc.anyErr:
				if err == nil {
					t.Fatal("expected error")
				}
			case tc.wantErr != nil:
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v", err)
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
				if h != tc.s.hit {
					t.Fatalf("hit = %+v", h)
				}
			}
		})
	}
}
