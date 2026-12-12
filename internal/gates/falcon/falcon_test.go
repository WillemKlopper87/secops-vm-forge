package falcon

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeAPI struct {
	devs     []Device
	err      error
	gotHost  string
	gotSince time.Time
}

func (f *fakeAPI) FindByHostname(_ context.Context, h string, since time.Time) ([]Device, error) {
	f.gotHost, f.gotSince = h, since
	return f.devs, f.err
}

func TestVerify(t *testing.T) {
	boom := errors.New("boom")
	tests := []struct {
		name    string
		devs    []Device
		apiErr  error
		want    []string
		wantAID string
		wantErr error
	}{
		{name: "ok, case-insensitive with prefix", devs: []Device{{AID: "a1", Tags: []string{"SensorGroupingTags/Forge", "SensorGroupingTags/PROD"}}}, want: []string{"forge", "prod"}, wantAID: "a1"},
		{name: "no tags wanted", devs: []Device{{AID: "a1"}}, wantAID: "a1"},
		{name: "none seen", wantErr: ErrNotReady},
		{name: "duplicate", devs: []Device{{AID: "a"}, {AID: "b"}}, wantErr: ErrDuplicateAID},
		{name: "missing tag", devs: []Device{{AID: "a", Tags: []string{"forge"}}}, want: []string{"forge", "prod"}, wantErr: ErrNotReady},
		{name: "api error wrapped", apiErr: boom, wantErr: boom},
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeAPI{devs: tc.devs, err: tc.apiErr}
			g := &Gate{API: api, Clock: func() time.Time { return now }}
			aid, err := g.Verify(context.Background(), "host1", tc.want)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if aid != tc.wantAID {
				t.Fatalf("aid = %q", aid)
			}
			if api.gotHost != "host1" || !api.gotSince.Equal(now.Add(-15*time.Minute)) {
				t.Fatalf("lookup args host=%q since=%v", api.gotHost, api.gotSince)
			}
		})
	}
}

func TestVerifyDefaultClock(t *testing.T) {
	api := &fakeAPI{devs: []Device{{AID: "x"}}}
	if _, err := (&Gate{API: api}).Verify(context.Background(), "h", nil); err != nil {
		t.Fatal(err)
	}
	if time.Since(api.gotSince) < 14*time.Minute {
		t.Fatalf("since = %v", api.gotSince)
	}
}
