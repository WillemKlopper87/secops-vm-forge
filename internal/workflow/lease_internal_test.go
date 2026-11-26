package workflow

import (
	"testing"
	"time"
)

func TestNextExpiryCapsAtApprovedLease(t *testing.T) {
	now := time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	cases := []struct {
		name               string
		cur                time.Time
		days, approvedDays int
		want               time.Time
	}{
		{"normal extension within the approved length", now.Add(10 * day), 20, 90, now.Add(30 * day)},
		{"stacking is capped at now + approved length", now.Add(80 * day), 180, 90, now.Add(90 * day)},
		{"repeated max extensions stay capped", now.Add(90 * day), 180, 90, now.Add(90 * day)},
		{"expired lease restarts from now", now.Add(-5 * day), 30, 90, now.Add(30 * day)},
		{"never shortens an existing lease", now.Add(400 * day), 1, 90, now.Add(400 * day)},
		{"no approved length falls back to the max step", now, 365, 0, now.Add(time.Duration(MaxExtensionDay) * day)},
	}
	for _, c := range cases {
		if got := nextExpiry(c.cur, now, c.days, c.approvedDays); !got.Equal(c.want) {
			t.Errorf("%s: got %s, want %s", c.name, got.Format(time.DateOnly), c.want.Format(time.DateOnly))
		}
	}
}
