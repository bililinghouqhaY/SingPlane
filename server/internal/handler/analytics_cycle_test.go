package handler

import (
	"testing"
	"time"
)

func TestProjectedCycleBytes(t *testing.T) {
	for _, tc := range []struct {
		now        string
		reset      int
		used, want float64
	}{
		{"2024-02-29T00:00:00Z", 31, 100, 3100},  // Leap-day reset, next reset March 31.
		{"2025-03-01T12:00:00Z", 31, 150, 3100},  // February 28 to March 31, 1.5 days elapsed.
		{"2025-01-10T00:00:00Z", 31, 1000, 3100}, // December 31 to January 31.
		{"2026-03-15T00:00:00Z", 1, 140, 310},
		{"2026-03-01T01:00:00+08:00", 1, 270, 273}, // Still February 28 in UTC.
	} {
		t.Run(tc.now, func(t *testing.T) {
			now, err := time.Parse(time.RFC3339, tc.now)
			if err != nil {
				t.Fatal(err)
			}
			if got := projectedCycleBytes(now, tc.reset, tc.used); got != tc.want {
				t.Errorf("projection = %v, want %v", got, tc.want)
			}
		})
	}
}
