package version

import "testing"

func TestString(t *testing.T) {
	originalVersion, originalCommit, originalDate := Version, Commit, Date
	t.Cleanup(func() { Version, Commit, Date = originalVersion, originalCommit, originalDate })

	for _, tc := range []struct {
		version, commit, date, want string
	}{
		{"dev", "none", "unknown", "singplane-server dev"},
		{"1.0.0", "abc1234", "2026-12-04T00:00:00Z", "singplane-server v1.0.0 (commit abc1234, built 2026-12-04T00:00:00Z)"},
		{"v1.0.0", "none", "unknown", "singplane-server v1.0.0"},
		{"dev", "abc1234", "", "singplane-server dev (commit abc1234)"},
		{"1.0.0", "", "2026-12-04T00:00:00Z", "singplane-server v1.0.0 (built 2026-12-04T00:00:00Z)"},
	} {
		Version, Commit, Date = tc.version, tc.commit, tc.date
		if got := String(); got != tc.want {
			t.Errorf("String() = %q, want %q", got, tc.want)
		}
	}
}
