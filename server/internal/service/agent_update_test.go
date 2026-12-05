package service

import (
	"context"
	"strings"
	"testing"

	"singplane/server/internal/db"
)

func TestOfferAgentUpdate(t *testing.T) {
	ctx := context.Background()
	d, err := db.BackupValidationDB(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := EnsureAgentOTASchema(ctx, d); err != nil {
		t.Fatal(err)
	}
	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := d.ExecContext(ctx, stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE system_settings SET value='v1.2.0' WHERE key='agent_target_version'")
	if err := EnsureAgentOTASchema(ctx, d); err != nil {
		t.Fatal(err)
	}
	sha, sig := strings.Repeat("AB", 32), strings.Repeat("cd", 64)
	exec("INSERT INTO agent_releases(version,arch,sha256,signature_amd64) VALUES('1.2.0','amd64',?,?)", sha, sig)
	exec("INSERT INTO agent_releases(version,arch,sha256,signature_arm64) VALUES('1.3.0-beta.2+build','arm64',?,?)", sha, sig)
	for _, c := range []struct{ arch, current, desired, version, releaseArch string }{
		{"amd64", "1.1.0", "", "1.2.0", "amd64"},
		{"", "", "", "1.2.0", "amd64"},
		{"arm64", "", "v1.3.0-beta.2+build", "1.3.0-beta.2+build", "arm64"},
		{"amd64", "v1.2.0", "", "", ""},
		{"amd64", "1.3.0", "", "", ""},
		{"amd64", "1.2.0+ci.1", "", "", ""},
		{"amd64", "1.2.0-beta.2", "", "1.2.0", "amd64"},
		{"arm64", "1.3.0", "1.3.0-beta.2+build", "", ""},
		{"arm64", "1.3.0-beta.1", "1.3.0-beta.2+build", "1.3.0-beta.2+build", "arm64"},
		{"amd64", "", "1.3.0-beta.2+build", "", ""},
		{"arm64", "", "", "", ""},
		{"mips", "", "", "", ""},
		{"amd64", "", "invalid", "", ""},
	} {
		u, err := OfferAgentUpdate(ctx, d, c.arch, c.current, c.desired)
		if err != nil {
			t.Fatal(err)
		}
		if c.version == "" {
			if u != nil {
				t.Fatalf("%+v: unexpected offer %+v", c, u)
			}
			continue
		}
		wantURL := "https://sub.example.com/downloads/singplane-agent-" + c.version + "-linux-" + c.releaseArch
		if u == nil || u.Version != c.version || u.SHA256 != strings.ToLower(sha) || u.Signature != sig || u.URL != wantURL {
			t.Fatalf("%+v: wrong offer %+v", c, u)
		}
	}
	for _, stmt := range []string{
		"UPDATE agent_releases SET signature_amd64='',signature_arm64='" + sig + "' WHERE arch='amd64'",
		"UPDATE agent_releases SET signature_amd64='bad' WHERE arch='amd64'",
		"UPDATE agent_releases SET signature_amd64='" + sig + "',sha256='bad' WHERE arch='amd64'",
		"UPDATE agent_releases SET sha256='" + sha + "' WHERE arch='amd64'; UPDATE system_settings SET value='file:///agent' WHERE key='agent_release_base'",
	} {
		exec(stmt)
		u, err := OfferAgentUpdate(ctx, d, "amd64", "", "")
		if err != nil || u != nil {
			t.Fatalf("%s: offer %+v, error %v", stmt, u, err)
		}
	}
}

func TestAgentUpdateVersionValidation(t *testing.T) {
	for _, v := range []string{"1.2.3", "0.0.0-0", "1.2.3-x.01a+001.3"} {
		if !ValidAgentVersion(v) {
			t.Errorf("rejected %q", v)
		}
	}
	for _, v := range []string{"", "1", "1.01.0", "v1.0.0", "0.0.0-01", "1.0.0+", "1.0.0-.a", "18446744073709551616.0.0", "1.0.0/evil"} {
		if ValidAgentVersion(v) {
			t.Errorf("accepted %q", v)
		}
	}
}
