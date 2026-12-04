package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTicketBoundsAndIsolation(t *testing.T) {
	a := &Auth{adminSessions: make(map[string]ticket), userSessions: make(map[string]ticket), adminChallenges: make(map[string]ticket), memberChallenges: make(map[string]ticket)}
	now := time.Now()
	for _, name := range []string{SessionCookie, UserCookie, challengeCookie} {
		pool, limit := a.pool(name)
		for i := 0; i < limit; i++ {
			pool[fmt.Sprint(i)] = ticket{created: now.Add(time.Duration(i) * time.Millisecond), expiry: now.Add(time.Hour)}
		}
		pool["1"] = ticket{created: now, expiry: now.Add(-time.Second)}
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "http://localhost", nil)
		a.store(w, r, name, ticket{kind: "session"}, time.Hour)
		if _, found := pool["1"]; found || len(pool) != limit {
			t.Fatalf("%s did not reclaim expired entry", name)
		}
		a.store(w, r, name, ticket{kind: "session"}, time.Hour)
		if _, found := pool["0"]; found || len(pool) != limit {
			t.Fatalf("%s did not evict oldest entry", name)
		}
	}
	for i := 0; i < 300; i++ {
		a.store(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil), userChallengeCookie, ticket{kind: "register"}, time.Minute)
	}
	if len(a.memberChallenges) != 256 || len(a.adminChallenges) != 256 || len(a.adminSessions) != 1024 || len(a.userSessions) != 1024 {
		t.Fatal("challenge allocation changed session capacity")
	}
	for _, pool := range []map[string]ticket{a.adminSessions, a.userSessions, a.adminChallenges} {
		if _, ok := pool["2"]; !ok {
			t.Fatal("challenge evicted an active session")
		}
	}
}

func TestCookieNamesAcrossTransports(t *testing.T) {
	a := &Auth{adminSessions: map[string]ticket{}, userSessions: map[string]ticket{}, adminChallenges: map[string]ticket{}, memberChallenges: map[string]ticket{}}
	for _, host := range []struct {
		url    string
		secure bool
	}{
		{"https://localhost", true}, {"http://localhost:3002", false}, {"http://127.0.0.1", false}, {"http://[::1]", true}, {"http://panel.example.com", true}, {"https://panel.example.com", true},
	} {
		for _, name := range []string{SessionCookie, UserCookie, challengeCookie, userChallengeCookie} {
			r := httptest.NewRequest("GET", host.url, nil)
			w := httptest.NewRecorder()
			a.store(w, r, name, ticket{kind: "test"}, time.Minute)
			c := w.Result().Cookies()[0]
			want := name
			if host.secure {
				want = "__Host-" + name
			}
			if c.Name != want || c.Secure != host.secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
				t.Fatalf("%s %s cookie attributes", host.url, name)
			}
			if host.secure {
				old := *c
				old.Name = name
				r.AddCookie(&old)
				if _, _, ok := a.read(r, name, "test", false); ok {
					t.Fatal("accepted unprefixed credential")
				}
			}
			r.AddCookie(c)
			if _, _, ok := a.read(r, name, "test", false); !ok {
				t.Fatal("issued cookie unreadable")
			}
			w = httptest.NewRecorder()
			cookie(w, r, name, "", -1)
			if c := w.Result().Cookies()[0]; c.Name != want || c.MaxAge >= 0 {
				t.Fatal("cookie deletion mismatch")
			}
		}
	}
}
