package handler

import (
	"bytes"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"singplane/server/internal/auth"
	"singplane/server/internal/db"
)

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		host := r.URL.Hostname()
		if host == "" {
			host = (&url.URL{Host: r.Host}).Hostname()
		}
		if r.TLS != nil || (host != "localhost" && host != "127.0.0.1" && host != "::1") {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

func checkOrigin(allowed []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
				origin := r.Header.Get("Origin")
				referer := false
				if origin == "" {
					origin = r.Referer()
					referer = true
				}
				_, admin := r.Cookie(auth.CookieName(r, auth.SessionCookie))
				_, user := r.Cookie(auth.CookieName(r, auth.UserCookie))
				if origin != "" || admin == nil || user == nil {
					u, err := url.Parse(origin)
					if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") ||
						(!referer && (u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "")) || !slices.Contains(allowed, u.Scheme+"://"+u.Host) {
						write(w, 403, db.Record{"error": "untrusted origin"})
						return
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

type bucket struct {
	ip     string
	tokens float64
	seen   time.Time
}
type limiter struct {
	mu          sync.Mutex
	entries     map[string]*list.Element
	recent      list.List
	rate, burst float64
}

func newLimiter(perMinute, burst int) *limiter {
	return &limiter{entries: make(map[string]*list.Element), rate: float64(perMinute) / 60, burst: float64(burst)}
}
func (l *limiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	element := l.entries[ip]
	if element == nil {
		if l.recent.Len() >= 4096 {
			oldest := l.recent.Back()
			delete(l.entries, oldest.Value.(*bucket).ip)
			l.recent.Remove(oldest)
		}
		element = l.recent.PushFront(&bucket{ip: ip, tokens: l.burst, seen: now})
		l.entries[ip] = element
	}
	b := element.Value.(*bucket)
	l.recent.MoveToFront(element)
	b.tokens = min(l.burst, b.tokens+now.Sub(b.seen).Seconds()*l.rate)
	b.seen = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	addr = addr.Unmap()
	// The production reverse proxy connects over loopback and replaces X-Real-IP.
	if addr.IsLoopback() {
		if real, err := netip.ParseAddr(r.Header.Get("X-Real-IP")); err == nil {
			addr = real.Unmap()
		}
	}
	return addr.String()
}
func (a *API) authRateKey(r *http.Request, member bool) (string, error) {
	identity := ""
	if sid := a.auth.SessionID(r, member); sid != "" {
		identity = "session:" + sid
	} else if r.Method == http.MethodPost {
		switch {
		case strings.HasSuffix(r.URL.Path, "/passkey/login/finish"):
			identity = a.auth.LoginChallengeName(r, member)
		case strings.HasSuffix(r.URL.Path, "/init-login"), strings.HasSuffix(r.URL.Path, "/recovery/login"), strings.HasSuffix(r.URL.Path, "/passkey/login/begin"):
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return "", bad("invalid authentication body")
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			var login struct{ Username string }
			if json.Unmarshal(body, &login) == nil {
				identity = auth.UsernameRateKey(login.Username)
			}
		}
	}
	hash := sha256.Sum256([]byte(identity))
	return clientIP(r) + "|" + hex.EncodeToString(hash[:]), nil
}
func (a *API) rateLimits(next http.Handler) http.Handler {
	admin, member, sub := newLimiter(20, 10), newLimiter(20, 10), newLimiter(60, 20)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var l *limiter
		key := clientIP(r)
		switch p := r.URL.Path; {
		case strings.HasPrefix(p, "/api/v1/auth/"):
			l = admin
		case strings.HasPrefix(p, "/api/v1/user-auth/"):
			l = member
		case strings.HasPrefix(p, "/sub/"), strings.HasPrefix(p, "/mrs/"), p == "/" && r.URL.Query().Has("token"):
			l = sub
		}
		if l == member || l == admin {
			var err error
			key, err = a.authRateKey(r, l == member)
			if err != nil {
				write(w, 400, db.Record{"error": err.Error()})
				return
			}
		}
		if l != nil && !l.allow(key, time.Now()) {
			write(w, 429, db.Record{"error": "rate limit exceeded"})
			return
		}
		next.ServeHTTP(w, r)
	})
}
