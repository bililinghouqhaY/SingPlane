package handler

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"singplane/server/internal/auth"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
	"strconv"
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
						if g := requestSecGuard(r); g != nil {
							_ = g.RecordEvent(r.Context(), service.SecurityEventInput{
								Category: service.SecCatOriginViolation,
								Severity: "warn",
								ClientIP: service.ExtractClientIP(r),
								Path:     r.URL.Path,
							}, time.Now())
						}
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
	return service.ExtractClientIP(r)
}

func rateLimitIP(r *http.Request) string {
	raw := service.ExtractClientIP(r)
	if ip, err := netip.ParseAddr(raw); err == nil {
		ip = ip.Unmap()
		if ip.Is6() {
			return netip.PrefixFrom(ip, 64).Masked().String()
		}
		return ip.String()
	}
	return raw
}

const (
	maxAuthJSONBodyBytes = 16 << 10
	maxWebAuthnBodyBytes = 64 << 10
)

func capAuthBody(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Body == nil {
		return
	}
	var limit int64
	switch {
	case strings.HasSuffix(r.URL.Path, "/init-login"), strings.HasSuffix(r.URL.Path, "/recovery/login"), strings.HasSuffix(r.URL.Path, "/passkey/login/begin"):
		limit = maxAuthJSONBodyBytes
	case strings.HasSuffix(r.URL.Path, "/passkey/login/finish"), strings.HasSuffix(r.URL.Path, "/passkey/register/finish"):
		limit = maxWebAuthnBodyBytes
	default:
		return
	}
	r.Body = &limitedRequestBody{ReadCloser: http.MaxBytesReader(w, r.Body, limit)}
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
			if r.Body != nil {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					return "", bodyDecodeError(err, "invalid authentication body")
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				var login struct{ Username string }
				if json.Unmarshal(body, &login) == nil {
					identity = auth.UsernameRateKey(login.Username)
				}
			}
		}
	}
	hash := sha256.Sum256([]byte(identity))
	return rateLimitIP(r) + "|" + hex.EncodeToString(hash[:]), nil
}

type secGuardKey struct{}

func requestSecGuard(r *http.Request) *service.SecurityGuard {
	g, _ := r.Context().Value(secGuardKey{}).(*service.SecurityGuard)
	return g
}

func (a *API) ipBanFilter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g := a.secGuard()
		r = r.WithContext(context.WithValue(r.Context(), secGuardKey{}, g))
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		ip := service.ExtractClientIP(r)
		if banned, retryAfter := g.IsBanned(r.Context(), ip, time.Now()); banned {
			if retryAfter > 0 {
				w.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
			}
			write(w, http.StatusForbidden, db.Record{"error": "access temporarily blocked"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) rateLimits(next http.Handler) http.Handler {
	admin, member, sub := newLimiter(20, 10), newLimiter(20, 10), newLimiter(60, 20)
	adminIP, memberIP, agentSync := newLimiter(60, 25), newLimiter(60, 25), newLimiter(240, 60)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var l, ipLimiter *limiter
		ipKey := rateLimitIP(r)
		key := ipKey
		switch p := r.URL.Path; {
		case strings.HasPrefix(p, "/api/v1/auth/"):
			l, ipLimiter = admin, adminIP
		case strings.HasPrefix(p, "/api/v1/user-auth/"):
			l, ipLimiter = member, memberIP
		case strings.HasPrefix(p, "/sub/"), strings.HasPrefix(p, "/mrs/"), p == "/" && r.URL.Query().Has("token"):
			l = sub
		case p == "/api/v1/agent/sync":
			l = agentSync
		}
		now := time.Now()
		rejectRateLimit := func() {
			_ = a.secGuard().RecordEvent(r.Context(), service.SecurityEventInput{
				Category: service.SecCatRateLimit,
				Severity: "warn",
				ClientIP: service.ExtractClientIP(r),
				Path:     r.URL.Path,
			}, now)
			write(w, 429, db.Record{"error": "rate limit exceeded"})
		}
		if ipLimiter != nil && !ipLimiter.allow(ipKey, now) {
			rejectRateLimit()
			return
		}
		if l == member || l == admin {
			capAuthBody(w, r)
			var err error
			key, err = a.authRateKey(r, l == member)
			if err != nil {
				writeAPIError(w, r, err)
				return
			}
		}
		if l != nil && !l.allow(key, now) {
			rejectRateLimit()
			return
		}
		next.ServeHTTP(w, r)
	})
}
