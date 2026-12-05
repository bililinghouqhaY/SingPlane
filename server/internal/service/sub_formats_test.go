package service_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"singplane/server/internal/service"
)

func TestSubFormatAliases(t *testing.T) {
	for canonical, aliases := range map[string][]string{
		"mihomo": {"", "mihomo", "clash"}, "singbox": {"singbox", "sing-box"},
		"uri": {"uri", "uris", "plain"}, "base64": {"base64", "b64", "v2ray", "shadowrocket"},
	} {
		for _, alias := range aliases {
			if got, err := service.NormalizeSubFormat(alias); got != canonical || err != nil {
				t.Errorf("normalize(%q) = %q, %v", alias, got, err)
			}
		}
	}
	if got, err := service.NormalizeSubFormat("unknown"); got != "" || !errors.Is(err, service.ErrSubscriptionFormat) {
		t.Fatalf("unexpected invalid format result: %q, %v", got, err)
	}
}

func TestBuildSubscriptionLinks(t *testing.T) {
	links := service.BuildSubscriptionLinks("https://sub.example/base/", "t/ #?")
	want := "https://sub.example/base/sub/t%2F%20%23%3F"
	if links["sub_url"] != want || links["sub_uri_url"] != want+"?format=uri" ||
		links["sub_base64_url"] != want+"?format=base64" || links["sub_singbox_url"] != want+"?format=singbox" {
		t.Fatal(links)
	}
	for key, target := range map[string]string{"clash_import_url": "sub_url", "singbox_import_url": "sub_singbox_url"} {
		u, err := url.Parse(links[key])
		if err != nil || u.Query().Get("url") != links[target] {
			t.Fatalf("%s failed to round trip: %v", key, err)
		}
		if key == "singbox_import_url" && (u.Scheme != "sing-box" || u.Host != "import-remote-profile" || u.Fragment != "SingPlane") {
			t.Fatal(u)
		}
	}
	if links["shadowrocket_import_url"] != "sub://"+base64.StdEncoding.EncodeToString([]byte(links["sub_base64_url"]))+"?remarks=SingPlane" {
		t.Fatal(links["shadowrocket_import_url"])
	}
}

func TestSubFormatPayloads(t *testing.T) {
	d := fixture(t)
	addHy2(t, d)
	ctx := context.Background()
	execSQL(t, d, "UPDATE endpoints SET name='香港 / #1',sort_order=10,client_host='2001:db8::1' WHERE id=2")
	execSQL(t, d, "UPDATE users SET hy2_password='a:@ /?#+'")
	execSQL(t, d, `UPDATE system_settings SET value='{"legacy":{"uid":"user-z","tier":"gold"}}' WHERE key='legacy_tier_tokens'`)
	get := func(format string) service.FormattedSubscription {
		t.Helper()
		result, err := service.SubscriptionFormatted(ctx, d, "legacy", format, 10)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	legacy, err := service.SubscriptionFor(ctx, d, "sub1", 10)
	mihomo := get("")
	if err != nil || !bytes.Equal(legacy.YAML, mihomo.Body) {
		t.Fatal("Mihomo output differs from SubscriptionFor", err)
	}
	singbox, plain, encoded := get("sing-box"), get("plain"), get("shadowrocket")
	for _, tc := range []struct {
		result service.FormattedSubscription
		ext    string
	}{{singbox, ".json"}, {plain, ".txt"}, {encoded, ".txt"}} {
		result := tc.result
		if result.Headers.Get("Content-Type") != result.ContentType {
			t.Fatal(result.Headers)
		}
		for _, key := range []string{"Cache-Control", "Subscription-Userinfo", "Profile-Title", "Profile-Update-Interval"} {
			if result.Headers.Get(key) == "" || result.Headers.Get(key) != mihomo.Headers.Get(key) {
				t.Errorf("mismatched %s", key)
			}
		}
		if !strings.HasSuffix(result.Headers.Get("Content-Disposition"), tc.ext) {
			t.Errorf("unexpected Content-Disposition %q want suffix %s", result.Headers.Get("Content-Disposition"), tc.ext)
		}
	}
	if singbox.ContentType != "application/json; charset=utf-8" || plain.ContentType != "text/plain; charset=utf-8" || encoded.ContentType != plain.ContentType {
		t.Fatal("incorrect content types")
	}
	decoded, err := base64.StdEncoding.DecodeString(string(encoded.Body))
	if err != nil || !bytes.Equal(plain.Body, decoded) {
		t.Fatal("Base64 did not round trip")
	}
	lines := strings.Split(string(plain.Body), "\n")
	if len(lines) != 2 {
		t.Fatal(lines)
	}
	hy, err := url.Parse(lines[0])
	if err != nil || hy.Scheme != "hysteria2" || hy.Host != "[2001:db8::1]:49568" || hy.User.Username() != "a:@ /?#+" ||
		hy.Fragment != "香港 / #1" || hy.Query().Get("obfs-password") != "obfs-secret" || hy.Query().Get("insecure") != "1" {
		t.Fatal("Hysteria2 URI fields did not round trip", err)
	}
	v, err := url.Parse(lines[1])
	if err != nil || v.Scheme != "vless" || v.Query().Get("pbk") != "public" || v.Query().Get("sid") != "a1b2" || v.Query().Get("security") != "reality" {
		t.Fatal("VLESS Reality URI", err)
	}
	var profile struct {
		Outbounds []struct {
			Tag, Type, UUID, Password, Flow string
			Outbounds                       []string
			Up                              int `json:"up_mbps"`
			TLS                             struct {
				Reality struct {
					PublicKey string `json:"public_key"`
				}
				ALPN []string
			}
		}
	}
	if err := json.Unmarshal(singbox.Body, &profile); err != nil {
		t.Fatal(err)
	}
	out := profile.Outbounds
	if len(out) != 5 || !reflect.DeepEqual(out[0].Outbounds, []string{"auto", "香港 / #1", "Japan relay", "direct"}) ||
		!reflect.DeepEqual(out[1].Outbounds, []string{"香港 / #1", "Japan relay"}) || out[2].Up != 20 ||
		out[2].Password != hy.User.Username() || !reflect.DeepEqual(out[2].TLS.ALPN, []string{"h3"}) ||
		out[3].UUID != v.User.Username() || out[3].TLS.Reality.PublicKey != "public" || out[4].Tag != "direct" {
		t.Fatalf("unexpected sing-box profile: %s", singbox.Body)
	}
	execSQL(t, d, "UPDATE endpoints SET reality_public_key='',name='direct' WHERE id=1")
	execSQL(t, d, "UPDATE endpoints SET allow_gold=0 WHERE id=2")
	if plain = get("uri"); !strings.HasPrefix(string(plain.Body), "vless://") || !strings.Contains(string(plain.Body), "security=tls") || strings.Contains(string(plain.Body), "hysteria2") {
		t.Fatal("TLS/tier filter")
	}
	if !strings.Contains(string(get("singbox").Body), "direct (2)") {
		t.Fatal("outbound tag collision")
	}
	execSQL(t, d, "UPDATE nodes SET status='disabled' WHERE id=2")
	if len(get("uri").Body) != 0 || !json.Valid(get("singbox").Body) {
		t.Fatal("empty tier after relay disabled")
	}
}

func TestSubFormatAccess(t *testing.T) {
	d := fixture(t)
	ctx := context.Background()
	execSQL(t, d, `UPDATE users SET expire_at=100,mrs_token='mrs';
		UPDATE system_settings SET value='{"mrs":{"uid":"user-z","tier":"gold"},"old":{"uid":"user-z","tier":"normal"},"ok":{"uid":"user-z","tier":"gold"}}' WHERE key='legacy_tier_tokens'`)
	for _, format := range []string{"mihomo", "singbox", "uri", "base64"} {
		for _, test := range []struct {
			token string
			now   int64
		}{{"", 0}, {"unknown", 0}, {"mrs", 0}, {"old", 0}, {"sub1", 100}, {"ok", 101}} {
			result, err := service.SubscriptionFormatted(ctx, d, test.token, format, test.now)
			if !errors.Is(err, service.ErrSubscription) || len(result.Body) != 0 {
				t.Fatalf("access for %s / %s at %d: %v", format, test.token, test.now, err)
			}
		}
	}
	// Disabling user_sub_configs must reject ALL standard formats (primary and legacy tokens)
	// while keeping MRS independently enabled.
	execSQL(t, d, "INSERT INTO user_sub_configs(user_id,enabled,mode,node_prefix,config_json) VALUES(1,0,'inherit','','{}')")
	for _, format := range []string{"mihomo", "singbox", "uri", "base64"} {
		for _, token := range []string{"sub1", "ok"} {
			result, err := service.SubscriptionFormatted(ctx, d, token, format, 0)
			if !errors.Is(err, service.ErrSubscription) || len(result.Body) != 0 {
				t.Fatalf("disabled standard sub accepted %s / %s: err=%v len=%d", format, token, err, len(result.Body))
			}
		}
	}
	if sub, err := service.MRSFor(ctx, d, "mrs", 0); err != nil || len(sub.YAML) == 0 {
		t.Fatalf("disabling standard sub should not disable MRS: err=%v len=%d", err, len(sub.YAML))
	}
	// Conversely, disabling MRS must not disable standard subscriptions.
	execSQL(t, d, "UPDATE user_sub_configs SET enabled=1 WHERE user_id=1; INSERT INTO user_mrs_configs(user_id,enabled,mode,node_prefix,config_json) VALUES(1,0,'inherit','SingPlane','{}')")
	if _, err := service.MRSFor(ctx, d, "mrs", 0); !errors.Is(err, service.ErrSubscription) {
		t.Fatalf("disabled MRS accepted: %v", err)
	}
	for _, format := range []string{"mihomo", "singbox", "uri", "base64"} {
		if result, err := service.SubscriptionFormatted(ctx, d, "sub1", format, 0); err != nil || len(result.Body) == 0 {
			t.Fatalf("disabling MRS should not disable %s: err=%v len=%d", format, err, len(result.Body))
		}
	}
	execSQL(t, d, "UPDATE users SET status='disabled'")
	if _, err := service.SubscriptionFormatted(ctx, d, "ok", "uri", 0); !errors.Is(err, service.ErrSubscription) {
		t.Fatalf("disabled legacy token: %v", err)
	}
}

func TestSubFormatAnyTLS(t *testing.T) {
	d := fixture(t)
	ctx := context.Background()
	// Exercise format generation independently of the endpoint schema migration.
	execSQL(t, d, `PRAGMA ignore_check_constraints=ON; UPDATE endpoints SET protocol='anytls',tls_alpn='["h2"]'; PRAGMA ignore_check_constraints=OFF`)
	if integer(t, d, "SELECT count(*) FROM pragma_table_info('users') WHERE name='anytls_password'") == 0 {
		execSQL(t, d, "ALTER TABLE users ADD COLUMN anytls_password TEXT")
	}
	for _, password := range []string{"", "dedicated:password"} {
		execSQL(t, d, "UPDATE users SET anytls_password=?", password)
		want := password
		if want == "" {
			want = "secret1"
		}
		result, err := service.SubscriptionFormatted(ctx, d, "sub1", "uri", 10)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(string(result.Body))
		if err != nil || u.Scheme != "anytls" || u.User.Username() != want || u.Query().Get("alpn") != "h2" || u.Query().Get("insecure") != "" {
			t.Fatalf("AnyTLS URI = %q, err=%v", string(result.Body), err)
		}
		result, err = service.SubscriptionFormatted(ctx, d, "sub1", "singbox", 10)
		var config struct {
			Outbounds []struct {
				Type, Password string
				IdleTimeout    string `json:"idle_session_timeout"`
				TLS            struct {
					Insecure    bool   `json:"insecure"`
					Certificate string `json:"certificate"`
				} `json:"tls"`
			}
		}
		if err != nil || json.Unmarshal(result.Body, &config) != nil || len(config.Outbounds) != 4 ||
			config.Outbounds[2].Type != "anytls" || config.Outbounds[2].Password != want || config.Outbounds[2].IdleTimeout != "30s" ||
			config.Outbounds[2].TLS.Insecure || config.Outbounds[2].TLS.Certificate != "" {
			t.Fatalf("AnyTLS outbound = %s, err=%v", result.Body, err)
		}
	}

	// Non-pinned CA cert with skip_cert_verify=1 emits insecure=1 across formats.
	execSQL(t, d, "UPDATE endpoints SET tls_cert_pem='', skip_cert_verify=1 WHERE id=1")
	uriRes, err := service.SubscriptionFormatted(ctx, d, "sub1", "uri", 10)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(string(uriRes.Body))
	if err != nil || u.Scheme != "anytls" || u.Query().Get("insecure") != "1" {
		t.Fatalf("non-pinned skip_cert_verify=1 URI = %q, err=%v", string(uriRes.Body), err)
	}
	b64Res, err := service.SubscriptionFormatted(ctx, d, "sub1", "base64", 10)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(b64Res.Body))
	if err != nil || !bytes.Equal(decoded, uriRes.Body) {
		t.Fatalf("non-pinned base64 mismatch: %q vs %q (%v)", decoded, uriRes.Body, err)
	}

	// Pinned certificate: omit from URI/base64 (never downgrade to insecure=1), keep pinned in Mihomo and sing-box.
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	certRaw := srv.Certificate().Raw
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certRaw}))
	wantDigest := sha256.Sum256(certRaw)
	wantFP := hex.EncodeToString(wantDigest[:])

	for _, skipVerify := range []int{1, 0} {
		execSQL(t, d, "UPDATE endpoints SET tls_cert_pem=?, skip_cert_verify=? WHERE id=1", certPEM, skipVerify)
		// When pinned AnyTLS is the only endpoint, URI and base64 must be empty and never contain insecure=1.
		for _, format := range []string{"uri", "base64"} {
			res, err := service.SubscriptionFormatted(ctx, d, "sub1", format, 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Body) != 0 {
				t.Fatalf("pinned AnyTLS (skip_cert_verify=%d) should be omitted from %s, got %q", skipVerify, format, string(res.Body))
			}
		}
		// Mihomo must keep the endpoint with SHA256 fingerprint and skip-cert-verify: false.
		mihomoRes, err := service.SubscriptionFormatted(ctx, d, "sub1", "mihomo", 10)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Proxies []map[string]any `yaml:"proxies"`
		}
		if err := yaml.Unmarshal(mihomoRes.Body, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Proxies) != 1 || doc.Proxies[0]["type"] != "anytls" || doc.Proxies[0]["fingerprint"] != wantFP || doc.Proxies[0]["skip-cert-verify"] != false {
			t.Fatalf("pinned AnyTLS Mihomo proxy mismatch (skip_cert_verify=%d): %#v", skipVerify, doc.Proxies)
		}
		// sing-box must keep the endpoint with embedded certificate and insecure: false.
		sbRes, err := service.SubscriptionFormatted(ctx, d, "sub1", "singbox", 10)
		if err != nil {
			t.Fatal(err)
		}
		var sb struct {
			Outbounds []struct {
				Type string `json:"type"`
				TLS  struct {
					Insecure    bool   `json:"insecure"`
					Certificate string `json:"certificate"`
				} `json:"tls"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(sbRes.Body, &sb); err != nil {
			t.Fatal(err)
		}
		if len(sb.Outbounds) != 4 || sb.Outbounds[2].Type != "anytls" || sb.Outbounds[2].TLS.Insecure || sb.Outbounds[2].TLS.Certificate != certPEM {
			t.Fatalf("pinned AnyTLS sing-box outbound mismatch (skip_cert_verify=%d): %s", skipVerify, sbRes.Body)
		}
	}

	// Alongside a regular VLESS endpoint, URI/base64 includes only the VLESS endpoint without blank lines.
	execSQL(t, d, "UPDATE endpoints SET tls_cert_pem=?, skip_cert_verify=1 WHERE id=1", certPEM)
	execSQL(t, d, `INSERT INTO endpoints(id,name,protocol,physical_node_id,inbound_tag,tag_suffix,listen_port,client_host,client_port,tls_sni,reality_public_key,reality_private_key,reality_short_id,reality_handshake_server,allow_gold,sort_order)
		VALUES(2,'VLESS Direct','vless',1,'v-dir','vdir',10443,'v.example',443,'sni.example','pub','priv','01','sni.example',1,200)`)
	uriMixed, err := service.SubscriptionFormatted(ctx, d, "sub1", "uri", 10)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(uriMixed.Body); !strings.HasPrefix(s, "vless://") || strings.Contains(s, "\n") || strings.Contains(s, "anytls://") || strings.Contains(s, "insecure=1") {
		t.Fatalf("mixed URI should contain only VLESS endpoint: %q", s)
	}
	b64Mixed, err := service.SubscriptionFormatted(ctx, d, "sub1", "base64", 10)
	if err != nil {
		t.Fatal(err)
	}
	decodedMixed, err := base64.StdEncoding.DecodeString(string(b64Mixed.Body))
	if err != nil || !bytes.Equal(decodedMixed, uriMixed.Body) {
		t.Fatalf("mixed base64 did not match URI: %q vs %q (%v)", decodedMixed, uriMixed.Body, err)
	}
}

func TestSubFormatSingboxCheck(t *testing.T) {
	binary, err := exec.LookPath("sing-box")
	if err != nil {
		release := "sing-box-v1.14.3-" + runtime.GOOS + "-" + runtime.GOARCH + "-static"
		binary, err = exec.LookPath(filepath.Join("..", "..", "..", "dist", "sing-box", release))
		if err != nil {
			t.Skip("sing-box binary unavailable")
		}
	}
	d := fixture(t)
	addHy2(t, d)
	execSQL(t, d, "UPDATE endpoints SET reality_public_key=? WHERE id=1", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{47}, 32)))
	execSQL(t, d, `PRAGMA ignore_check_constraints=ON;
		INSERT INTO endpoints(name, protocol, physical_node_id, inbound_tag, tag_suffix, listen_port, client_host, client_port)
		VALUES('AnyTLS', 'anytls', 1, 'any', 'any', 7443, 'any.example', 7443);
		PRAGMA ignore_check_constraints=OFF`)
	for _, test := range []string{"all-protocols", "empty-tier"} {
		t.Run(test, func(t *testing.T) {
			if test == "empty-tier" {
				execSQL(t, d, "UPDATE endpoints SET enabled=0")
			}
			sub, err := service.SubscriptionFormatted(context.Background(), d, "sub1", "singbox", 1)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(binary, "check", "-c", "stdin")
			cmd.Stdin = bytes.NewReader(sub.Body)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("sing-box check: %v: %s", err, output)
			}
		})
	}
}
