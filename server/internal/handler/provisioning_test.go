package handler_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateReality(t *testing.T) {
	const route = "/api/v1/admin/tools/generate-reality"
	c, _, token := setup(t)
	c.call("POST", route, "", 401)
	login(c, token)
	j := jsonObject(t, c.call("POST", route, "", 200))
	raw, err := base64.RawURLEncoding.DecodeString(j["private_key"].(string))
	if err != nil || len(raw) != 32 {
		t.Fatal("invalid private key encoding")
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := base64.RawURLEncoding.DecodeString(j["public_key"].(string))
	if err != nil || len(pub) != 32 || !bytes.Equal(pub, priv.PublicKey().Bytes()) {
		t.Fatal("public key does not match")
	}
	short := j["short_id"].(string)
	if _, err := hex.DecodeString(short); err != nil || len(short) != 8 || strings.ToLower(short) != short {
		t.Fatal("invalid short ID")
	}
}

func TestGenerateHY2Cert(t *testing.T) {
	const route = "/api/v1/admin/tools/generate-hy2-cert"
	c, _, token := setup(t)
	c.call("POST", route, "{}", 401)
	login(c, token)
	for _, sni := range []string{"-example.com", "bad..example", "bad/name", strings.Repeat("x", 64) + ".test"} {
		c.call("POST", route, fmt.Sprintf(`{"sni":%q}`, sni), 400)
	}
	for body, sni := range map[string]string{`{}`: "www.cloudflare.com", `{"sni":"node-1.example.com"}`: "node-1.example.com"} {
		j := jsonObject(t, c.call("POST", route, body, 200))
		if j["sni"] != sni {
			t.Fatalf("SNI = %v", j["sni"])
		}
		pair, err := tls.X509KeyPair([]byte(j["tls_cert_pem"].(string)), []byte(j["tls_key_pem"].(string)))
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		priv, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
		if !ok || priv.Curve != elliptic.P256() || !priv.PublicKey.Equal(cert.PublicKey) {
			t.Fatal("expected a matching P-256 key")
		}
		if len(cert.DNSNames) != 1 || cert.DNSNames[0] != sni || !cert.NotAfter.Equal(cert.NotBefore.AddDate(10, 0, 0)) || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
			t.Fatal("incorrect SAN, validity or usage")
		}
		if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(cert)
		if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: sni}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAgentCoreUpdate(t *testing.T) {
	c, d, token := setup(t)
	login(c, token)
	const nodes = "/api/v1/admin/nodes"
	node := jsonObject(t, c.call("POST", nodes, `{"code":"edge-b","name":"Germany"}`, 200))
	hash := ""
	syncNode := func(stats string) map[string]any {
		t.Helper()
		body := fmt.Sprintf(`{"report_id":"report","current_config_hash":%q,"sys_stats":%s}`, hash, stats)
		req := httptest.NewRequest("POST", "/api/v1/agent/sync", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+node["node_token"].(string))
		w := httptest.NewRecorder()
		c.app.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("sync failed: %s", w.Body)
		}
		j := jsonObject(t, w)
		hash = j["config_hash"].(string)
		return j
	}
	noOffer := func(stats string) {
		t.Helper()
		if _, found := syncNode(stats)["core_update"]; found {
			t.Fatal("unexpected core update")
		}
	}
	const old = `{"core_version":"1.12.0","arch":"arm64"}`
	noOffer(old)
	amd, arm := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(arch, version, digest string) string {
		return base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(fmt.Sprintf("singplane-ota-v1\n%s\n%s\n%s\n", arch, version, digest))))
	}
	amdSig := sign("amd64", "1.14.2", amd)
	armSig := sign("arm64", "1.14.3", arm)
	c.call("POST", nodes+"/upgrade-all", fmt.Sprintf(`{"version":"v1.14.2","sha256_amd64":%q}`, amd), 400)
	noOffer(old)
	noOffer(`{"core_version":"1.12.0","arch":"amd64"}`)
	c.call("POST", nodes+"/upgrade-all", fmt.Sprintf(`{"version":"v1.14.2","sha256_amd64":%q,"signature_amd64":%q}`, amd, amdSig), 200)
	noOffer(old)
	c.call("POST", nodes+"/1/upgrade", fmt.Sprintf(`{"version":"1.14.3","sha256_arm64":%q,"signature_arm64":%q}`, arm, armSig), 200)
	expect := func(stats, ver, url, digest string) {
		t.Helper()
		j := syncNode(stats)
		u, ok := j["core_update"].(map[string]any)
		if !ok || u["version"] != ver || u["url"] != url || u["sha256"] != digest || j["need_sync"] != false {
			t.Fatalf("unexpected sync response %v", j)
		}
		if ver == "1.15.0" {
			if _, present := u["signature"]; present {
				t.Fatal("unexpected signature on unsigned canary")
			}
			return
		}
		arch := "amd64"
		if strings.HasSuffix(url, "arm64") {
			arch = "arm64"
		}
		wire, _ := u["signature"].(string)
		sig, err := base64.StdEncoding.DecodeString(wire)
		message := fmt.Sprintf("singplane-ota-v1\n%s\n%s\n%s\n", arch, u["version"], u["sha256"])
		if err != nil || !ed25519.Verify(publicKey, []byte(message), sig) {
			t.Fatal("offer signature failed verification")
		}
	}
	expect(old, "1.14.3", "https://sub.example.com/downloads/sing-box-v1.14.3-linux-arm64", arm)
	noOffer(`{"core_version":"v1.14.3","arch":"bogus"}`)
	noOffer(`{}`)
	nodesList := jsonObject(t, c.call("GET", nodes, "", 200))["items"].([]any)
	saved := nodesList[0].(map[string]any)
	if saved["arch"] != "arm64" || saved["core_version"] != "v1.14.3" || saved["desired_core_version"] != "1.14.3" {
		t.Fatal("legacy/invalid architecture report overwrote stored metadata")
	}
	c.call("PUT", nodes+"/1", `{"desired_core_version":""}`, 200)
	// Old databases can contain a blank release base and retain the panel fallback.
	if _, err := d.Exec("UPDATE system_settings SET value='' WHERE key='singbox_release_base'"); err != nil {
		t.Fatal(err)
	}
	c.call("PUT", "/api/v1/admin/settings", `{"panel_base_url":"https://panel.example/"}`, 200)
	expect(`{"core_version":"1.12.0","arch":"amd64"}`, "1.14.2", "https://panel.example/downloads/sing-box-v1.14.2-linux-amd64", amd)
	// A same-architecture canary cannot replace the fleet's digest.
	canary := strings.Repeat("12", 32)
	c.call("POST", nodes+"/1/upgrade", fmt.Sprintf(`{"version":"1.15.0","sha256_amd64":%q}`, canary), 200)
	expect(`{"core_version":"1.12.0","arch":"amd64"}`, "1.15.0", "https://panel.example/downloads/sing-box-v1.15.0-linux-amd64", canary)
	c.call("POST", nodes+"/1/upgrade", fmt.Sprintf(`{"version":"1.14.2","sha256_amd64":%q}`, canary), 409)
	c.call("PUT", nodes+"/1", `{"desired_core_version":""}`, 200)
	expect(`{"core_version":"1.12.0","arch":"amd64"}`, "1.14.2", "https://panel.example/downloads/sing-box-v1.14.2-linux-amd64", amd)
	noOffer(`{"core_version":"1.14.2"}`)
}

func TestAdminRolloutAndInstall(t *testing.T) {
	const nodes = "/api/v1/admin/nodes"
	const fleet = nodes + "/upgrade-all"
	const single = nodes + "/1/upgrade"
	c, d, token := setup(t)
	c.call("POST", fleet, `{"version":"1"}`, 401)
	c.call("POST", single, `{"version":"1"}`, 401)
	login(c, token)
	c.call("POST", nodes, `{"code":"edge-b","name":"Germany"}`, 200)
	c.call("POST", nodes, `{"code":"edge-c","name":"Colombia","arch":"arm64","desired_core_version":"1.13.9"}`, 200)
	install := func(query string) string {
		t.Helper()
		return jsonObject(t, c.call("GET", nodes+"/1/install-cmd"+query, "", 200))["command"].(string)
	}
	if cmd := install(""); strings.Contains(cmd, "--with-realm") || strings.Contains(cmd, "--singbox-version") {
		t.Fatal("unexpected default install flags")
	}
	amd, arm := strings.Repeat("aa", 32), strings.Repeat("bb", 32)
	for _, path := range []string{fleet, single} {
		c.call("POST", path, `{"version":"1.14.3","sha256_arm64":"123"}`, 400)
		c.call("POST", path, fmt.Sprintf(`{"version":"1.14.3","sha256_amd64":%q}`, strings.Repeat("x", 64)), 400)
	}
	c.call("POST", fleet, `{"version":"  "}`, 400)
	c.call("POST", nodes+"/999/upgrade", fmt.Sprintf(`{"version":"1.14.3","sha256_arm64":%q}`, arm), 404)
	c.call("POST", single, `{"version":"1.14.4"}`, 400)
	j := jsonObject(t, c.call("POST", single, fmt.Sprintf(`{"version":"1.14.4","sha256_amd64":%q}`, amd), 200))
	if j["ok"] != true || j["desired_core_version"] != "1.14.4" {
		t.Fatal(j)
	}
	j = jsonObject(t, c.call("POST", single, `{"version":""}`, 200))
	if j["desired_core_version"] != "" {
		t.Fatal("override was not cleared")
	}
	c.call("PUT", nodes+"/1", `{"desired_core_version":"1.14.5"}`, 200)
	c.call("POST", fleet, fmt.Sprintf(`{"version":"1.14.3","sha256_amd64":%q}`, amd), 400)
	var retained, partial int
	if err := d.QueryRow("SELECT count(*) FROM nodes WHERE desired_core_version!=''").Scan(&retained); err != nil || retained != 2 {
		t.Fatal("incomplete rollout cleared overrides", err)
	}
	if err := d.QueryRow("SELECT count(*) FROM singbox_releases WHERE version='1.14.3'").Scan(&partial); err != nil || partial != 0 {
		t.Fatal("incomplete rollout left manifest", err)
	}
	payload := fmt.Sprintf(`{"version":"1.14.3","sha256_amd64":%q,"sha256_arm64":%q,"release_base":"https://cdn.example/downloads/"}`, amd, arm)
	// Force a write failure after clearing node overrides and check the entire rollout rolls back.
	if _, err := d.Exec(`CREATE TRIGGER reject_release BEFORE UPDATE ON system_settings WHEN NEW.key='singbox_target_version' BEGIN SELECT RAISE(ABORT, 'forced failure'); END`); err != nil {
		t.Fatal(err)
	}
	c.call("POST", fleet, payload, 500)
	var count int
	if err := d.QueryRow("SELECT count(*) FROM nodes WHERE desired_core_version!=''").Scan(&count); err != nil || count != 2 {
		t.Fatalf("canaries after aborted rollout: %d, %v", count, err)
	}
	settings := jsonObject(t, c.call("GET", "/api/v1/admin/settings", "", 200))
	if settings["singbox_target_version"] != "" || settings["singbox_sha256_amd64"] != "" || settings["singbox_sha256_arm64"] != "" || settings["singbox_release_base"] != "https://sub.example.com/downloads" {
		t.Fatal("failed requests modified fleet settings")
	}
	if _, err := d.Exec("DROP TRIGGER reject_release"); err != nil {
		t.Fatal(err)
	}
	j = jsonObject(t, c.call("POST", fleet, payload, 200))
	if j["ok"] != true || j["version"] != "1.14.3" {
		t.Fatal(j)
	}
	if err := d.QueryRow("SELECT count(*) FROM nodes WHERE desired_core_version!=''").Scan(&count); err != nil || count != 0 {
		t.Fatalf("remaining canaries: %d, %v", count, err)
	}
	settings = jsonObject(t, c.call("GET", "/api/v1/admin/settings", "", 200))
	if settings["singbox_target_version"] != "1.14.3" || settings["singbox_sha256_amd64"] != amd || settings["singbox_sha256_arm64"] != arm || settings["singbox_release_base"] != "https://cdn.example/downloads/" {
		t.Fatal("missing fleet settings")
	}
	for _, query := range []string{"?with_realm=1", "?with_realm=true", "?with_realm=false", ""} {
		cmd := install(query)
		if strings.Contains(cmd, "--with-realm") != (query == "?with_realm=1" || query == "?with_realm=true") || !strings.Contains(cmd, "--singbox-version '1.14.3'") {
			t.Fatalf("wrong installation flags for %q", query)
		}
	}
}

func TestInstallCommandOriginAndExecution(t *testing.T) {
	c, _, recovery := setup(t)
	login(c, recovery)
	const route = "/api/v1/admin/nodes/1/install-cmd"
	const token = "test'bearer"
	c.call("POST", "/api/v1/admin/nodes", `{"name":"node","code":"a'b","node_token":"test'bearer"}`, 200)
	command := func() string { return jsonObject(t, c.call("GET", route+"?with_realm=1", "", 200))["command"].(string) }
	t.Setenv("SINGPLANE_INSTALL_SCRIPT_URL", "")
	if !strings.Contains(command(), "https://sub.example.com/install-agent.sh") {
		t.Fatal("missing default subscription origin")
	}
	c.call("PUT", "/api/v1/admin/settings", `{"sub_domain":"dist.example"}`, 200)
	if !strings.Contains(command(), "https://dist.example/install-agent.sh") {
		t.Fatal("missing configured subscription origin")
	}
	for _, raw := range []string{"https://dist.example.evil.test/i", "https://dist.example@evil.test/i", "https://user@dist.example/i", "https://dist.example:8443/i", "http://dist.example/i", "/i"} {
		t.Setenv("SINGPLANE_INSTALL_SCRIPT_URL", raw)
		c.call("GET", route, "", 400)
	}
	const scriptURL = "https://dist.example/releases/i"
	t.Setenv("SINGPLANE_INSTALL_SCRIPT_URL", scriptURL)
	cmd := command()
	if !strings.Contains(cmd, scriptURL) || strings.Contains(cmd, "--node-token") || strings.Contains(cmd, "--token ") || strings.Contains(cmd, "| sh") {
		t.Fatal("unsafe installer command")
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("POSIX shell required to exercise generated installer")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("TMPDIR", dir)
	t.Setenv("RESULT", filepath.Join(dir, "result"))
	// The fake distributor can return bytes followed by a failed transfer or a redirect.
	curl := `#!/bin/sh
set -eu
while [ "$1" != -o ]; do shift; done
cat > "$2" <<'INSTALLER'
set -eu
printf '%s\n' "$SINGPLANE_NODE_TOKEN" "$@" > "$RESULT"
INSTALLER
printf '%s' "$HTTP_STATUS"
exit "$CURL_EXIT"
`
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(curl), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		status, exit string
		success      bool
	}{{"200", "18", false}, {"302", "0", false}, {"200", "0", true}} {
		t.Setenv("HTTP_STATUS", tc.status)
		t.Setenv("CURL_EXIT", tc.exit)
		out, err := exec.Command(shell, "-c", cmd).CombinedOutput()
		if (err == nil) != tc.success {
			t.Fatalf("installer result for %v: %v %s", tc, err, out)
		}
		data, err := os.ReadFile(os.Getenv("RESULT"))
		if tc.success {
			want := token + "\n--panel-url\nhttps://panel.example.com\n--node-code\na'b\n--with-realm\n"
			if err != nil || string(data) != want {
				t.Fatal("token or installer arguments lost", err)
			}
		} else if !os.IsNotExist(err) {
			t.Fatal("installer executed after failed download")
		}
		files, err := os.ReadDir(dir)
		want := 1
		if tc.success {
			want++
		}
		if err != nil || len(files) != want {
			t.Fatal("installer temporary file was retained", err)
		}
	}
}
