use reqwest::{header, redirect::Policy, Client, Url};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub struct ProbeConfig {
    #[serde(default = "default_probe_enabled")]
    pub enabled: bool,
    #[serde(default = "default_probe_interval_secs")]
    pub interval_secs: u64,
    #[serde(default = "default_probe_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_probe_enabled() -> bool {
    true
}
fn default_probe_interval_secs() -> u64 {
    21600
}
fn default_probe_timeout_secs() -> u64 {
    6
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProbeResult {
    pub service: String,
    pub status: String,
    pub region: String,
    pub latency_ms: i64,
    pub detail: String,
    pub checked_at: i64,
}

fn result(service: &str, status: &str, region: &str, latency_ms: i64, detail: &str) -> ProbeResult {
    ProbeResult {
        service: service.into(),
        status: status.into(),
        region: region.into(),
        latency_ms: latency_ms.max(0),
        detail: detail
            .chars()
            .filter(|c| !c.is_control())
            .take(120)
            .collect(),
        // The scheduler timestamps the whole batch from its injected clock.
        checked_at: 0,
    }
}

fn country(value: &str) -> String {
    let value = value.trim();
    if value.len() == 2 && value.bytes().all(|c| c.is_ascii_alphabetic()) {
        value.to_ascii_uppercase()
    } else {
        String::new()
    }
}

fn trace_region(trace: &str) -> String {
    trace
        .lines()
        .find_map(|l| l.strip_prefix("loc="))
        .map(country)
        .unwrap_or_default()
}

// Only read exact string-valued keys. The HTML may contain incomplete JSON
// because responses are intentionally limited to a bounded prefix.
fn json_country(body: &str, keys: &[&str]) -> String {
    for key in keys {
        let quoted = format!("\"{key}\"");
        for tail in body.split(quoted.as_str()).skip(1) {
            if let Some(value) = tail
                .trim_start()
                .strip_prefix(':')
                .and_then(|v| v.trim_start().strip_prefix('"'))
                .and_then(|v| v.split_once('"'))
                .map(|(v, _)| country(v))
            {
                if !value.is_empty() {
                    return value;
                }
            }
        }
    }
    String::new()
}

fn unsupported_region(region: &str) -> bool {
    matches!(
        region,
        "CN" | "HK" | "RU" | "BY" | "KP" | "IR" | "SY" | "CU"
    )
}

fn unexpected(status: u16) -> (&'static str, String) {
    if status == 0 {
        ("error", "Request failed or timed out".into())
    } else {
        ("error", format!("Unexpected HTTP {status}"))
    }
}

pub fn classify_openai(trace_body: &str, api_status: u16, latency_ms: i64) -> ProbeResult {
    let region = trace_region(trace_body);
    let (status, detail) = if api_status == 403
        || api_status == 451
        || unsupported_region(&region)
        || trace_body.contains("unsupported_country")
    {
        ("blocked", "Region or request blocked".into())
    } else {
        match api_status {
            200 | 401 => ("ok", "API reachable".into()),
            429 => ("restricted", "Rate limited".into()),
            other => unexpected(other),
        }
    };
    result("openai", status, &region, latency_ms, &detail)
}

pub fn classify_claude(
    status: u16,
    trace_body: &str,
    location: &str,
    latency_ms: i64,
) -> ProbeResult {
    let region = trace_region(trace_body);
    let path = location.to_ascii_lowercase();
    let (status, detail) = if matches!(status, 403 | 451) || unsupported_region(&region) {
        ("blocked", "Region or request blocked".into())
    } else if (300..400).contains(&status)
        && (path.contains("unavailable") || path.contains("unsupported"))
    {
        ("restricted", "Unavailable in this region".into())
    } else {
        match status {
            200 => ("ok", "Claude reachable".into()),
            301..=308
                if path == "/login"
                    || path.starts_with("/login?")
                    || path.starts_with("https://claude.ai/login") =>
            {
                ("ok", "Login reachable".into())
            }
            429 => ("restricted", "Rate limited".into()),
            other => unexpected(other),
        }
    };
    result("claude", status, &region, latency_ms, &detail)
}

pub fn classify_gemini(status: u16, location: &str, body: &str, latency_ms: i64) -> ProbeResult {
    let page = body.to_ascii_lowercase();
    let redirect = location.to_ascii_lowercase();
    let (status, detail) = if matches!(status, 403 | 451) {
        ("blocked", "Request blocked".into())
    } else if status == 429
        || ((300..400).contains(&status)
            && (redirect.contains("unavailable") || redirect.contains("/faq")))
        || (status == 200
            && (page.contains("not available in your") || page.contains("unavailable in your")))
    {
        ("restricted", "Access limited".into())
    } else if status == 200 && page.contains("gemini") {
        ("ok", "Gemini page available".into())
    } else {
        unexpected(status)
    };
    result("gemini", status, "", latency_ms, &detail)
}

fn netflix_url_region(url: &Url) -> String {
    if url.host_str() != Some("www.netflix.com") {
        return String::new();
    }
    let mut path = url.path().trim_start_matches('/').split('/');
    let locale = path.next().unwrap_or_default();
    if path.next() != Some("title") {
        return String::new();
    }
    country(locale.split('-').next().unwrap_or_default())
}

fn netflix_region(evidence: &str) -> String {
    let simple = country(evidence);
    if !simple.is_empty() {
        return simple;
    }
    for line in evidence.lines() {
        if let Some((key, value)) = line.split_once(':') {
            if key.eq_ignore_ascii_case("x-netflix-country") {
                return country(value);
            }
            if key.eq_ignore_ascii_case("x-originating-url") {
                if let Ok(url) = Url::parse(value.trim()) {
                    return netflix_url_region(&url);
                }
            }
        }
    }
    json_country(evidence, &["geoCountry", "countryCode"])
}

pub fn classify_netflix(
    non_orig_status: u16,
    orig_status: u16,
    body_or_header: &str,
    latency_ms: i64,
) -> ProbeResult {
    let region = netflix_region(body_or_header);
    let (status, detail) = match (non_orig_status, orig_status) {
        (200, _) => ("ok", "Full Unlock"),
        (404, 200) => ("restricted", "Originals Only"),
        (403, _) | (_, 403) => ("blocked", "Request blocked"),
        _ => ("error", "Title checks inconclusive"),
    };
    result("netflix", status, &region, latency_ms, detail)
}

pub fn classify_youtube(status: u16, body: &str, latency_ms: i64) -> ProbeResult {
    let region = json_country(body, &["countryCode", "INNERTUBE_CONTEXT_GL"]);
    let page = body.to_ascii_lowercase();
    let (status, detail) = match status {
        403 | 429 | 451 => ("blocked", "Request blocked".into()),
        200 if page.contains("premium is not available")
            || page.contains("premium is unavailable") =>
        {
            ("restricted", "Premium unavailable".into())
        }
        200 if page.contains("youtube premium")
            || page.contains("premiumrenderer")
            || !region.is_empty() =>
        {
            ("ok", "Premium page available".into())
        }
        other => unexpected(other),
    };
    result("youtube", status, &region, latency_ms, &detail)
}

pub fn classify_google(status: u16, location: &str, latency_ms: i64) -> ProbeResult {
    let (status, detail) = match status {
        429 => ("restricted", "reCAPTCHA / rate limit".into()),
        300..=399 if location.to_ascii_lowercase().contains("/sorry/") => {
            ("restricted", "reCAPTCHA challenge".into())
        }
        204 | 200 => ("ok", "Google reachable".into()),
        other => unexpected(other),
    };
    result("google", status, "", latency_ms, &detail)
}

#[derive(Default)]
struct Reply {
    status: u16,
    location: String,
    text: String,
    region: String,
}

async fn get(client: &Client, url: &str, limit: usize) -> Reply {
    let mut req = client
        .get(url)
        .header(header::ACCEPT_LANGUAGE, "en-US,en;q=0.8");
    if url.contains("youtube.com") {
        req = req.header(header::COOKIE, "SOCS=CAI");
    }
    let Ok(mut response) = req.send().await else {
        return Reply::default();
    };
    let status = response.status().as_u16();
    let get_header = |key: &str| {
        response
            .headers()
            .get(key)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    };
    let location = get_header("location");
    let mut region = country(&get_header("x-netflix-country"));
    if region.is_empty() {
        if let Ok(originating_url) = Url::parse(&get_header("x-originating-url")) {
            region = netflix_url_region(&originating_url);
        }
    }
    let mut bytes = Vec::new();
    while bytes.len() < limit {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                bytes.extend_from_slice(&chunk[..chunk.len().min(limit - bytes.len())])
            }
            Ok(None) => break,
            Err(_) => return Reply::default(),
        }
    }
    Reply {
        status,
        location,
        text: String::from_utf8_lossy(&bytes).into_owned(),
        region,
    }
}

// A title page can redirect to its localized URL. Never follow redirects to
// login pages or other origins and mistake their HTTP 200 for a title match.
async fn netflix_title(client: &Client, title: &str, timeout: Duration) -> Reply {
    let fetch = async {
        let mut url = Url::parse(&format!("https://www.netflix.com/title/{title}"))
            .expect("fixed Netflix URL");
        for _ in 0..3 {
            let mut reply = get(client, url.as_str(), 32 * 1024).await;
            if !(300..400).contains(&reply.status) {
                if reply.region.is_empty() {
                    reply.region = netflix_url_region(&url);
                }
                return reply;
            }
            let Ok(next) = url.join(&reply.location) else {
                return reply;
            };
            if next.origin() != url.origin()
                || !next
                    .path()
                    .trim_end_matches('/')
                    .ends_with(&format!("/title/{title}"))
                || next == url
            {
                return reply;
            }
            url = next;
        }
        Reply::default()
    };
    tokio::time::timeout(timeout, fetch)
        .await
        .unwrap_or_default()
}

pub struct ProbeScheduler {
    pub last_run_at: i64,
    pub last_handled_request: i64,
    pub cached: Vec<ProbeResult>,
    pub dirty: bool,
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub enabled: bool,
}

impl Default for ProbeScheduler {
    fn default() -> Self {
        Self::new(true, 21600, 6)
    }
}

impl ProbeScheduler {
    pub fn new(enabled: bool, interval_secs: u64, timeout_secs: u64) -> Self {
        Self {
            enabled,
            interval_secs,
            timeout_secs: timeout_secs.clamp(2, 15),
            last_run_at: 0,
            last_handled_request: 0,
            cached: Vec::new(),
            dirty: false,
        }
    }

    pub fn apply_config(&mut self, cfg: &ProbeConfig) {
        self.enabled = cfg.enabled;
        self.interval_secs = cfg.interval_secs.clamp(300, 86400);
        self.timeout_secs = cfg.timeout_secs.clamp(2, 15);
    }

    pub fn should_run(&self, now: i64, requested_at: i64) -> bool {
        let elapsed = u64::try_from(now.saturating_sub(self.last_run_at)).ok();
        self.enabled
            && ((requested_at > 0 && requested_at > self.last_handled_request)
                || self.last_run_at == 0
                || elapsed.is_some_and(|seconds| seconds >= self.interval_secs))
    }

    pub async fn run_all(&mut self, now: i64, requested_at: i64) -> Vec<ProbeResult> {
        if !self.should_run(now, requested_at) {
            return self.cached.clone();
        }
        let timeout = Duration::from_secs(self.timeout_secs.clamp(2, 15));
        let _ = rustls_provider_rustcrypto_pq::provider().install_default();
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(timeout)
            .user_agent(env!("CARGO_PKG_NAME"))
            .build();
        let started = Instant::now();
        let latency = || started.elapsed().as_millis() as i64;
        let mut results = match client {
            Ok(client) => {
                let (openai, claude, gemini, netflix, youtube, google) = tokio::join!(
                    async {
                        let (trace, api) = tokio::join!(
                            get(&client, "https://api.openai.com/cdn-cgi/trace", 4096),
                            get(&client, "https://api.openai.com/v1/models", 4096)
                        );
                        classify_openai(
                            &format!("{}\n{}", trace.text, api.text),
                            api.status,
                            latency(),
                        )
                    },
                    async {
                        let (trace, login) = tokio::join!(
                            get(&client, "https://claude.ai/cdn-cgi/trace", 4096),
                            get(&client, "https://claude.ai/login", 0)
                        );
                        classify_claude(login.status, &trace.text, &login.location, latency())
                    },
                    async {
                        let reply =
                            get(&client, "https://gemini.google.com/app?hl=en", 128 * 1024).await;
                        classify_gemini(reply.status, &reply.location, &reply.text, latency())
                    },
                    async {
                        let (licensed, original) = tokio::join!(
                            netflix_title(&client, "70143836", timeout),
                            netflix_title(&client, "80100172", timeout)
                        );
                        let evidence = if licensed.region.is_empty() {
                            &licensed.text
                        } else {
                            &licensed.region
                        };
                        let mut result =
                            classify_netflix(licensed.status, original.status, evidence, latency());
                        if result.region.is_empty() {
                            result.region = if original.region.is_empty() {
                                netflix_region(&original.text)
                            } else {
                                original.region
                            };
                        }
                        result
                    },
                    async {
                        let reply =
                            get(&client, "https://www.youtube.com/premium?hl=en", 512 * 1024).await;
                        classify_youtube(reply.status, &reply.text, latency())
                    },
                    async {
                        let reply = get(&client, "https://www.google.com/generate_204", 0).await;
                        classify_google(reply.status, &reply.location, latency())
                    },
                );
                vec![openai, claude, gemini, netflix, youtube, google]
            }
            Err(_) => ["openai", "claude", "gemini", "netflix", "youtube", "google"]
                .iter()
                .map(|service| result(service, "error", "", 0, "HTTP client unavailable"))
                .collect(),
        };
        // A node clock may lag the panel. Every result for a requested batch
        // must acknowledge at least that request's timestamp in the matrix.
        for probe in &mut results {
            probe.checked_at = now.max(requested_at).max(self.last_handled_request);
        }
        self.last_run_at = now;
        self.last_handled_request = self.last_handled_request.max(requested_at);
        self.dirty = true;
        self.cached = results;
        self.cached.clone()
    }

    pub fn take_pending(&mut self) -> Vec<ProbeResult> {
        if std::mem::take(&mut self.dirty) {
            self.cached.clone()
        } else {
            Vec::new()
        }
    }

    pub fn restore_pending(&mut self, results: Vec<ProbeResult>) {
        if !results.is_empty() && (self.cached.is_empty() || self.cached == results) {
            self.cached = results;
            self.dirty = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(p: ProbeResult, expected: (&str, &str, &str)) {
        assert_eq!(
            (p.service.as_str(), p.status.as_str(), p.region.as_str()),
            expected,
            "{p:?}"
        );
        assert_eq!(p.latency_ms, 31);
        assert!(p.detail.chars().count() <= 120);
        assert!(!p.detail.chars().any(char::is_control));
    }

    #[test]
    fn openai() {
        for (body, http, status, region) in [
            ("fl=23\r\nloc=jp\r\nip=private", 401, "ok", "JP"),
            ("loc=SG", 200, "ok", "SG"),
            ("loc=HK", 401, "blocked", "HK"),
            ("loc=USA", 403, "blocked", ""),
            (
                "loc=US\n{\"code\":\"unsupported_country_region_territory\"}",
                400,
                "blocked",
                "US",
            ),
            ("loc=US", 429, "restricted", "US"),
            ("coloc=HK", 500, "error", ""),
            ("", 0, "error", ""),
        ] {
            check(classify_openai(body, http, 31), ("openai", status, region));
        }
    }

    #[test]
    fn claude() {
        for (http, body, location, status, region) in [
            (200, "loc=sg", "", "ok", "SG"),
            (403, "loc=JP", "", "blocked", "JP"),
            (200, "loc=IR", "", "blocked", "IR"),
            (302, "loc=US", "/unavailable", "restricted", "US"),
            (303, "", "/login?next=chat", "ok", ""),
            (302, "", "https://example.org/", "error", ""),
            (0, "loc=USA", "", "error", ""),
        ] {
            check(
                classify_claude(http, body, location, 31),
                ("claude", status, region),
            );
        }
    }

    #[test]
    fn gemini() {
        for (http, location, body, status) in [
            (200, "", "<title>Gemini</title>", "ok"),
            (302, "/faq?hl=en", "", "restricted"),
            (307, "/unavailable", "", "restricted"),
            (
                200,
                "",
                "Gemini is not available in your country",
                "restricted",
            ),
            (403, "", "", "blocked"),
            (502, "", "Gemini", "error"),
            (200, "", "consent required", "error"),
        ] {
            check(
                classify_gemini(http, location, body, 31),
                ("gemini", status, ""),
            );
        }
    }

    #[test]
    fn netflix() {
        for (licensed, original, evidence, status, region) in [
            (200, 200, "jp", "ok", "JP"),
            (200, 200, "X-Netflix-Country: sg", "ok", "SG"),
            (
                200,
                200,
                "X-Originating-URL: https://www.netflix.com/jp-en/title/1",
                "ok",
                "JP",
            ),
            (404, 200, r#"{"geoCountry": "US"}"#, "restricted", "US"),
            (403, 200, "USA", "blocked", ""),
            (404, 403, "", "blocked", ""),
            (404, 404, "", "error", ""),
            (0, 200, "", "error", ""),
        ] {
            check(
                classify_netflix(licensed, original, evidence, 31),
                ("netflix", status, region),
            );
        }
    }

    #[test]
    fn youtube() {
        for (http, body, status, region) in [
            (200, r#"YouTube Premium {"countryCode": "sg"}"#, "ok", "SG"),
            (
                200,
                r#"YouTube Premium is not available {"INNERTUBE_CONTEXT_GL":"JP"}"#,
                "restricted",
                "JP",
            ),
            (403, "YouTube Premium", "blocked", ""),
            (429, "", "blocked", ""),
            (200, "consent required", "error", ""),
            (0, "", "error", ""),
        ] {
            check(
                classify_youtube(http, body, 31),
                ("youtube", status, region),
            );
        }
    }

    #[test]
    fn google() {
        for (http, location, status) in [
            (204, "", "ok"),
            (200, "", "ok"),
            (302, "https://www.google.com/sorry/index", "restricted"),
            (429, "", "restricted"),
            (301, "/login", "error"),
            (503, "", "error"),
            (0, "", "error"),
        ] {
            check(classify_google(http, location, 31), ("google", status, ""));
        }
    }

    #[test]
    fn schedule() {
        let mut scheduler = ProbeScheduler::new(true, 60, 1);
        assert!(scheduler.should_run(10, 0));
        assert_eq!(scheduler.timeout_secs, 2);
        assert_eq!(ProbeScheduler::new(true, 60, 60).timeout_secs, 15);
        assert_eq!(ProbeScheduler::default().timeout_secs, 6);
        scheduler.last_run_at = 100;
        scheduler.last_handled_request = 99;
        assert!(!scheduler.should_run(159, 99));
        assert!(scheduler.should_run(160, 0));
        assert!(!scheduler.should_run(1, 0));
        assert!(scheduler.should_run(1, 100));
        scheduler.interval_secs = u64::MAX;
        assert!(!scheduler.should_run(i64::MAX, 0));
        scheduler.enabled = false;
        assert!(!scheduler.should_run(999, 101));
    }

    #[tokio::test]
    async fn disabled_or_current_batch_skips_network() {
        let mut s = ProbeScheduler::new(false, 300, 6);
        assert!(s.run_all(100, 200).await.is_empty());
        assert_eq!(
            (s.last_run_at, s.last_handled_request, s.dirty),
            (0, 0, false)
        );
        s.enabled = true;
        s.last_run_at = 100;
        s.cached = vec![classify_google(204, "", 31)];
        assert_eq!(s.run_all(150, 0).await, s.cached);
        assert!(s.take_pending().is_empty());
    }

    #[test]
    fn retry_pending_without_replacing_newer_results() {
        let mut s = ProbeScheduler::default();
        let first = vec![classify_google(204, "", 31)];
        assert!(s.take_pending().is_empty());
        s.restore_pending(first.clone());
        assert_eq!(s.take_pending(), first);
        assert!(s.take_pending().is_empty());
        s.restore_pending(first.clone());
        assert_eq!(s.take_pending(), first);
        let second = vec![classify_google(429, "", 31)];
        s.cached = second.clone();
        s.dirty = true;
        s.restore_pending(first);
        s.restore_pending(Vec::new());
        assert_eq!(s.take_pending(), second);
        assert_eq!(s.cached, second);
    }

    #[test]
    fn sanitized_wire_contract() {
        let p = result(
            "google",
            "error",
            "",
            -4,
            &format!("a\n\r\t{}", "界".repeat(150)),
        );
        assert_eq!(p.latency_ms, 0);
        assert_eq!(p.detail, format!("a{}", "界".repeat(119)));
        let json = serde_json::to_value(&p).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 6);
        assert_eq!(serde_json::from_value::<ProbeResult>(json).unwrap(), p);
    }
}
