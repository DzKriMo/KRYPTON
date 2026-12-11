//! Passive checks (ADR 0018). They only read an exchange that was already
//! sent and never send anything themselves. Each says what it saw and
//! claims no more confidence than the exchange shows.

use std::collections::HashMap;
use std::sync::LazyLock;

use krypton_codec::transform::{self, Direction, Step, Transform};
use krypton_domain::{Confidence, Evidence, ExchangeId, Severity, Sighting};
use regex::Regex;
use time::OffsetDateTime;
use url::Url;

use crate::sitemap::{ExchangeView, dechunk, header_values, path_template, split_message};

/// Response bodies are read this far.
const MAX_BODY: usize = 1024 * 1024;

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("a valid built-in pattern")
}

/// Cookie names that usually hold a session.
static SESSION_COOKIE: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?i)sess|sid|token|auth|jwt|login|remember"));

static ERRORS: LazyLock<Vec<(&'static str, Severity, Regex)>> = LazyLock::new(|| {
    vec![
        (
            "SQL error",
            Severity::Medium,
            regex(
                r"(?i)you have an error in your sql syntax|ORA-\d{5}|SQLSTATE\[|pg_query\(\)|unterminated quoted string|SQLite3?::|SQLITE_ERROR|sqlite3\.OperationalError|SQLiteException|System\.Data\.SqlClient|Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character string|quoted string not properly terminated|syntax error at or near|Warning: mysqli?_|PG::SyntaxError|sequelize/lib/dialects/|java\.sql\.SQLException|org\.hibernate\.exception|psycopg2\.errors|PDOException",
            ),
        ),
        (
            "Python traceback",
            Severity::Low,
            regex(r"Traceback \(most recent call last\)"),
        ),
        (
            "Java stack trace",
            Severity::Low,
            regex(r"(?m)^\s*at (?:java|javax|org\.springframework|org\.apache)\.[\w.$]+\("),
        ),
        (
            ".NET exception",
            Severity::Low,
            regex(r"System\.[A-Za-z.]+Exception|Server Error in '/' Application"),
        ),
        (
            "PHP error",
            Severity::Low,
            regex(
                r"(?i)<b>(?:fatal error|warning|parse error|notice)</b>:.{0,200} on line <b>\d+</b>|PHP (?:Fatal|Parse) error",
            ),
        ),
        (
            "Ruby on Rails error",
            Severity::Low,
            regex(r"ActiveRecord::\w+|ActionController::RoutingError"),
        ),
        (
            "Node.js stack trace",
            Severity::Low,
            regex(r"(?m)^\s*at [\w.<>]+ \((?:/|[A-Z]:\\)[^)]+\.js:\d+:\d+\)"),
        ),
    ]
});

static SECRETS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        ("AWS access key", regex(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
        (
            "private key",
            regex(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        ),
        ("Google API key", regex(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
        (
            "GitHub token",
            regex(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
        ),
        ("Slack token", regex(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}")),
        ("Stripe secret key", regex(r"\bsk_live_[0-9A-Za-z]{24,}\b")),
    ]
});

static PRIVATE_IP: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b",
    )
});

static VERSION: LazyLock<Regex> = LazyLock::new(|| regex(r"\d+\.\d+"));

static SENSITIVE_PARAM: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?i)^(?:password|passwd|pwd|pass|secret|token|api_?key|apikey|access_token|auth|session|sessionid|jsessionid|phpsessid)$",
    )
});

static MIXED: LazyLock<Regex> = LazyLock::new(|| {
    regex(r#"(?i)<(?:script|iframe|link|img)\b[^>]*\b(?:src|href)\s*=\s*["']http://"#)
});

static LISTING: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?i)<title>\s*(?:Index of /|Directory listing for /)"));

/// The SQL error message in a text, if there is one. Shared with the
/// active SQL injection check.
pub(crate) fn sql_error(text: &str) -> Option<String> {
    ERRORS
        .iter()
        .find(|(name, _, _)| *name == "SQL error")
        .and_then(|(_, _, re)| re.find(text))
        .map(|m| m.as_str().to_string())
}

/// A response's body as text, decoded. Shared with the active checks.
pub(crate) fn response_text(response: &[u8]) -> String {
    let (headers, body) = split_message(response);
    body_text(headers, body)
}

/// The parts of an exchange the checks read.
struct Context<'a> {
    exchange: ExchangeId,
    url: Url,
    host: String,
    /// `METHOD /path/{n}`.
    location: String,
    request_headers: &'a [u8],
    response_headers: &'a [u8],
    status: u16,
    body: String,
    media: String,
}

impl Context<'_> {
    fn https(&self) -> bool {
        self.url.scheme() == "https"
    }

    fn html(&self) -> bool {
        self.media.contains("html")
    }

    fn response_header(&self, name: &str) -> Option<String> {
        header_values(self.response_headers, name).next()
    }

    fn request_header(&self, name: &str) -> Option<String> {
        header_values(self.request_headers, name).next()
    }

    fn evidence(&self, part: &str, snippet: &str) -> Vec<Evidence> {
        let snippet: String = snippet.chars().take(300).collect();
        vec![Evidence {
            exchange: Some(self.exchange),
            part: part.to_string(),
            snippet,
        }]
    }
}

/// What a check reports, before it is tied to an exchange.
struct Report {
    check: &'static str,
    title: String,
    severity: Severity,
    confidence: Confidence,
    /// Applies to the whole host rather than this endpoint.
    host_wide: bool,
    detail: String,
    description: String,
    remediation: &'static str,
    evidence: Vec<Evidence>,
}

impl Report {
    fn into_sighting(self, ctx: &Context<'_>) -> Sighting {
        let reproduction = vec![
            format!(
                "Open exchange {} (`krypton inspect {} --part {}`).",
                ctx.exchange,
                ctx.exchange,
                self.evidence
                    .first()
                    .map_or("response", |e| e.part.as_str())
            ),
            "Look for the evidence shown with this finding.".to_string(),
        ];
        Sighting {
            check: self.check.to_string(),
            title: self.title,
            severity: self.severity,
            confidence: self.confidence,
            host: ctx.host.clone(),
            location: if self.host_wide {
                "*".to_string()
            } else {
                ctx.location.clone()
            },
            detail: self.detail,
            description: self.description,
            remediation: self.remediation.to_string(),
            reproduction,
            evidence: self.evidence,
        }
    }
}

fn body_text(headers: &[u8], body: &[u8]) -> String {
    let body = if header_values(headers, "transfer-encoding")
        .any(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        dechunk(body)
    } else {
        body.to_vec()
    };
    let encoding = header_values(headers, "content-encoding")
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let transform = match encoding.as_str() {
        "gzip" | "x-gzip" => Some(Transform::Gzip),
        "deflate" => Some(Transform::Deflate),
        _ => None,
    };
    let body = match transform {
        Some(transform) => transform::apply(
            &body,
            Step {
                transform,
                direction: Direction::Decode,
            },
            &mut Vec::new(),
        )
        .unwrap_or(body),
        None => body,
    };
    String::from_utf8_lossy(&body[..body.len().min(MAX_BODY)]).into_owned()
}

/// Runs every passive check over one exchange.
pub(crate) fn check(view: &ExchangeView<'_>) -> Vec<Sighting> {
    let Some(response) = view.response else {
        return Vec::new();
    };
    let Ok(url) = Url::parse(view.url) else {
        return Vec::new();
    };
    let Some(host) = url.host_str().map(str::to_ascii_lowercase) else {
        return Vec::new();
    };
    let (request_headers, _) = split_message(view.request);
    let (response_headers, body) = split_message(response);
    let ctx = Context {
        exchange: view.exchange,
        location: format!(
            "{} {}",
            view.method.to_ascii_uppercase(),
            path_template(url.path())
        ),
        host,
        url,
        request_headers,
        response_headers,
        status: view.status.unwrap_or(0),
        body: body_text(response_headers, body),
        media: header_values(response_headers, "content-type")
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase(),
    };
    let mut reports = Vec::new();
    headers(&ctx, &mut reports);
    cookies(&ctx, &mut reports);
    cors(&ctx, &mut reports);
    leaks(&ctx, &mut reports);
    tokens(&ctx, &mut reports);
    urls(&ctx, &mut reports);
    exposed_files(&ctx, &mut reports);
    graphql(&ctx, &mut reports);
    oauth(&ctx, &mut reports);
    reports.into_iter().map(|r| r.into_sighting(&ctx)).collect()
}

fn headers(ctx: &Context<'_>, out: &mut Vec<Report>) {
    let ok = (200..400).contains(&ctx.status);
    if ctx.https() && ok && ctx.response_header("strict-transport-security").is_none() {
        out.push(Report {
            check: "missing-hsts",
            title: "Strict-Transport-Security not set".into(),
            severity: Severity::Low,
            confidence: Confidence::Firm,
            host_wide: true,
            detail: String::new(),
            description: "The HTTPS response has no Strict-Transport-Security header, so a \
                browser that is sent to the plain HTTP address first can be intercepted."
                .into(),
            remediation: "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` \
                on every HTTPS response.",
            evidence: ctx.evidence("response", &format!("HTTP {} without HSTS", ctx.status)),
        });
    }
    if !(200..300).contains(&ctx.status) || !ctx.html() {
        return;
    }
    let csp = ctx.response_header("content-security-policy");
    let framing = ctx.response_header("x-frame-options").is_some()
        || csp
            .as_deref()
            .is_some_and(|c| c.to_ascii_lowercase().contains("frame-ancestors"));
    if !framing {
        out.push(Report {
            check: "clickjacking",
            title: "Page can be framed by other sites".into(),
            severity: Severity::Low,
            confidence: Confidence::Tentative,
            host_wide: true,
            detail: String::new(),
            description: "The HTML response sets neither X-Frame-Options nor a CSP \
                frame-ancestors directive, so another site can load it in a frame. This \
                matters for pages with actions a user can be tricked into clicking."
                .into(),
            remediation: "Send `Content-Security-Policy: frame-ancestors 'self'` (or \
                `X-Frame-Options: DENY`) on pages that should not be framed.",
            evidence: ctx.evidence("response", "no X-Frame-Options or frame-ancestors"),
        });
    }
    if csp.is_none() {
        out.push(Report {
            check: "missing-csp",
            title: "Content-Security-Policy not set".into(),
            severity: Severity::Info,
            confidence: Confidence::Firm,
            host_wide: true,
            detail: String::new(),
            description: "HTML responses have no Content-Security-Policy, which would limit \
                the damage of any cross-site scripting flaw."
                .into(),
            remediation: "Add a Content-Security-Policy that allows only the sources the \
                page needs.",
            evidence: ctx.evidence("response", "no Content-Security-Policy"),
        });
    }
    if ctx
        .response_header("x-content-type-options")
        .is_none_or(|v| !v.eq_ignore_ascii_case("nosniff"))
    {
        out.push(Report {
            check: "missing-content-type-options",
            title: "X-Content-Type-Options: nosniff not set".into(),
            severity: Severity::Info,
            confidence: Confidence::Firm,
            host_wide: true,
            detail: String::new(),
            description: "Without `nosniff`, browsers may guess a response's type and run \
                content as script or HTML that the server did not mean as such."
                .into(),
            remediation: "Send `X-Content-Type-Options: nosniff` on every response.",
            evidence: ctx.evidence("response", "no X-Content-Type-Options"),
        });
    }
}

fn cookies(ctx: &Context<'_>, out: &mut Vec<Report>) {
    for cookie in header_values(ctx.response_headers, "set-cookie") {
        let mut parts = cookie.split(';');
        let Some((name, value)) = parts.next().and_then(|p| p.split_once('=')) else {
            continue;
        };
        let name = name.trim().to_string();
        if value.trim().is_empty() {
            continue;
        }
        let attributes: Vec<String> = parts.map(|a| a.trim().to_ascii_lowercase()).collect();
        let has = |a: &str| {
            attributes
                .iter()
                .any(|x| x == a || x.starts_with(&format!("{a}=")))
        };
        let session = SESSION_COOKIE.is_match(&name);
        let snippet = format!("Set-Cookie: {name}=...; {}", attributes.join("; "));
        if ctx.https() && !has("secure") {
            out.push(Report {
                check: "cookie-without-secure",
                title: format!("Cookie `{name}` without Secure"),
                severity: if session {
                    Severity::Medium
                } else {
                    Severity::Low
                },
                confidence: Confidence::Firm,
                host_wide: true,
                detail: name.clone(),
                description: format!(
                    "The cookie `{name}` is set over HTTPS without the Secure flag, so the \
                     browser will also send it over plain HTTP."
                ),
                remediation: "Add the Secure attribute to cookies set over HTTPS.",
                evidence: ctx.evidence("response", &snippet),
            });
        }
        if session && !has("httponly") {
            out.push(Report {
                check: "cookie-without-httponly",
                title: format!("Session cookie `{name}` without HttpOnly"),
                severity: Severity::Low,
                confidence: Confidence::Tentative,
                host_wide: true,
                detail: name.clone(),
                description: format!(
                    "The cookie `{name}` looks like a session cookie and can be read by \
                     scripts, so a cross-site scripting flaw could steal it."
                ),
                remediation: "Add HttpOnly to cookies that scripts do not need to read.",
                evidence: ctx.evidence("response", &snippet),
            });
        }
        if session && !has("samesite") {
            out.push(Report {
                check: "cookie-without-samesite",
                title: format!("Session cookie `{name}` without SameSite"),
                severity: Severity::Info,
                confidence: Confidence::Firm,
                host_wide: true,
                detail: name,
                description: "The cookie has no SameSite attribute and relies on the \
                    browser's default for cross-site requests."
                    .into(),
                remediation: "Set `SameSite=Lax` or `SameSite=Strict` explicitly.",
                evidence: ctx.evidence("response", &snippet),
            });
        }
    }
}

fn cors(ctx: &Context<'_>, out: &mut Vec<Report>) {
    let Some(allowed) = ctx.response_header("access-control-allow-origin") else {
        return;
    };
    let credentials = ctx
        .response_header("access-control-allow-credentials")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if !credentials {
        return;
    }
    let own = ctx.url.origin().ascii_serialization();
    let origin = ctx.request_header("origin");
    let snippet = format!(
        "Origin: {}\nAccess-Control-Allow-Origin: {allowed}\nAccess-Control-Allow-Credentials: true",
        origin.as_deref().unwrap_or("(none)")
    );
    let (check, title, description) = if allowed == "null" {
        (
            "cors-null-origin",
            "CORS allows the `null` origin with credentials",
            "The server lets pages with a `null` origin, such as sandboxed iframes, read \
             responses with the user's cookies.",
        )
    } else if origin.as_deref() == Some(allowed.as_str()) && allowed != own {
        (
            "cors-reflected-origin",
            "CORS trusts another origin with credentials",
            "The server echoed the request's Origin into Access-Control-Allow-Origin with \
             credentials allowed. If it echoes any origin, any site can read this response \
             as the logged-in user. Send the request with a made-up Origin to confirm.",
        )
    } else {
        return;
    };
    out.push(Report {
        check,
        title: title.into(),
        severity: Severity::Medium,
        confidence: Confidence::Tentative,
        host_wide: false,
        detail: allowed,
        description: description.into(),
        remediation: "Allow only a fixed list of trusted origins, and never `null`, when \
            credentials are allowed.",
        evidence: ctx.evidence("response", &snippet),
    });
}

fn leaks(ctx: &Context<'_>, out: &mut Vec<Report>) {
    for (name, severity, pattern) in ERRORS.iter() {
        if let Some(m) = pattern.find(&ctx.body) {
            out.push(Report {
                check: "error-message",
                title: format!("{name} in response"),
                severity: *severity,
                confidence: Confidence::Firm,
                host_wide: false,
                detail: (*name).to_string(),
                description: format!(
                    "The response contains a {name}, which reveals how the application \
                     works inside and often points at an input that breaks it."
                ),
                remediation: "Show users a generic error page and log the details on the \
                    server.",
                evidence: ctx.evidence("response", m.as_str()),
            });
        }
    }
    for (name, pattern) in SECRETS.iter() {
        if let Some(m) = pattern.find(&ctx.body) {
            out.push(Report {
                check: "secret-in-response",
                title: format!("{name} in response"),
                severity: Severity::High,
                confidence: Confidence::Firm,
                host_wide: false,
                detail: (*name).to_string(),
                description: format!(
                    "The response contains what looks like a {name}. Check whether it is \
                     live and what it grants."
                ),
                remediation: "Remove the secret from the response and revoke it.",
                evidence: ctx.evidence("response", m.as_str()),
            });
        }
    }
    if let Some(m) = PRIVATE_IP.find(&ctx.body) {
        out.push(Report {
            check: "private-ip-disclosure",
            title: "Internal IP address in response".into(),
            severity: Severity::Info,
            confidence: Confidence::Tentative,
            host_wide: true,
            detail: String::new(),
            description: "The response contains a private network address, which tells an \
                attacker about the internal network."
                .into(),
            remediation: "Keep internal addresses out of responses.",
            evidence: ctx.evidence("response", m.as_str()),
        });
    }
    for header in [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
    ] {
        if let Some(value) = ctx.response_header(header)
            && VERSION.is_match(&value)
        {
            out.push(Report {
                check: "version-disclosure",
                title: format!("Software version in {header} header"),
                severity: Severity::Info,
                confidence: Confidence::Firm,
                host_wide: true,
                detail: header.to_string(),
                description: format!(
                    "The `{header}` header names a software version ({value}), which helps \
                     match the server against known vulnerabilities."
                ),
                remediation: "Remove version numbers from response headers.",
                evidence: ctx.evidence("response", &format!("{header}: {value}")),
            });
        }
    }
    if ctx.html() && LISTING.is_match(&ctx.body) {
        out.push(Report {
            check: "directory-listing",
            title: "Directory listing".into(),
            severity: Severity::Low,
            confidence: Confidence::Firm,
            host_wide: false,
            detail: String::new(),
            description: "The server lists a directory's files, which can expose files \
                that were not meant to be found."
                .into(),
            remediation: "Turn off directory listings.",
            evidence: ctx.evidence("response", "Index of /"),
        });
    }
}

/// Secrets people leave in HMAC-signed tokens: framework defaults, the
/// ones from tutorials and documentation, and common words.
const WEAK_SECRETS: &[&str] = &[
    "secret",
    "Secret",
    "SECRET",
    "secretkey",
    "secret_key",
    "secret-key",
    "SECRET_KEY",
    "mysecret",
    "my_secret",
    "mysecretkey",
    "supersecret",
    "topsecret",
    "s3cr3t",
    "jwt",
    "jwtsecret",
    "jwt_secret",
    "jwt-secret",
    "JWT_SECRET",
    "your-256-bit-secret",
    "your-384-bit-secret",
    "your-512-bit-secret",
    "your_jwt_secret",
    "secretOrPrivateKey",
    "shhhhh",
    "shhhhhhared-secret",
    "keyboard cat",
    "changeme",
    "change_me",
    "changethis",
    "default",
    "key",
    "private",
    "token",
    "auth",
    "password",
    "Password",
    "pass",
    "admin",
    "test",
    "testing",
    "dev",
    "development",
    "qwerty",
    "letmein",
    "123456",
    "12345678",
    "1234567890",
    "abc123",
    "hello",
    "app",
    "api",
];

/// The secret a token is signed with, if it is one of `WEAK_SECRETS`.
fn weak_secret(token: &str, alg: &str) -> Option<&'static str> {
    let algorithm = match alg {
        "HS256" => aws_lc_rs::hmac::HMAC_SHA256,
        "HS384" => aws_lc_rs::hmac::HMAC_SHA384,
        "HS512" => aws_lc_rs::hmac::HMAC_SHA512,
        _ => return None,
    };
    let (signed, signature) = token.rsplit_once('.')?;
    let signature = krypton_codec::jwt::decode_base64url(signature)?;
    WEAK_SECRETS.iter().copied().find(|secret| {
        let key = aws_lc_rs::hmac::Key::new(algorithm, secret.as_bytes());
        aws_lc_rs::hmac::verify(&key, signed.as_bytes(), &signature).is_ok()
    })
}

fn tokens(ctx: &Context<'_>, out: &mut Vec<Report>) {
    let head = String::from_utf8_lossy(ctx.request_headers);
    let mut found =
        krypton_codec::jwt::find(&head, OffsetDateTime::now_utc(), |_| "request".to_string());
    found.extend(krypton_codec::jwt::find(
        &ctx.body,
        OffsetDateTime::now_utc(),
        |_| "response".to_string(),
    ));
    for jwt in found {
        let alg = jwt.alg.clone().unwrap_or_default();
        let shown: String = jwt.token.chars().take(60).collect();
        if !jwt.signed || alg.eq_ignore_ascii_case("none") {
            out.push(Report {
                check: "jwt-unsigned",
                title: "Unsigned JWT".into(),
                severity: Severity::High,
                confidence: Confidence::Firm,
                host_wide: true,
                detail: jwt.location.clone(),
                description: "A JSON Web Token uses `alg: none` or has no signature. If the \
                    server accepts such tokens, anyone can forge them."
                    .into(),
                remediation: "Reject unsigned tokens and fix the accepted algorithms on the \
                    server.",
                evidence: ctx.evidence(&jwt.location, &shown),
            });
        } else if let Some(secret) = weak_secret(&jwt.token, &alg) {
            out.push(Report {
                check: "jwt-weak-secret",
                title: "JWT signed with a guessable secret".into(),
                severity: Severity::Critical,
                confidence: Confidence::Certain,
                host_wide: true,
                detail: jwt.location.clone(),
                description: format!(
                    "A JSON Web Token's {alg} signature checks out with the secret `{secret}`, \
                     one of a short list of common ones. Anyone can sign tokens with any \
                     claims."
                ),
                remediation: "Sign tokens with a long random secret kept out of the code, \
                    and change it now, since every token signed with this one can be forged.",
                evidence: ctx.evidence(&jwt.location, &shown),
            });
        }
        if jwt.signed && !alg.eq_ignore_ascii_case("none") && jwt.claims.get("exp").is_none() {
            out.push(Report {
                check: "jwt-without-expiry",
                title: "JWT without an expiry".into(),
                severity: Severity::Low,
                confidence: Confidence::Firm,
                host_wide: true,
                detail: jwt.location.clone(),
                description: "A JSON Web Token has no `exp` claim, so a stolen token works \
                    until its key changes."
                    .into(),
                remediation: "Give tokens a short expiry.",
                evidence: ctx.evidence(&jwt.location, &shown),
            });
        }
    }
}

/// Files that should never be served, each known by its path and by what
/// only that file contains: the check, its title, severity, a test of the
/// path, a pattern over the body, and why it matters.
type FileSign = (
    &'static str,
    &'static str,
    Severity,
    fn(&str) -> bool,
    &'static str,
    &'static str,
);

const EXPOSED_FILES: &[FileSign] = &[
    (
        "exposed-git",
        "Git repository exposed",
        Severity::High,
        |p| p.ends_with("/.git/HEAD") || p.ends_with("/.git/config"),
        r"^ref: refs/|\[core\]",
        "The site serves its .git folder, from which the source code and its history, often with secrets, can be downloaded.",
    ),
    (
        "exposed-env",
        "Environment file exposed",
        Severity::High,
        |p| p.ends_with("/.env") || p.contains("/.env."),
        r"(?m)^\s*[A-Z][A-Z0-9_]*(?:KEY|SECRET|PASSWORD|PASS|TOKEN|DATABASE_URL|DB_[A-Z]+)\s*=",
        "The site serves an environment file holding settings such as database passwords and keys.",
    ),
    (
        "exposed-phpinfo",
        "phpinfo() page",
        Severity::Medium,
        |_| true,
        r"<title>phpinfo\(\)</title>|PHP Version [0-9.]+</h1>",
        "A phpinfo() page shows the server's configuration, paths, modules and environment, which helps an attacker plan the next step.",
    ),
    (
        "exposed-server-status",
        "Apache server-status exposed",
        Severity::Medium,
        |p| p.ends_with("/server-status") || p.ends_with("/server-info"),
        r"Apache Server (?:Status|Information) for",
        "The Apache status page shows every request being served, with client addresses and URLs, which can include other users' tokens.",
    ),
    (
        "exposed-actuator",
        "Spring Boot actuator exposed",
        Severity::High,
        |p| p.contains("/actuator/") || p.ends_with("/env") || p.ends_with("/heapdump"),
        r#""propertySources"|"activeProfiles"|JAVA PROFILE"#,
        "A Spring Boot actuator endpoint is open. The env and heapdump endpoints give away configuration, credentials and session data.",
    ),
    (
        "exposed-database-dump",
        "Database dump exposed",
        Severity::High,
        |p| p.ends_with(".sql") || p.ends_with(".sql.bak") || p.ends_with(".dump"),
        r"(?i)CREATE TABLE|INSERT INTO",
        "A database dump can be downloaded, with every table's data.",
    ),
    (
        "exposed-htpasswd",
        "Password file exposed",
        Severity::High,
        |p| p.ends_with("/.htpasswd") || p.ends_with("/passwd"),
        r"(?m)^[\w.-]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|\$1\$)",
        "A file of user names and password hashes can be downloaded and cracked offline.",
    ),
    (
        "exposed-config-backup",
        "Configuration backup exposed",
        Severity::High,
        |p| {
            [".bak", ".old", ".orig", ".save", ".swp", "~", ".txt"]
                .iter()
                .any(|e| p.ends_with(e))
                && (p.contains("config")
                    || p.contains("settings")
                    || p.contains("wp-config")
                    || p.contains("web.config"))
        },
        r"(?i)DB_PASSWORD|<connectionStrings|password\s*[=:]",
        "A backup copy of a configuration file is served as text instead of being run, so its passwords can be read.",
    ),
    (
        "exposed-ds-store",
        ".DS_Store file exposed",
        Severity::Low,
        |p| p.ends_with("/.DS_Store"),
        r"Bud1",
        "A macOS folder index lists the names of files in the folder, including ones not linked anywhere.",
    ),
];

static EXPOSED_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    EXPOSED_FILES
        .iter()
        .map(|f| Regex::new(f.4).expect("pattern"))
        .collect()
});

fn exposed_files(ctx: &Context<'_>, out: &mut Vec<Report>) {
    if ctx.status != 200 {
        return;
    }
    let path = ctx.url.path();
    for ((check, title, severity, matches_path, _, why), pattern) in
        EXPOSED_FILES.iter().zip(EXPOSED_PATTERNS.iter())
    {
        if !matches_path(path) {
            continue;
        }
        let Some(found) = pattern.find(&ctx.body) else {
            continue;
        };
        out.push(Report {
            check,
            title: (*title).into(),
            severity: *severity,
            confidence: Confidence::Certain,
            host_wide: false,
            detail: path.to_string(),
            description: (*why).into(),
            remediation: "Remove the file from the web root, or refuse requests for it in \
                the server's configuration.",
            evidence: ctx.evidence("response", found.as_str()),
        });
    }
}

fn graphql(ctx: &Context<'_>, out: &mut Vec<Report>) {
    if ctx.body.contains("\"__schema\"") && ctx.body.contains("\"queryType\"") {
        out.push(Report {
            check: "graphql-introspection",
            title: "GraphQL introspection enabled".into(),
            severity: Severity::Low,
            confidence: Confidence::Certain,
            host_wide: false,
            detail: ctx.url.path().to_string(),
            description: "The GraphQL endpoint answers introspection, handing anyone its whole \
                schema: every query, mutation, argument and type, including ones the \
                application's pages never use."
                .into(),
            remediation: "Turn introspection off in production, or allow it only to \
                authenticated staff.",
            evidence: ctx.evidence("response", "\"__schema\""),
        });
    }
    if ctx.body.contains("Cannot query field") && ctx.body.contains("Did you mean") {
        out.push(Report {
            check: "graphql-field-suggestions",
            title: "GraphQL suggests field names".into(),
            severity: Severity::Low,
            confidence: Confidence::Certain,
            host_wide: false,
            detail: ctx.url.path().to_string(),
            description: "Errors for unknown fields suggest real ones, so the schema can be \
                guessed field by field even with introspection turned off."
                .into(),
            remediation: "Turn field suggestions off in production.",
            evidence: ctx.evidence("response", "Did you mean"),
        });
    }
}

/// An OAuth authorization request, as the browser makes it.
fn oauth(ctx: &Context<'_>, out: &mut Vec<Report>) {
    let params: HashMap<String, String> = ctx
        .url
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();
    let (Some(response_type), true) = (
        params.get("response_type"),
        params.contains_key("client_id"),
    ) else {
        return;
    };
    let shown = format!("response_type={response_type}");
    if !params.contains_key("state") {
        out.push(Report {
            check: "oauth-missing-state",
            title: "OAuth authorization request without state".into(),
            severity: Severity::Medium,
            confidence: Confidence::Firm,
            host_wide: false,
            detail: "state".into(),
            description: "The authorization request carries no state value, so the client \
                cannot tell an answer it asked for from one an attacker started. A victim can \
                be logged in to the attacker's account, or have it linked to theirs."
                .into(),
            remediation: "Send an unguessable state with every authorization request and \
                check it when the user comes back.",
            evidence: ctx.evidence("request", &shown),
        });
    }
    let types: Vec<&str> = response_type.split_whitespace().collect();
    if types.contains(&"token") {
        out.push(Report {
            check: "oauth-implicit-flow",
            title: "OAuth implicit flow".into(),
            severity: Severity::Low,
            confidence: Confidence::Certain,
            host_wide: false,
            detail: "response_type".into(),
            description: "The access token comes back in the address, where browser history, \
                logs and Referer headers can carry it off. Current advice is to stop using the \
                implicit flow."
                .into(),
            remediation: "Use the authorization code flow with PKCE.",
            evidence: ctx.evidence("request", &shown),
        });
    } else if types.contains(&"code") && !params.contains_key("code_challenge") {
        out.push(Report {
            check: "oauth-no-pkce",
            title: "OAuth code flow without PKCE".into(),
            severity: Severity::Low,
            confidence: Confidence::Firm,
            host_wide: false,
            detail: "code_challenge".into(),
            description: "The authorization code is requested without a PKCE challenge, so a \
                code stolen on its way back can be exchanged for a token by whoever has it."
                .into(),
            remediation: "Send a code_challenge with S256 and the verifier when exchanging \
                the code.",
            evidence: ctx.evidence("request", &shown),
        });
    }
}

fn urls(ctx: &Context<'_>, out: &mut Vec<Report>) {
    for (name, _) in ctx.url.query_pairs() {
        if SENSITIVE_PARAM.is_match(&name) {
            out.push(Report {
                check: "sensitive-data-in-url",
                title: format!("`{name}` sent in the URL"),
                severity: Severity::Low,
                confidence: Confidence::Firm,
                host_wide: false,
                detail: name.to_string(),
                description: format!(
                    "The parameter `{name}` is sent in the query string, where it ends up in \
                     logs, browser history and Referer headers."
                ),
                remediation: "Send secrets in headers or request bodies instead.",
                evidence: ctx.evidence("request", &format!("?{name}=...")),
            });
        }
    }
    if ctx.https()
        && ctx.html()
        && let Some(m) = MIXED.find(&ctx.body)
    {
        out.push(Report {
            check: "mixed-content",
            title: "HTTPS page loads resources over HTTP".into(),
            severity: Severity::Low,
            confidence: Confidence::Firm,
            host_wide: false,
            detail: String::new(),
            description: "The page is served over HTTPS but loads a script, frame, \
                stylesheet or image over plain HTTP, which a network attacker can change."
                .into(),
            remediation: "Load every resource over HTTPS.",
            evidence: ctx.evidence("response", m.as_str()),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(url: &str, request: &str, response: &str) -> Vec<Sighting> {
        let status = response
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok());
        check(&ExchangeView {
            exchange: ExchangeId::new(),
            method: "GET",
            url,
            at: OffsetDateTime::UNIX_EPOCH,
            status,
            request: request.as_bytes(),
            response: Some(response.as_bytes()),
        })
    }

    fn checks(found: &[Sighting]) -> Vec<&str> {
        let mut c: Vec<&str> = found.iter().map(|s| s.check.as_str()).collect();
        c.sort_unstable();
        c.dedup();
        c
    }

    const GET: &str = "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

    #[test]
    fn sql_errors_from_each_database_are_known() {
        for text in [
            "You have an error in your SQL syntax near ''",
            "Warning: mysqli_fetch_array() expects parameter 1",
            "SQLITE_ERROR: near &quot;&#39;%&#39;&quot;: syntax error",
            "sqlite3.OperationalError: unrecognized token",
            "ERROR: syntax error at or near \"'\"",
            "Unclosed quotation mark after the character string ''.",
            "ORA-01756: quoted string not properly terminated",
            "at Query.run (/app/node_modules/sequelize/lib/dialects/sqlite/query.js:183:12)",
            "java.sql.SQLException: unexpected token",
        ] {
            assert!(sql_error(text).is_some(), "{text}");
        }
        assert!(sql_error("Your syntax is fine").is_none());
    }

    #[test]
    fn a_bare_https_page_is_missing_its_headers() {
        let found = run(
            "https://a.test/",
            GET,
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>hi</p>",
        );
        assert_eq!(
            checks(&found),
            [
                "clickjacking",
                "missing-content-type-options",
                "missing-csp",
                "missing-hsts"
            ]
        );
        assert!(found.iter().all(|s| s.location == "*"));
    }

    #[test]
    fn a_well_configured_page_is_quiet() {
        let found = run(
            "https://a.test/",
            GET,
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nStrict-Transport-Security: max-age=1\r\n\
             Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n\
             X-Content-Type-Options: nosniff\r\n\
             Set-Cookie: sid=abc; Secure; HttpOnly; SameSite=Lax\r\nServer: nginx\r\n\r\n<p>hi</p>",
        );
        assert!(found.is_empty(), "{:?}", checks(&found));
    }

    #[test]
    fn cookie_flags_are_checked_per_cookie() {
        let found = run(
            "https://a.test/",
            GET,
            "HTTP/1.1 302 Found\r\nStrict-Transport-Security: max-age=1\r\n\
             Set-Cookie: sessionid=abc; Path=/\r\nSet-Cookie: theme=dark; Secure\r\n\r\n",
        );
        assert_eq!(
            checks(&found),
            [
                "cookie-without-httponly",
                "cookie-without-samesite",
                "cookie-without-secure"
            ]
        );
        assert!(found.iter().all(|s| s.detail == "sessionid"));
    }

    #[test]
    fn reflected_cors_with_credentials_is_reported() {
        let found = run(
            "https://api.a.test/me",
            "GET /me HTTP/1.1\r\nHost: api.a.test\r\nOrigin: https://evil.test\r\n\r\n",
            "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=1\r\n\
             Access-Control-Allow-Origin: https://evil.test\r\n\
             Access-Control-Allow-Credentials: true\r\n\r\n{}",
        );
        assert_eq!(checks(&found), ["cors-reflected-origin"]);
        assert_eq!(found[0].location, "GET /me");
    }

    #[test]
    fn leaks_in_bodies_and_headers() {
        let found = run(
            "http://a.test/x",
            GET,
            "HTTP/1.1 500 Error\r\nServer: Apache/2.4.49\r\n\r\n\
             You have an error in your SQL syntax near '' at line 1; host 10.0.3.7 \
             key AKIAABCDEFGHIJKLMNOP",
        );
        assert_eq!(
            checks(&found),
            [
                "error-message",
                "private-ip-disclosure",
                "secret-in-response",
                "version-disclosure"
            ]
        );
        let secret = found
            .iter()
            .find(|s| s.check == "secret-in-response")
            .expect("secret");
        assert_eq!(secret.severity, Severity::High);
        assert_eq!(secret.evidence[0].snippet, "AKIAABCDEFGHIJKLMNOP");
    }

    #[test]
    fn tokens_and_urls() {
        // {"alg":"none"} . {"sub":"1"} . (no signature)
        let unsigned = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.";
        let found = run(
            "http://a.test/x?token=abc&q=1",
            &format!("GET /x?token=abc HTTP/1.1\r\nAuthorization: Bearer {unsigned}\r\n\r\n"),
            "HTTP/1.1 200 OK\r\n\r\nok",
        );
        assert_eq!(checks(&found), ["jwt-unsigned", "sensitive-data-in-url"]);
    }

    #[test]
    fn a_token_signed_with_a_common_secret_is_reported() {
        // The jwt.io example, signed with `your-256-bit-secret`.
        let token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let found = run(
            "http://a.test/x",
            &format!("GET /x HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n"),
            "HTTP/1.1 200 OK\r\n\r\nok",
        );
        assert_eq!(checks(&found), ["jwt-weak-secret", "jwt-without-expiry"]);
        assert_eq!(weak_secret(token, "HS256"), Some("your-256-bit-secret"));
        assert_eq!(weak_secret(token, "RS256"), None);
    }

    #[test]
    fn exposed_files_are_known_by_path_and_content() {
        let git = run(
            "http://a.test/.git/HEAD",
            "GET /.git/HEAD HTTP/1.1\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\nref: refs/heads/main\n",
        );
        assert!(checks(&git).contains(&"exposed-git"), "{:?}", checks(&git));
        let env = run(
            "http://a.test/.env",
            "GET /.env HTTP/1.1\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\nAPP_NAME=shop\nDB_PASSWORD=hunter2\n",
        );
        assert!(checks(&env).contains(&"exposed-env"));
        // A page that only talks about these files is not one of them.
        let page = run(
            "http://a.test/.env",
            "GET /.env HTTP/1.1\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n<p>Not found</p>",
        );
        assert!(!checks(&page).iter().any(|c| c.starts_with("exposed-")));
    }

    #[test]
    fn oauth_requests_are_read() {
        let weak = run(
            "https://id.test/authorize?response_type=code&client_id=app&redirect_uri=https%3A%2F%2Fapp.test%2Fcb",
            "GET /authorize HTTP/1.1\r\n\r\n",
            "HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n",
        );
        let found = checks(&weak);
        assert!(found.contains(&"oauth-missing-state"), "{found:?}");
        assert!(found.contains(&"oauth-no-pkce"), "{found:?}");
        let good = run(
            "https://id.test/authorize?response_type=code&client_id=app&state=x7&code_challenge=abc&code_challenge_method=S256",
            "GET /authorize HTTP/1.1\r\n\r\n",
            "HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n",
        );
        assert!(!checks(&good).iter().any(|c| c.starts_with("oauth-")));
    }

    #[test]
    fn gzip_bodies_are_read() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"Traceback (most recent call last):")
            .expect("write");
        let body = gz.finish().expect("finish");
        let mut response = b"HTTP/1.1 500 Error\r\nContent-Encoding: gzip\r\n\r\n".to_vec();
        response.extend_from_slice(&body);
        let found = check(&ExchangeView {
            exchange: ExchangeId::new(),
            method: "GET",
            url: "http://a.test/",
            at: OffsetDateTime::UNIX_EPOCH,
            status: Some(500),
            request: GET.as_bytes(),
            response: Some(&response),
        });
        assert_eq!(checks(&found), ["error-message"]);
    }
}
