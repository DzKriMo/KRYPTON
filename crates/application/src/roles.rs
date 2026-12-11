//! Roles (ADR 0016): sending a request as a named user of the application
//! under test. A role sets headers and cookies on each request, keeps the
//! cookies and values its responses hand out, and logs in again when a
//! response shows the session has ended.

use std::collections::{BTreeMap, HashMap};

use krypton_domain::{
    Actor, AuditEvent, AuditOutcome, ExchangeRecord, ExtractFrom, Role, RoleDefinition, RoleState,
};
use krypton_http_model::{crlf_head, find_head_end, fix_content_length};
use krypton_proxy::client::ClientOptions;
use regex::Regex;
use time::OffsetDateTime;
use url::Url;

use crate::repeater::{JobLink, SendRequest};
use crate::service::{AppError, Krypton};
use crate::sitemap::{header_values, split_message};
use crate::variables::expand;

type Result<T> = std::result::Result<T, AppError>;

/// For what only a person may do with roles: see their values or change
/// them. A plan a person approved may still send as a role.
fn refuse_agent(actor: &Actor) -> Result<()> {
    if actor.is_agent() {
        return Err(AppError::NotPermitted(
            "MCP clients cannot see or change roles, which hold credentials".into(),
        ));
    }
    Ok(())
}

fn refuse_mcp(actor: &Actor) -> Result<()> {
    if matches!(actor, Actor::Mcp(_)) {
        return Err(AppError::NotPermitted(
            "MCP clients cannot see or use roles, which hold credentials".into(),
        ));
    }
    Ok(())
}

fn check(definition: &RoleDefinition) -> Result<()> {
    let name = definition.name.trim();
    if name.is_empty() || name.len() > 64 || name.contains(['\r', '\n']) {
        return Err(AppError::Invalid(
            "a role needs a name of 1 to 64 characters on one line".into(),
        ));
    }
    for header in &definition.headers {
        if header.contains(['\r', '\n']) || !header.contains(':') {
            return Err(AppError::Invalid(format!(
                "`{header}` should be one header written as Name: value"
            )));
        }
    }
    for extraction in &definition.extract {
        if let ExtractFrom::Body { pattern } = &extraction.from {
            Regex::new(pattern)
                .map_err(|e| AppError::Invalid(format!("pattern `{pattern}`: {e}")))?;
        }
    }
    if let Some(pattern) = &definition.relogin.body_match {
        Regex::new(pattern).map_err(|e| AppError::Invalid(format!("pattern `{pattern}`: {e}")))?;
    }
    Ok(())
}

/// Header names and values in a head, in order, without the start line.
fn header_lines(head: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(head)
        .split('\n')
        .skip(1)
        .map(|l| l.trim_end_matches('\r').to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// Puts a role's headers and cookies on a request, and its values in
/// place of `{{name}}`. Headers the role sets replace any of the same
/// name; its cookies replace cookies of the same name and keep the rest.
pub(crate) fn apply_role(request: &[u8], state: &RoleState, headers: &[String]) -> Vec<u8> {
    let values: HashMap<String, String> = state
        .values
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let head_end = find_head_end(request).unwrap_or(request.len());
    let (head, body) = request.split_at(head_end);
    let (body_out, used_in_body) = expand(body, &values);

    let line_end = head
        .iter()
        .position(|&b| b == b'\n')
        .map_or(head.len(), |i| i + 1);
    let start_line = String::from_utf8_lossy(&head[..line_end]);
    let crlf = start_line.ends_with("\r\n");
    let eol = if crlf { "\r\n" } else { "\n" };
    let (start_line, _) = expand(start_line.trim_end().as_bytes(), &values);

    let set: Vec<(String, String)> = headers
        .iter()
        .filter_map(|h| {
            let (expanded, _) = expand(h.as_bytes(), &values);
            let text = String::from_utf8_lossy(&expanded).into_owned();
            let (name, value) = text.split_once(':')?;
            Some((name.trim().to_string(), value.trim().to_string()))
        })
        .collect();

    let mut cookies: BTreeMap<String, String> = BTreeMap::new();
    let mut kept = Vec::new();
    for line in header_lines(head) {
        let (expanded, _) = expand(line.as_bytes(), &values);
        let line = String::from_utf8_lossy(&expanded).into_owned();
        let name = line
            .split(':')
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
        if name.eq_ignore_ascii_case("cookie") && !state.cookies.is_empty() {
            let value = line.split_once(':').map(|(_, v)| v).unwrap_or_default();
            for pair in value.split(';') {
                if let Some((k, v)) = pair.split_once('=') {
                    cookies.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
        } else if !set.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)) {
            kept.push(line);
        }
    }
    cookies.extend(state.cookies.clone());

    let mut out = String::from_utf8_lossy(&start_line).into_owned();
    out.push_str(eol);
    for line in kept {
        out.push_str(&line);
        out.push_str(eol);
    }
    for (name, value) in &set {
        out.push_str(&format!("{name}: {value}{eol}"));
    }
    if !cookies.is_empty() {
        let joined: Vec<String> = cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
        out.push_str(&format!("Cookie: {}{eol}", joined.join("; ")));
    }
    out.push_str(eol);
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&body_out);
    if used_in_body.is_empty() {
        bytes
    } else {
        fix_content_length(&bytes).unwrap_or(bytes)
    }
}

/// Takes cookies and extracted values from a response into a role's
/// state. Returns true if anything changed.
pub(crate) fn absorb(definition: &RoleDefinition, state: &mut RoleState, response: &[u8]) -> bool {
    let before = state.clone();
    let (headers, _) = split_message(response);
    for set_cookie in header_values(headers, "set-cookie") {
        let mut parts = set_cookie.split(';');
        let Some((name, value)) = parts.next().and_then(|p| p.split_once('=')) else {
            continue;
        };
        let name = name.trim().to_string();
        let expired = parts.any(|attr| {
            let attr = attr.trim().to_ascii_lowercase();
            attr == "max-age=0" || attr.starts_with("max-age=-")
        });
        if expired || value.trim().is_empty() {
            state.cookies.remove(&name);
        } else {
            state.cookies.insert(name, value.trim().to_string());
        }
    }
    for extraction in &definition.extract {
        if let Some(value) = extract_value(&extraction.from, response).filter(|v| !v.is_empty()) {
            state.values.insert(extraction.name.clone(), value);
        }
    }
    *state != before
}

/// The value an extraction rule finds in a response: a header, a cookie
/// the response sets, or the first group of a pattern over all of it.
pub(crate) fn extract_value(from: &ExtractFrom, response: &[u8]) -> Option<String> {
    let (headers, _) = split_message(response);
    match from {
        ExtractFrom::Header { name } => header_values(headers, name).next(),
        ExtractFrom::Cookie { name } => header_values(headers, "set-cookie").find_map(|c| {
            let (k, v) = c.split(';').next()?.split_once('=')?;
            (k.trim() == name).then(|| v.trim().to_string())
        }),
        ExtractFrom::Body { pattern } => {
            let text = String::from_utf8_lossy(response);
            Regex::new(pattern).ok().and_then(|re| {
                re.captures(&text)
                    .and_then(|c| c.get(1).or_else(|| c.get(0)))
                    .map(|m| m.as_str().to_string())
            })
        }
    }
}

/// The method and path of a request, without the query.
fn endpoint(request: &[u8]) -> Option<(String, String)> {
    let line = request.split(|&b| b == b'\n').next()?;
    let line = String::from_utf8_lossy(line);
    let mut words = line.split_whitespace();
    let method = words.next()?.to_ascii_uppercase();
    let target = words.next()?;
    let target = Url::parse(target)
        .map(|u| u.path().to_string())
        .unwrap_or_else(|_| target.to_string());
    let path = target.split('?').next().unwrap_or_default().to_string();
    Some((method, path))
}

/// Whether a response shows the role's session has ended. A refusal from
/// the login request itself means the credentials were wrong, not that
/// the session ended, so it never counts.
fn logged_out(
    definition: &RoleDefinition,
    request: &[u8],
    status: Option<u16>,
    response: &[u8],
) -> bool {
    if let Some(login) = &definition.login
        && endpoint(login.request.as_bytes()).is_some_and(|l| endpoint(request) == Some(l))
    {
        return false;
    }
    if status.is_some_and(|s| definition.relogin.statuses.contains(&s)) {
        return true;
    }
    definition.relogin.body_match.as_deref().is_some_and(|p| {
        Regex::new(p).is_ok_and(|re| re.is_match(&String::from_utf8_lossy(response)))
    })
}

impl Krypton {
    pub fn roles(&self, actor: &Actor) -> Result<Vec<Role>> {
        refuse_mcp(actor)?;
        Ok(self.store().roles()?)
    }

    pub fn role(&self, actor: &Actor, name: &str) -> Result<Role> {
        refuse_mcp(actor)?;
        self.store()
            .role(name)?
            .ok_or_else(|| AppError::NotFound(format!("no role called `{name}`")))
    }

    /// The role with its session, for showing cookie and token values to
    /// a person. Audited.
    pub fn reveal_role(&self, actor: &Actor, name: &str) -> Result<Role> {
        refuse_agent(actor)?;
        let role = self.role(actor, name)?;
        self.audit(
            AuditEvent::now(actor, "role.reveal", AuditOutcome::Allowed)
                .with_target(name.to_string()),
        )?;
        Ok(role)
    }

    /// Adds a role or changes its definition. Audited by name only.
    pub fn save_role(&self, actor: &Actor, mut definition: RoleDefinition) -> Result<Role> {
        refuse_agent(actor)?;
        definition.name = definition.name.trim().to_string();
        check(&definition)?;
        self.store().save_role(&definition)?;
        self.audit(
            AuditEvent::now(actor, "role.save", AuditOutcome::Allowed)
                .with_target(definition.name.clone()),
        )?;
        self.role(actor, &definition.name)
    }

    pub fn remove_role(&self, actor: &Actor, name: &str) -> Result<()> {
        refuse_agent(actor)?;
        if !self.store().remove_role(name)? {
            return Err(AppError::NotFound(format!("no role called `{name}`")));
        }
        self.audit(
            AuditEvent::now(actor, "role.remove", AuditOutcome::Allowed)
                .with_target(name.to_string()),
        )
    }

    /// Forgets a role's cookies and values, so the next send logs in.
    pub fn clear_role_session(&self, actor: &Actor, name: &str) -> Result<Role> {
        refuse_agent(actor)?;
        let mut role = self.role(actor, name)?;
        role.state = RoleState {
            generation: role.state.generation,
            ..RoleState::default()
        };
        self.store().set_role_state(name, &role.state)?;
        self.audit(
            AuditEvent::now(actor, "role.clear", AuditOutcome::Allowed)
                .with_target(name.to_string()),
        )?;
        Ok(role)
    }

    /// Runs a role's login request now and keeps what it hands out.
    pub async fn login_role(
        &self,
        actor: &Actor,
        name: &str,
        options: &ClientOptions,
    ) -> Result<Role> {
        refuse_agent(actor)?;
        let role = self.role(actor, name)?;
        self.log_in(actor, role, options, None).await
    }

    /// Sends the login request, updates the role's state and audits it.
    async fn log_in(
        &self,
        actor: &Actor,
        role: Role,
        options: &ClientOptions,
        job: Option<JobLink>,
    ) -> Result<Role> {
        let name = role.definition.name.clone();
        let Some(login) = role.definition.login.clone() else {
            return Err(AppError::Invalid(format!(
                "role `{name}` has no login request"
            )));
        };
        let mut values = self.variable_values()?;
        values.extend(role.state.values.clone());
        let (target, _) = expand(login.target.as_bytes(), &values);
        let target = String::from_utf8_lossy(&target).into_owned();
        let build = |template: &str, values: &HashMap<String, String>| {
            let (text, _) = expand(template.as_bytes(), values);
            if login.raw {
                text
            } else {
                let bytes = crlf_head(&text);
                fix_content_length(&bytes).unwrap_or(bytes)
            }
        };
        let mut state = role.state;
        // A fresh login starts from a clean session.
        state.cookies.clear();
        let refused = |e: AppError| -> Result<Role> {
            self.audit(
                AuditEvent::now(actor, "role.login", AuditOutcome::Denied)
                    .with_target(name.clone())
                    .with_detail(e.to_string()),
            )?;
            Err(e)
        };
        if let Some(prepare) = &login.prepare {
            let request = build(prepare, &values);
            match self
                .send_once(
                    actor,
                    SendRequest::new(target.clone(), request),
                    options,
                    job,
                )
                .await
            {
                Ok((_, response)) => {
                    absorb(&role.definition, &mut state, &response.unwrap_or_default());
                    values.extend(state.values.clone());
                }
                Err(e) => return refused(e),
            }
        }
        let mut bytes = build(&login.request, &values);
        if login.prepare.is_some() && !login.raw {
            // The token from the first request belongs to its session.
            bytes = apply_role(&bytes, &state, &[]);
        }
        let (record, response) = match self
            .send_once(actor, SendRequest::new(target, bytes), options, job)
            .await
        {
            Ok(sent) => sent,
            Err(e) => return refused(e),
        };
        absorb(&role.definition, &mut state, &response.unwrap_or_default());
        state.generation += 1;
        state.logged_in_at = Some(OffsetDateTime::now_utc());
        self.store().set_role_state(&name, &state)?;
        let outcome = match (&record.error, record.status_code) {
            (Some(error), _) => format!("failed: {error}"),
            (None, Some(status)) => format!("status {status}"),
            (None, None) => "no response".into(),
        };
        self.audit(
            AuditEvent::now(actor, "role.login", AuditOutcome::Allowed)
                .with_target(name.clone())
                .with_detail(format!(
                    "{outcome}; {} cookies, {} values; exchange {}",
                    state.cookies.len(),
                    state.values.len(),
                    record.id
                )),
        )?;
        Ok(Role {
            definition: role.definition,
            state,
        })
    }

    /// Sends a request as a role: logs in first if the role never has,
    /// and once more if the response shows the session ended.
    pub(crate) async fn send_as(
        &self,
        actor: &Actor,
        name: &str,
        request: SendRequest,
        options: &ClientOptions,
        job: Option<JobLink>,
    ) -> Result<(ExchangeRecord, Option<Vec<u8>>)> {
        let mut role = self.role(actor, name)?;
        if role.definition.login.is_some() && role.state.generation == 0 {
            role = self.relog(actor, role, options, job).await?;
        }
        let (record, response) = self
            .send_with_role(actor, &role, &request, options, job)
            .await?;
        let bytes = response.clone().unwrap_or_default();
        if role.definition.login.is_none()
            || !logged_out(
                &role.definition,
                &request.request,
                record.status_code,
                &bytes,
            )
        {
            return Ok((record, response));
        }
        let role = self.relog(actor, role, options, job).await?;
        self.send_with_role(actor, &role, &request, options, job)
            .await
    }

    /// Logs a role in unless another send already did since `role` was
    /// read.
    async fn relog(
        &self,
        actor: &Actor,
        role: Role,
        options: &ClientOptions,
        job: Option<JobLink>,
    ) -> Result<Role> {
        let _guard = self.login_lock().lock().await;
        let name = role.definition.name.clone();
        let current = self.role(actor, &name)?;
        if current.state.generation > role.state.generation {
            return Ok(current);
        }
        self.log_in(actor, current, options, job).await
    }

    async fn send_with_role(
        &self,
        actor: &Actor,
        role: &Role,
        request: &SendRequest,
        options: &ClientOptions,
        job: Option<JobLink>,
    ) -> Result<(ExchangeRecord, Option<Vec<u8>>)> {
        let mut prepared = request.clone();
        prepared.role = None;
        prepared.request = apply_role(&request.request, &role.state, &role.definition.headers);
        let sent = self.send_once(actor, prepared, options, job).await?;
        if let Some(response) = &sent.1 {
            // Read the latest state, so parallel sends do not undo each
            // other's cookies.
            if let Some(mut latest) = self.store().role(&role.definition.name)? {
                if absorb(&role.definition, &mut latest.state, response) {
                    self.store()
                        .set_role_state(&role.definition.name, &latest.state)?;
                }
            }
        }
        Ok(sent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use krypton_domain::{Extraction, Relogin};

    #[test]
    fn a_refused_login_is_not_a_lost_session() {
        let definition: RoleDefinition = serde_json::from_str(
            r#"{"name":"u","login":{"target":"http://a","request":"POST /login HTTP/1.1\nHost: a\n\nu=x"}}"#,
        )
        .expect("definition");
        let login = b"POST http://a/login?next=/ HTTP/1.1\r\n\r\n";
        assert!(!logged_out(&definition, login, Some(401), b""));
        let other = b"GET /account HTTP/1.1\r\n\r\n";
        assert!(logged_out(&definition, other, Some(401), b""));
    }

    fn state(cookies: &[(&str, &str)], values: &[(&str, &str)]) -> RoleState {
        RoleState {
            cookies: cookies
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            values: values
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..RoleState::default()
        }
    }

    #[test]
    fn roles_replace_headers_and_merge_cookies() {
        let request = b"GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Basic x\r\nCookie: theme=dark; sid=old\r\n\r\n";
        let out = apply_role(
            request,
            &state(&[("sid", "new")], &[("token", "abc")]),
            &["Authorization: Bearer {{token}}".into()],
        );
        assert_eq!(
            String::from_utf8_lossy(&out),
            "GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer abc\r\nCookie: sid=new; theme=dark\r\n\r\n"
        );
    }

    #[test]
    fn values_fill_bodies_and_fix_their_length() {
        let request = b"POST /f HTTP/1.1\r\nHost: a\r\nContent-Length: 15\r\n\r\ncsrf={{csrf}}&x";
        let out = apply_role(request, &state(&[], &[("csrf", "0123456789")]), &[]);
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("Content-Length: 17\r\n"), "{text}");
        assert!(text.ends_with("csrf=0123456789&x"));
        // Nothing to fill: the request is left as it was.
        let plain = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        assert_eq!(apply_role(plain, &RoleState::default(), &[]), plain);
    }

    #[test]
    fn responses_set_and_clear_cookies_and_values() {
        let definition = RoleDefinition {
            name: "user".into(),
            headers: Vec::new(),
            login: None,
            extract: vec![
                Extraction {
                    name: "csrf".into(),
                    from: ExtractFrom::Body {
                        pattern: r#"name="csrf" value="([^"]+)""#.into(),
                    },
                },
                Extraction {
                    name: "token".into(),
                    from: ExtractFrom::Header {
                        name: "x-token".into(),
                    },
                },
            ],
            relogin: Relogin::default(),
        };
        let mut s = state(&[("old", "1")], &[]);
        let response = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc; Path=/; HttpOnly\r\nSet-Cookie: old=; Max-Age=0\r\nX-Token: t1\r\n\r\n<input name=\"csrf\" value=\"c1\">";
        assert!(absorb(&definition, &mut s, response));
        assert_eq!(s.cookies.get("sid").map(String::as_str), Some("abc"));
        assert!(!s.cookies.contains_key("old"));
        assert_eq!(s.values.get("csrf").map(String::as_str), Some("c1"));
        assert_eq!(s.values.get("token").map(String::as_str), Some("t1"));
        assert!(!absorb(&definition, &mut s, b"HTTP/1.1 200 OK\r\n\r\n"));
    }
}
