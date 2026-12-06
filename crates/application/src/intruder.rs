//! Intruder (ADR 0014): a request template with positions marked by `§`,
//! filled from payload sets by one of four attack types and sent through
//! the job engine.

use std::sync::Arc;

use krypton_codec::transform::{self, Step};
use krypton_domain::{
    Actor, AttackType, IntruderSpec, JobLimits, PayloadProcessor, PayloadSet, PayloadSource, Source,
};
use krypton_http_model::{crlf_head, fix_content_length};
use krypton_proxy::client::ClientOptions;
use regex::{Regex, RegexBuilder};

use crate::jobs::{Inspector, JobPlan, JobWork, MAX_LIMITS, Planned, StartedJob};
use crate::service::{AppError, Krypton};

type Result<T> = std::result::Result<T, AppError>;

/// Marks the start and end of a position.
pub const MARKER: char = '§';

/// A request split at its positions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    /// The text around the positions; one more than there are positions.
    pieces: Vec<String>,
    /// What each position holds in the template.
    defaults: Vec<String>,
}

impl Template {
    pub fn parse(text: &str) -> Result<Self> {
        let parts: Vec<&str> = text.split(MARKER).collect();
        if parts.len() % 2 == 0 {
            return Err(AppError::Invalid(format!(
                "the template has an odd number of `{MARKER}` markers; each position needs a pair"
            )));
        }
        let mut pieces = Vec::new();
        let mut defaults = Vec::new();
        for (i, part) in parts.into_iter().enumerate() {
            if i % 2 == 0 {
                pieces.push(part.to_string());
            } else {
                defaults.push(part.to_string());
            }
        }
        if defaults.is_empty() {
            return Err(AppError::Invalid(format!(
                "the template has no positions; mark one with a pair of `{MARKER}`"
            )));
        }
        Ok(Self { pieces, defaults })
    }

    pub fn positions(&self) -> usize {
        self.defaults.len()
    }

    pub fn defaults(&self) -> &[String] {
        &self.defaults
    }

    /// The template with each position replaced by its payload.
    pub fn fill(&self, payloads: &[String]) -> String {
        let mut out = String::new();
        for (i, piece) in self.pieces.iter().enumerate() {
            out.push_str(piece);
            if let Some(payload) = payloads.get(i) {
                out.push_str(payload);
            }
        }
        out
    }
}

/// The values of a payload set after its processors.
fn payload_values(set: &PayloadSet) -> Result<Vec<String>> {
    let max = MAX_LIMITS.max_requests;
    let raw: Vec<String> = match &set.source {
        PayloadSource::List { items } => items.clone(),
        PayloadSource::Numbers {
            from,
            to,
            step,
            width,
        } => {
            if *step == 0 {
                return Err(AppError::Invalid(
                    "a number range needs a step other than 0".into(),
                ));
            }
            let (from, to, step) = (i128::from(*from), i128::from(*to), i128::from(*step));
            if (step > 0 && from > to) || (step < 0 && from < to) {
                return Err(AppError::Invalid(format!(
                    "a step of {step} never gets from {from} to {to}"
                )));
            }
            let count = (to - from) / step + 1;
            if count > i128::from(max) {
                return Err(AppError::Invalid(format!(
                    "the number range has {count} values; the most a job can send is {max}"
                )));
            }
            (0..count)
                .map(|i| format!("{:0width$}", from + i * step, width = *width))
                .collect()
        }
    };
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > max {
        return Err(AppError::Invalid(format!(
            "a payload set has {} values; the most a job can send is {max}",
            raw.len()
        )));
    }
    let steps = set
        .processors
        .iter()
        .map(|p| match p {
            PayloadProcessor::Transform { step } => {
                step.parse::<Step>().map(Some).map_err(AppError::Invalid)
            }
            _ => Ok(None),
        })
        .collect::<Result<Vec<_>>>()?;
    raw.into_iter()
        .map(|mut value| {
            for (processor, step) in set.processors.iter().zip(&steps) {
                value = match processor {
                    PayloadProcessor::Prefix { text } => format!("{text}{value}"),
                    PayloadProcessor::Suffix { text } => format!("{value}{text}"),
                    PayloadProcessor::Replace { from, to } if !from.is_empty() => {
                        value.replace(from.as_str(), to)
                    }
                    PayloadProcessor::Replace { .. } => value,
                    PayloadProcessor::Transform { .. } => {
                        let step = step.expect("parsed above");
                        let out = transform::apply(value.as_bytes(), step, &mut Vec::new())
                            .map_err(|e| AppError::Invalid(format!("payload `{value}`: {e}")))?;
                        String::from_utf8_lossy(&out).into_owned()
                    }
                };
            }
            Ok(value)
        })
        .collect()
}

/// The payloads for every request of an attack, produced on demand.
#[derive(Debug, Clone)]
pub struct Attack {
    attack: AttackType,
    defaults: Vec<String>,
    sets: Vec<Vec<String>>,
    total: u64,
}

impl Attack {
    pub fn new(attack: AttackType, template: &Template, sets: &[PayloadSet]) -> Result<Self> {
        let positions = template.positions();
        let one_set = matches!(attack, AttackType::Sniper | AttackType::BatteringRam);
        let wanted = if one_set { 1 } else { positions };
        if sets.len() != wanted {
            return Err(AppError::Invalid(format!(
                "a {} attack on {positions} position(s) needs {wanted} payload set(s), not {}",
                attack_name(attack),
                sets.len()
            )));
        }
        let sets = sets
            .iter()
            .map(payload_values)
            .collect::<Result<Vec<_>>>()?;
        let len = |s: &Vec<String>| u64::try_from(s.len()).unwrap_or(u64::MAX);
        let total = match attack {
            AttackType::Sniper => len(&sets[0]).saturating_mul(positions as u64),
            AttackType::BatteringRam => len(&sets[0]),
            AttackType::Pitchfork => sets.iter().map(len).min().unwrap_or(0),
            AttackType::ClusterBomb => sets.iter().map(len).fold(1u64, u64::saturating_mul),
        };
        Ok(Self {
            attack,
            defaults: template.defaults.clone(),
            sets,
            total,
        })
    }

    /// How many requests the attack makes.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// The payload in each position for request `n`, counting from 0.
    pub fn payloads(&self, n: u64) -> Vec<String> {
        let at = |set: &Vec<String>, i: u64| set[usize::try_from(i).unwrap_or(usize::MAX)].clone();
        match self.attack {
            AttackType::Sniper => {
                let per = self.sets[0].len() as u64;
                let (position, index) = (n / per, n % per);
                let mut out = self.defaults.clone();
                out[usize::try_from(position).unwrap_or(usize::MAX)] = at(&self.sets[0], index);
                out
            }
            AttackType::BatteringRam => vec![at(&self.sets[0], n); self.defaults.len()],
            AttackType::Pitchfork => self.sets.iter().map(|s| at(s, n)).collect(),
            AttackType::ClusterBomb => {
                // The last position changes fastest, like nested loops.
                let mut rest = n;
                let mut out = vec![String::new(); self.sets.len()];
                for (slot, set) in out.iter_mut().zip(&self.sets).rev() {
                    let len = set.len() as u64;
                    *slot = at(set, rest % len);
                    rest /= len;
                }
                out
            }
        }
    }
}

fn attack_name(attack: AttackType) -> &'static str {
    match attack {
        AttackType::Sniper => "sniper",
        AttackType::BatteringRam => "battering ram",
        AttackType::Pitchfork => "pitchfork",
        AttackType::ClusterBomb => "cluster bomb",
    }
}

/// Turns filled template text into the bytes to send.
fn request_bytes(text: &str, raw: bool) -> Vec<u8> {
    if raw {
        return text.as_bytes().to_vec();
    }
    let bytes = crlf_head(text.as_bytes());
    fix_content_length(&bytes).unwrap_or(bytes)
}

fn grep(spec: &IntruderSpec) -> Result<Inspector> {
    let terms: Vec<String> = spec.grep_match.iter().map(|t| t.to_lowercase()).collect();
    let patterns = spec
        .grep_extract
        .iter()
        .map(|p| {
            RegexBuilder::new(p)
                .size_limit(1 << 20)
                .build()
                .map_err(|e| AppError::Invalid(format!("grep extract `{p}`: {e}")))
        })
        .collect::<Result<Vec<Regex>>>()?;
    Ok(Arc::new(move |response: &[u8]| {
        let text = String::from_utf8_lossy(response);
        let lower = text.to_lowercase();
        let matches = terms.iter().map(|t| lower.contains(t.as_str())).collect();
        let extracts = patterns
            .iter()
            .map(|re| {
                re.captures(&text).and_then(|c| {
                    c.get(1)
                        .or_else(|| c.get(0))
                        .map(|m| m.as_str().chars().take(200).collect())
                })
            })
            .collect();
        (matches, extracts)
    }))
}

/// The requests of one attack, made as the engine asks for them.
struct IntruderWork {
    target: String,
    template: Template,
    attack: Attack,
    raw: bool,
    role: Option<String>,
    inspect: Inspector,
    next: u64,
}

impl JobWork for IntruderWork {
    fn next(&mut self) -> Option<Planned> {
        if self.next >= self.attack.total() {
            return None;
        }
        let payloads = self.attack.payloads(self.next);
        self.next += 1;
        Some(Planned {
            target: self.target.clone(),
            request: request_bytes(&self.template.fill(&payloads), self.raw),
            payloads,
            role: self.role.clone(),
            inspect: None,
        })
    }

    fn total(&self) -> u64 {
        self.attack.total()
    }

    fn inspector(&self) -> Inspector {
        Arc::clone(&self.inspect)
    }
}

impl Krypton {
    /// Checks an Intruder attack and records it as a job. Run it with
    /// [`StartedJob::run`].
    pub fn start_intruder(
        &self,
        actor: &Actor,
        name: &str,
        spec: &IntruderSpec,
        limits: JobLimits,
        options: ClientOptions,
    ) -> Result<StartedJob> {
        if let Some(role) = &spec.role {
            self.role(actor, role)?;
        }
        let template = Template::parse(&spec.template)?;
        let attack = Attack::new(spec.attack, &template, &spec.payload_sets)?;
        let work = IntruderWork {
            inspect: grep(spec)?,
            target: spec.target.clone(),
            raw: spec.raw,
            role: spec.role.clone(),
            template,
            attack,
            next: 0,
        };
        let name = if name.trim().is_empty() {
            format!("{} on {}", attack_name(spec.attack), spec.target)
        } else {
            name.trim().to_string()
        };
        let plan = JobPlan {
            kind: "intruder",
            name,
            source: Source::Intruder,
            target: spec.target.clone(),
            spec: serde_json::to_string(spec).map_err(|e| AppError::Invalid(e.to_string()))?,
            work: Box::new(work),
            settle: None,
        };
        self.start_job(actor, plan, limits, options)
    }

    /// The spec an Intruder job was started with, to run it again.
    pub fn intruder_spec(&self, id: uuid::Uuid) -> Result<IntruderSpec> {
        let job = self.job(id)?;
        if job.kind != "intruder" {
            return Err(AppError::Invalid(format!(
                "job {id} is not an Intruder attack"
            )));
        }
        let spec = self
            .store()
            .job_spec(id)?
            .ok_or_else(|| AppError::NotFound(format!("no job with id {id}")))?;
        serde_json::from_str(&spec).map_err(|e| AppError::Invalid(format!("stored spec: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: &[&str]) -> PayloadSet {
        PayloadSet {
            source: PayloadSource::List {
                items: items.iter().map(|s| (*s).to_string()).collect(),
            },
            processors: Vec::new(),
        }
    }

    fn all(attack: &Attack) -> Vec<Vec<String>> {
        (0..attack.total()).map(|n| attack.payloads(n)).collect()
    }

    fn strings(rows: &[&[&str]]) -> Vec<Vec<String>> {
        rows.iter()
            .map(|r| r.iter().map(|s| (*s).to_string()).collect())
            .collect()
    }

    #[test]
    fn templates_split_at_marker_pairs() {
        let t = Template::parse("GET /?a=§1§&b=§x§ HTTP/1.1").expect("parse");
        assert_eq!(t.positions(), 2);
        assert_eq!(t.defaults(), ["1", "x"]);
        assert_eq!(t.fill(&["9".into(), "y".into()]), "GET /?a=9&b=y HTTP/1.1");
        assert!(Template::parse("GET /?a=§1 HTTP/1.1").is_err());
        assert!(Template::parse("GET / HTTP/1.1").is_err());
    }

    #[test]
    fn sniper_moves_through_each_position_in_turn() {
        let t = Template::parse("§a§ §b§").expect("parse");
        let attack = Attack::new(AttackType::Sniper, &t, &[list(&["1", "2"])]).expect("attack");
        assert_eq!(
            all(&attack),
            strings(&[&["1", "b"], &["2", "b"], &["a", "1"], &["a", "2"]])
        );
    }

    #[test]
    fn battering_ram_and_pitchfork() {
        let t = Template::parse("§a§ §b§").expect("parse");
        let ram = Attack::new(AttackType::BatteringRam, &t, &[list(&["1", "2"])]).expect("attack");
        assert_eq!(all(&ram), strings(&[&["1", "1"], &["2", "2"]]));
        let fork = Attack::new(
            AttackType::Pitchfork,
            &t,
            &[list(&["1", "2", "3"]), list(&["x", "y"])],
        )
        .expect("attack");
        assert_eq!(all(&fork), strings(&[&["1", "x"], &["2", "y"]]));
    }

    #[test]
    fn cluster_bomb_tries_every_combination() {
        let t = Template::parse("§a§ §b§").expect("parse");
        let bomb = Attack::new(
            AttackType::ClusterBomb,
            &t,
            &[list(&["1", "2"]), list(&["x", "y", "z"])],
        )
        .expect("attack");
        assert_eq!(bomb.total(), 6);
        assert_eq!(
            all(&bomb),
            strings(&[
                &["1", "x"],
                &["1", "y"],
                &["1", "z"],
                &["2", "x"],
                &["2", "y"],
                &["2", "z"]
            ])
        );
    }

    #[test]
    fn the_number_of_sets_must_fit_the_attack() {
        let t = Template::parse("§a§ §b§").expect("parse");
        assert!(Attack::new(AttackType::Pitchfork, &t, &[list(&["1"])]).is_err());
        assert!(Attack::new(AttackType::Sniper, &t, &[list(&["1"]), list(&["2"])]).is_err());
    }

    #[test]
    fn numbers_and_processors() {
        let set = PayloadSet {
            source: PayloadSource::Numbers {
                from: 8,
                to: 12,
                step: 2,
                width: 3,
            },
            processors: vec![
                PayloadProcessor::Prefix { text: "id=".into() },
                PayloadProcessor::Replace {
                    from: "=".into(),
                    to: ":".into(),
                },
                PayloadProcessor::Transform {
                    step: "base64-encode".into(),
                },
            ],
        };
        assert_eq!(
            payload_values(&set).expect("values"),
            ["aWQ6MDA4", "aWQ6MDEw", "aWQ6MDEy"]
        );
        let down = PayloadSet {
            source: PayloadSource::Numbers {
                from: 3,
                to: 1,
                step: -1,
                width: 0,
            },
            processors: Vec::new(),
        };
        assert_eq!(payload_values(&down).expect("values"), ["3", "2", "1"]);
        let never = PayloadSet {
            source: PayloadSource::Numbers {
                from: 1,
                to: 3,
                step: -1,
                width: 0,
            },
            processors: Vec::new(),
        };
        assert!(payload_values(&never).is_err());
    }

    #[test]
    fn bodies_get_their_length_fixed_unless_raw() {
        let text = "POST / HTTP/1.1\nHost: a\nContent-Length: 1\n\nname=long";
        let sent = request_bytes(text, false);
        assert!(String::from_utf8_lossy(&sent).contains("Content-Length: 9\r\n"));
        assert_eq!(request_bytes(text, true), text.as_bytes());
    }

    #[test]
    fn grep_matches_and_extracts() {
        let spec = IntruderSpec {
            target: "https://a.test".into(),
            template: "§x§".into(),
            attack: AttackType::Sniper,
            payload_sets: Vec::new(),
            grep_match: vec!["WELCOME".into(), "denied".into()],
            grep_extract: vec![r#"token="([^"]+)""#.into(), "nothing(here)".into()],
            raw: false,
            role: None,
        };
        let inspect = grep(&spec).expect("grep");
        let (matches, extracts) = inspect(b"HTTP/1.1 200 OK\r\n\r\nWelcome! token=\"abc\"");
        assert_eq!(matches, [true, false]);
        assert_eq!(extracts, [Some("abc".to_string()), None]);
    }
}
