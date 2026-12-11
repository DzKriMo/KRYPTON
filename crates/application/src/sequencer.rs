//! The sequencer (ADR 0032): collecting many samples of a token the
//! application hands out, such as a session cookie or a reset code, and
//! judging how hard the next one would be to guess.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use krypton_domain::{Actor, ExtractFrom, JobLimits, SequencerSpec, Source};
use krypton_proxy::client::ClientOptions;
use krypton_storage::{ResultOrder, ResultQuery};
use serde::Serialize;

use crate::jobs::{Inspector, JobPlan, JobWork, Planned, StartedJob};
use crate::roles::extract_value;
use crate::service::{AppError, Krypton};

type Result<T> = std::result::Result<T, AppError>;

/// Most samples one run collects.
pub const MAX_SAMPLES: u32 = 20_000;

/// Fewer samples than this say little.
const MIN_SAMPLES: usize = 20;

/// How far a statistic may be from what chance gives before a test
/// fails, in standard deviations. Each test is run on many bits, so a
/// strict line keeps a good generator from failing by luck.
const Z_LIMIT: f64 = 3.89;

/// One character position across the samples.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PositionStat {
    pub index: usize,
    pub distinct: usize,
    /// Shannon entropy of the characters seen there, in bits.
    pub bits: f64,
}

/// A test over the bits of the decoded samples.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BitTest {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// What the samples show.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SequencerReport {
    pub samples: usize,
    pub distinct: usize,
    pub min_length: usize,
    pub max_length: usize,
    /// What the characters look like: `hex`, `base64`, `decimal` or
    /// `mixed`.
    pub alphabet: String,
    pub alphabet_size: usize,
    /// Positions whose character changes between samples.
    pub positions: Vec<PositionStat>,
    /// The sum of the positions' entropy, an upper bound on how many bits
    /// an attacker must guess. Characters that depend on each other make
    /// the real figure lower.
    pub entropy_bits: f64,
    pub bit_tests: Vec<BitTest>,
    /// `poor`, `weak` or `good`.
    pub verdict: String,
    pub notes: Vec<String>,
}

fn entropy(counts: impl Iterator<Item = usize>, total: usize) -> f64 {
    let total = total as f64;
    counts
        .filter(|&c| c > 0)
        .map(|c| {
            let p = c as f64 / total;
            -p * p.log2()
        })
        .sum()
}

fn alphabet_of(samples: &[String]) -> (String, BTreeSet<char>) {
    let chars: BTreeSet<char> = samples.iter().flat_map(|s| s.chars()).collect();
    let name = if chars.iter().all(char::is_ascii_digit) {
        "decimal"
    } else if chars.iter().all(char::is_ascii_hexdigit)
        && !(chars.iter().any(char::is_ascii_lowercase)
            && chars.iter().any(char::is_ascii_uppercase))
    {
        "hex"
    } else if chars
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_' | '='))
    {
        "base64"
    } else {
        "mixed"
    };
    (name.to_string(), chars)
}

/// The samples as bits: hex and base64 decoded, so each bit of the
/// generator's output is counted once.
fn bits_of(samples: &[String], alphabet: &str) -> Option<Vec<bool>> {
    use base64::Engine;
    let mut bits = Vec::new();
    for sample in samples {
        let bytes = match alphabet {
            "hex" => (0..sample.len() / 2)
                .map(|i| u8::from_str_radix(&sample[2 * i..2 * i + 2], 16).ok())
                .collect::<Option<Vec<u8>>>()?,
            "base64" => {
                let clean = sample.trim_end_matches('=');
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(clean.replace('+', "-").replace('/', "_"))
                    .ok()?
            }
            _ => return None,
        };
        for byte in bytes {
            for i in (0..8).rev() {
                bits.push(byte >> i & 1 == 1);
            }
        }
    }
    Some(bits)
}

fn bit_tests(samples: &[String], bits: &[bool], sample_bits: usize) -> Vec<BitTest> {
    let n = bits.len() as f64;
    let ones = bits.iter().filter(|b| **b).count() as f64;
    let mono_z = (ones - n / 2.0) / (n / 4.0).sqrt();
    // Runs: how often the bit changes from one to the next.
    let pi = ones / n;
    let runs = 1 + bits.windows(2).filter(|w| w[0] != w[1]).count();
    let expected = 2.0 * n * pi * (1.0 - pi);
    let runs_z = (runs as f64 - expected) / (2.0 * n.sqrt() * pi * (1.0 - pi)).max(f64::EPSILON);
    // Each bit position across the samples should be one half the time.
    let mut biased = 0;
    if sample_bits > 0 {
        let count = samples.len() as f64;
        for position in 0..sample_bits {
            let set = bits
                .iter()
                .skip(position)
                .step_by(sample_bits)
                .filter(|b| **b)
                .count() as f64;
            if ((set - count / 2.0) / (count / 4.0).sqrt()).abs() > Z_LIMIT {
                biased += 1;
            }
        }
    }
    vec![
        BitTest {
            name: "monobit".into(),
            passed: mono_z.abs() <= Z_LIMIT,
            detail: format!("{ones} ones in {n} bits (z = {mono_z:.2})"),
        },
        BitTest {
            name: "runs".into(),
            passed: runs_z.abs() <= Z_LIMIT,
            detail: format!("{runs} runs, {expected:.0} expected (z = {runs_z:.2})"),
        },
        BitTest {
            name: "bit positions".into(),
            passed: biased == 0,
            detail: format!("{biased} of {sample_bits} bit positions are biased"),
        },
    ]
}

/// Judges a set of tokens, in the order they were handed out.
pub fn analyse(samples: &[String]) -> SequencerReport {
    let total = samples.len();
    let distinct = samples.iter().collect::<HashSet<_>>().len();
    let min_length = samples.iter().map(|s| s.chars().count()).min().unwrap_or(0);
    let max_length = samples.iter().map(|s| s.chars().count()).max().unwrap_or(0);
    let (alphabet, chars) = alphabet_of(samples);
    let mut positions = Vec::new();
    for index in 0..max_length {
        let mut counts: BTreeMap<char, usize> = BTreeMap::new();
        for sample in samples {
            if let Some(c) = sample.chars().nth(index) {
                *counts.entry(c).or_default() += 1;
            }
        }
        let seen: usize = counts.values().sum();
        let bits = entropy(counts.values().copied(), seen);
        if counts.len() > 1 {
            positions.push(PositionStat {
                index,
                distinct: counts.len(),
                bits,
            });
        }
    }
    let entropy_bits: f64 = positions.iter().map(|p| p.bits).sum();
    let mut notes = Vec::new();
    let mut poor = false;
    if total < MIN_SAMPLES {
        notes.push(format!(
            "Only {total} samples; collect at least {MIN_SAMPLES}, and a few hundred for the bit tests."
        ));
    }
    if distinct < total {
        poor = true;
        notes.push(format!(
            "{} samples repeat an earlier one: the same token was handed out twice.",
            total - distinct
        ));
    }
    let fixed = max_length - positions.len();
    if fixed > 0 {
        notes.push(format!(
            "{fixed} of {max_length} character positions never change."
        ));
    }
    // Numbers that count up are guessable however long they are.
    if alphabet == "decimal" && total >= 2 {
        let values: Option<Vec<u128>> = samples.iter().map(|s| s.parse().ok()).collect();
        if let Some(mut values) = values {
            values.sort_unstable();
            let span = values[values.len() - 1] - values[0];
            if span <= (total as u128) * 1000 {
                poor = true;
                notes.push(format!(
                    "The tokens are numbers within {span} of each other: each one is close to the last."
                ));
            }
        }
    }
    let sample_bits = match alphabet.as_str() {
        "hex" if min_length == max_length && min_length % 2 == 0 => min_length * 4,
        "base64" if min_length == max_length => samples
            .first()
            .map_or(0, |s| s.trim_end_matches('=').len() * 6 / 8 * 8),
        _ => 0,
    };
    let bit_tests = match bits_of(samples, &alphabet) {
        Some(bits) if bits.len() >= 1000 => bit_tests(samples, &bits, sample_bits),
        Some(_) => {
            notes.push("Too few bits for the bit tests; collect more samples.".into());
            Vec::new()
        }
        None => {
            notes.push(format!(
                "The tokens are {alphabet} text, not hex or base64, so the bit tests were not run."
            ));
            Vec::new()
        }
    };
    if bit_tests.iter().any(|t| !t.passed) {
        notes.push("A bit test failed: the generator's output is not evenly spread.".into());
    }
    // A position cannot show more entropy than the samples allow, so with
    // few samples a strong token can look weaker than it is, not the
    // other way round.
    let verdict = if poor || entropy_bits < 32.0 {
        "poor"
    } else if entropy_bits < 64.0 || bit_tests.iter().any(|t| !t.passed) {
        "weak"
    } else {
        "good"
    };
    SequencerReport {
        samples: total,
        distinct,
        min_length,
        max_length,
        alphabet,
        alphabet_size: chars.len(),
        positions,
        entropy_bits,
        bit_tests,
        verdict: verdict.into(),
        notes,
    }
}

/// Sends one request again and again; the inspector takes the token out
/// of each response.
struct SequencerWork {
    target: String,
    request: Vec<u8>,
    role: Option<String>,
    from: ExtractFrom,
    count: u64,
    sent: u64,
}

impl JobWork for SequencerWork {
    fn next(&mut self) -> Option<Planned> {
        if self.sent >= self.count {
            return None;
        }
        self.sent += 1;
        Some(Planned {
            target: self.target.clone(),
            request: self.request.clone(),
            payloads: vec![self.sent.to_string()],
            role: self.role.clone(),
            inspect: None,
        })
    }

    fn total(&self) -> u64 {
        self.count
    }

    fn inspector(&self) -> Inspector {
        let from = self.from.clone();
        Arc::new(move |response| (Vec::new(), vec![extract_value(&from, response)]))
    }
}

impl Krypton {
    /// Checks a sequencer run and records it as a job. Run it with
    /// [`StartedJob::run`], then read [`Krypton::sequencer_report`].
    pub fn start_sequencer(
        &self,
        actor: &Actor,
        name: &str,
        spec: &SequencerSpec,
        limits: JobLimits,
        options: ClientOptions,
    ) -> Result<StartedJob> {
        if matches!(actor, Actor::Mcp(_)) {
            return Err(AppError::NotPermitted(
                "MCP clients cannot start the sequencer".into(),
            ));
        }
        if !(2..=MAX_SAMPLES).contains(&spec.count) {
            return Err(AppError::Invalid(format!(
                "collect between 2 and {MAX_SAMPLES} samples"
            )));
        }
        if let Some(role) = &spec.role {
            self.role(actor, role)?;
        }
        if let ExtractFrom::Body { pattern } = &spec.from {
            regex::Regex::new(pattern)
                .map_err(|e| AppError::Invalid(format!("pattern `{pattern}`: {e}")))?;
        }
        let record = self.exchange(spec.exchange)?;
        let request = self.store().blob(record.request_blob)?;
        let scheme = if record.url.starts_with("https://") {
            "https"
        } else {
            "http"
        };
        let target = format!("{scheme}://{}:{}", record.host, record.port);
        let work = SequencerWork {
            target: target.clone(),
            request,
            role: spec.role.clone(),
            from: spec.from.clone(),
            count: u64::from(spec.count),
            sent: 0,
        };
        let name = if name.trim().is_empty() {
            format!("sequencer on {} {}", record.method, record.url)
        } else {
            name.trim().to_string()
        };
        let plan = JobPlan {
            kind: "sequencer",
            name,
            source: Source::Intruder,
            target,
            spec: serde_json::to_string(spec).map_err(|e| AppError::Invalid(e.to_string()))?,
            work: Box::new(work),
            settle: None,
        };
        self.start_job(actor, plan, limits, options)
    }

    /// Judges the tokens a sequencer job collected, in the order sent.
    pub fn sequencer_report(&self, id: uuid::Uuid) -> Result<SequencerReport> {
        let job = self.job(id)?;
        if job.kind != "sequencer" {
            return Err(AppError::Invalid(format!(
                "job {id} is not a sequencer run"
            )));
        }
        let mut samples = Vec::new();
        let mut offset = 0;
        loop {
            let page = self.job_results(
                id,
                &ResultQuery {
                    order: ResultOrder::Seq,
                    limit: 1000,
                    offset,
                    ..ResultQuery::default()
                },
            )?;
            if page.is_empty() {
                break;
            }
            offset += page.len() as u32;
            samples.extend(
                page.into_iter()
                    .filter_map(|r| r.extracts.into_iter().next().flatten())
                    .filter(|t| !t.is_empty()),
            );
        }
        if samples.is_empty() {
            return Err(AppError::Invalid(
                "no response carried the token; check where it is looked for".into(),
            ));
        }
        Ok(analyse(&samples))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small, deterministic generator that is good enough to pass.
    fn xorshift(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    #[test]
    fn random_hex_tokens_are_good() {
        let mut seed = 0x9E37_79B9_7F4A_7C15;
        let samples: Vec<String> = (0..500)
            .map(|_| format!("{:016x}{:016x}", xorshift(&mut seed), xorshift(&mut seed)))
            .collect();
        let report = analyse(&samples);
        assert_eq!(report.alphabet, "hex");
        assert_eq!(report.positions.len(), 32);
        assert!(report.entropy_bits > 100.0, "{}", report.entropy_bits);
        assert!(
            report.bit_tests.iter().all(|t| t.passed),
            "{:?}",
            report.bit_tests
        );
        assert_eq!(report.verdict, "good");
    }

    #[test]
    fn counters_and_short_tokens_are_poor() {
        let counting: Vec<String> = (0..200).map(|i| (1_000_000 + i * 3).to_string()).collect();
        assert_eq!(analyse(&counting).verdict, "poor");

        // Random, but only four hex characters.
        let mut seed = 7;
        let short: Vec<String> = (0..300)
            .map(|_| format!("abcd{:04x}", xorshift(&mut seed) & 0xffff))
            .collect();
        let report = analyse(&short);
        assert_eq!(report.verdict, "poor");
        assert_eq!(report.positions.len(), 4, "the prefix never changes");
    }

    #[test]
    fn a_biased_generator_fails_the_bit_tests() {
        // Every byte has its top bit clear, as ASCII text would.
        let mut seed = 11;
        let samples: Vec<String> = (0..400)
            .map(|_| {
                let v = xorshift(&mut seed) & 0x7f7f_7f7f_7f7f_7f7f;
                let w = xorshift(&mut seed) & 0x7f7f_7f7f_7f7f_7f7f;
                format!("{v:016x}{w:016x}")
            })
            .collect();
        let report = analyse(&samples);
        assert!(
            report.bit_tests.iter().any(|t| !t.passed),
            "{:?}",
            report.bit_tests
        );
        assert_ne!(report.verdict, "good");
    }
}
