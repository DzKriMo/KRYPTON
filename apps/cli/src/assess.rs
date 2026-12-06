//! `krypton assess`: assessments as code, for CI (ADR 0023).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use krypton_application::{
    AssessmentFile, AssessmentResult, Krypton, RunOptions, diff_findings, render_summary,
};

use crate::AssessCommand;

/// Exit codes.
const PASSED: i32 = 0;
const FAILED: i32 = 1;
const BROKEN: i32 = 2;

pub fn run(cmd: AssessCommand) -> i32 {
    match execute(cmd) {
        Ok(true) => PASSED,
        Ok(false) => FAILED,
        Err(e) => {
            eprintln!("Error: {e:#}");
            BROKEN
        }
    }
}

fn read_result(path: &Path) -> Result<AssessmentResult> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not a result file", path.display()))
}

fn execute(cmd: AssessCommand) -> Result<bool> {
    match cmd {
        AssessCommand::Run {
            file,
            project_dir,
            baseline,
            out,
            summary,
        } => {
            let assessment = AssessmentFile::load(&file)?;
            let baseline = baseline.as_deref().map(read_result).transpose()?;
            let project = project_dir.unwrap_or_else(|| {
                std::env::temp_dir().join(format!(
                    "krypton-assessment-{}",
                    uuid::Uuid::new_v4().simple()
                ))
            });
            let base = file
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            let options = RunOptions {
                base,
                project: project.clone(),
                baseline,
            };
            eprintln!("Running {} into {}", assessment.name, project.display());
            let runtime = tokio::runtime::Runtime::new()?;
            let (_, result) = runtime.block_on(Krypton::run_assessment(&assessment, &options))?;
            finish(&result, out.as_deref(), summary.as_deref())?;
            Ok(result.passed)
        }
        AssessCommand::Diff { baseline, current } => {
            let baseline = read_result(&baseline)?;
            let mut current = read_result(&current)?;
            current.diff = diff_findings(Some(&baseline), &current.findings);
            print!("{}", render_summary(&current));
            Ok(true)
        }
    }
}

fn finish(result: &AssessmentResult, out: Option<&Path>, summary: Option<&Path>) -> Result<()> {
    let text = render_summary(result);
    print!("{text}");
    if let Some(path) = out {
        fs::write(path, serde_json::to_string_pretty(result)?)
            .with_context(|| format!("writing {}", path.display()))?;
    }
    if let Some(path) = summary {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}
