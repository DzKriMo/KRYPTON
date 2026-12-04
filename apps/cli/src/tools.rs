//! Commands that compare and decode content: `diff` for stored messages,
//! and `compare` and `decode` for anything else.

use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use krypton_application::codec::{JsonChange, Step, transform};
use krypton_application::{
    CompareMode, CompareOptions, Comparison, DiffKind, DiffSide, MessagePart, Redaction,
    compare_content,
};
use krypton_domain::Actor;

use crate::commands::{open, parse_exchange_id, plural};
use crate::{CompareArgs, CompareFlags, DecodeArgs, DiffArgs, ModeArg, PartArg};

fn options(flags: CompareFlags) -> CompareOptions {
    let mut options = CompareOptions {
        mode: match flags.mode {
            ModeArg::Text => CompareMode::Text,
            ModeArg::Bytes => CompareMode::Bytes,
            ModeArg::Json => CompareMode::Json,
        },
        ignore_case: flags.ignore_case,
        ignore_whitespace: flags.ignore_whitespace,
        ignore_patterns: flags.ignore,
        ..Default::default()
    };
    options.json.ignore_values = flags.ignore_values;
    options.json.ignore_paths = flags.ignore_path;
    options
}

fn print_comparison(left: &str, right: &str, c: &Comparison) {
    println!("--- {left} ({} bytes)", c.left_size);
    println!("+++ {right} ({} bytes)", c.right_size);
    if c.identical {
        println!("No differences.");
        return;
    }
    if c.mode == CompareMode::Json {
        for d in &c.json {
            let show = |v: &Option<serde_json::Value>| {
                v.as_ref().map(|v| v.to_string()).unwrap_or_default()
            };
            println!(
                "{:<14} {}  {}  {}",
                match d.change {
                    JsonChange::Added => "added",
                    JsonChange::Removed => "removed",
                    JsonChange::TypeChanged => "type changed",
                    JsonChange::ValueChanged => "value changed",
                },
                d.path,
                show(&d.left),
                show(&d.right)
            );
        }
        println!("{}", plural(c.json.len() as u64, "difference"));
    } else {
        for row in &c.rows {
            let left = row
                .left
                .as_ref()
                .map(|l| l.text.as_str())
                .unwrap_or_default();
            let right = row
                .right
                .as_ref()
                .map(|l| l.text.as_str())
                .unwrap_or_default();
            match row.kind {
                DiffKind::Equal => println!("  {left}"),
                DiffKind::Removed => println!("- {left}"),
                DiffKind::Added => println!("+ {right}"),
                DiffKind::Changed => {
                    println!("- {left}");
                    println!("+ {right}");
                }
            }
        }
        println!(
            "{} changed, {} removed, {} added",
            plural(c.changed as u64, "line"),
            plural(c.removed as u64, "line"),
            plural(c.added as u64, "line")
        );
    }
    if c.cut {
        println!("Only the first MiB of each side was compared.");
    }
}

pub fn diff(project: &Path, args: DiffArgs) -> Result<()> {
    let app = open(project)?;
    let part = match args.part {
        PartArg::Request => MessagePart::Request,
        PartArg::Response => MessagePart::Response,
    };
    let side = |id: &str| -> Result<DiffSide> {
        Ok(DiffSide {
            exchange: parse_exchange_id(id)?,
            part,
        })
    };
    let redaction = if args.reveal {
        Redaction::Reveal
    } else {
        Redaction::Redact
    };
    let c = app.compare(
        &Actor::Cli,
        side(&args.left)?,
        side(&args.right)?,
        redaction,
        &options(args.compare),
    )?;
    print_comparison(&args.left, &args.right, &c);
    if c.redacted_headers > 0 {
        println!(
            "{} redacted; use --reveal to compare real values",
            plural(c.redacted_headers as u64, "header")
        );
    }
    Ok(())
}

fn read_input(path: &Path) -> Result<Vec<u8>> {
    if path.as_os_str() == "-" {
        let mut bytes = Vec::new();
        std::io::stdin().read_to_end(&mut bytes)?;
        return Ok(bytes);
    }
    std::fs::read(path).with_context(|| format!("could not read {}", path.display()))
}

pub fn compare(args: CompareArgs) -> Result<()> {
    if args.left.as_os_str() == "-" && args.right.as_os_str() == "-" {
        bail!("only one side can be read from standard input");
    }
    let (left, right) = (read_input(&args.left)?, read_input(&args.right)?);
    let c = compare_content(&left, &right, &options(args.compare))?;
    print_comparison(
        &args.left.display().to_string(),
        &args.right.display().to_string(),
        &c,
    );
    Ok(())
}

pub fn decode(args: DecodeArgs) -> Result<()> {
    let steps = args
        .steps
        .iter()
        .map(|s| s.parse::<Step>().map_err(anyhow::Error::msg))
        .collect::<Result<Vec<_>>>()?;
    let input = match (args.input, args.file) {
        (Some(text), _) => text.into_bytes(),
        (None, Some(path)) => read_input(&path)?,
        (None, None) => read_input(Path::new("-"))?,
    };
    let results = transform::run(&input, &steps);
    let mut stdout = std::io::stdout().lock();
    for (i, (step, result)) in args.steps.iter().zip(&results).enumerate() {
        for warning in &result.warnings {
            eprintln!("{step}: {warning}");
        }
        if let Some(error) = &result.error {
            bail!("{step} failed: {error}");
        }
        let last = i + 1 == results.len();
        if args.each && !last {
            writeln!(
                stdout,
                "{step}: {}",
                String::from_utf8_lossy(&result.output)
            )?;
        }
        if last {
            if args.each {
                write!(stdout, "{step}: ")?;
            }
            stdout.write_all(&result.output)?;
            if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
                writeln!(stdout)?;
            }
        }
    }
    Ok(())
}
