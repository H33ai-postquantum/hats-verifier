//! HATS Verifier CLI — `hats verify bundle.json`
//!
//! One command. Full governance bundle verification.

mod types;
mod verifier;

use clap::{Parser, Subcommand};
use colored::Colorize;
use std::fs;

#[derive(Parser)]
#[command(
    name = "hats",
    version,
    about = "HATS governance bundle verifier",
    long_about = "Verify HATS governance bundles against the H33 AI Trust Standard.\n\
                  20 verification checks. Deterministic replay. Conformance testing.\n\
                  https://h33.ai/standard/"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Verify a HATS governance bundle
    Verify {
        /// Path to the bundle JSON file
        bundle: String,

        /// Output format: human, json, or summary
        #[arg(long, default_value = "human")]
        format: String,

        /// Save verification result to file
        #[arg(long)]
        output: Option<String>,
    },

    /// Run all test vectors and report conformance
    Conformance {
        /// Path to the test-vectors directory
        #[arg(long, default_value = "test-vectors")]
        vectors: String,
    },

    /// Show verifier version and capabilities
    Info,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Verify {
            bundle,
            format,
            output,
        } => {
            let content = fs::read_to_string(&bundle)
                .map_err(|e| anyhow::anyhow!("Failed to read {}: {}", bundle, e))?;

            let parsed: types::GovernanceBundle = serde_json::from_str(&content)
                .map_err(|e| anyhow::anyhow!("Failed to parse bundle: {}", e))?;

            let result = verifier::verify(&parsed);

            match format.as_str() {
                "json" => {
                    let json = serde_json::to_string_pretty(&result)?;
                    println!("{}", json);
                    if let Some(path) = output {
                        fs::write(&path, &json)?;
                        eprintln!("Result saved to {}", path);
                    }
                }
                "summary" => {
                    print_summary(&result);
                }
                _ => {
                    print_human(&result, &bundle);
                    if let Some(path) = output {
                        let json = serde_json::to_string_pretty(&result)?;
                        fs::write(&path, &json)?;
                        eprintln!("\nResult saved to {}", path);
                    }
                }
            }

            std::process::exit(if result.valid { 0 } else { 1 });
        }

        Commands::Conformance { vectors } => {
            run_conformance(&vectors)?;
        }

        Commands::Info => {
            println!("HATS Verifier v{}", env!("CARGO_PKG_VERSION"));
            println!("Conformance level: Level 1 (Verifier)");
            println!("Checks: 20 (HATS-V-001 through HATS-V-020)");
            println!("Hash profiles: sha3-256, blake3, poseidon");
            println!("Spec: hats-governance-spec-v1.md");
            println!("https://h33.ai/standard/");
        }
    }

    Ok(())
}

fn print_human(result: &types::VerificationResult, bundle_path: &str) {
    println!();
    if result.valid {
        println!(
            "  {} {}",
            "VALID".green().bold(),
            "— All checks passed".green()
        );
    } else {
        println!(
            "  {} {}",
            "INVALID".red().bold(),
            "— Verification failed".red()
        );
    }

    println!();
    println!("  Bundle:     {}", bundle_path);
    println!(
        "  Nodes:      {}",
        result.node_count.unwrap_or(0)
    );
    println!(
        "  Checks:     {} passed, {} failed, {} warned",
        result.checks_passed.to_string().green(),
        if result.checks_failed > 0 {
            result.checks_failed.to_string().red().to_string()
        } else {
            "0".to_string()
        },
        result.checks_warned
    );

    if let Some(ref root) = result.graph_root_hash {
        println!("  Graph root: {}", &root[..16]);
    }
    if let Some(ref merkle) = result.merkle_root {
        println!("  Merkle:     {}", &merkle[..16]);
    }
    if let Some(us) = result.duration_us {
        println!("  Duration:   {}µs", us);
    }

    if !result.failures.is_empty() {
        println!();
        println!("  {}", "Failures:".red().bold());
        for f in &result.failures {
            let node = f.node_id.as_deref().unwrap_or("-");
            println!("    {} [{}] {}", f.check_id.red(), node, f.reason);
        }
    }

    if !result.warnings.is_empty() {
        println!();
        println!("  {}", "Warnings:".yellow().bold());
        for w in &result.warnings {
            let node = w.node_id.as_deref().unwrap_or("-");
            println!("    {} [{}] {}", w.check_id.yellow(), node, w.reason);
        }
    }

    println!();
}

fn print_summary(result: &types::VerificationResult) {
    if result.valid {
        println!("VALID");
    } else {
        println!("INVALID");
        for f in &result.failures {
            println!("  {}: {}", f.check_id, f.reason);
        }
    }
}

fn run_conformance(vectors_dir: &str) -> anyhow::Result<()> {
    println!();
    println!("  HATS Conformance Test Suite");
    println!("  {}", "=".repeat(40));
    println!();

    let mut pass = 0u32;
    let mut fail = 0u32;

    let mut entries: Vec<_> = fs::read_dir(vectors_dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let dir = entry.path();
        let name = dir.file_name().unwrap().to_string_lossy().to_string();
        let bundle_path = dir.join("bundle.json");
        let expected_path = dir.join("expected-result.json");

        if !bundle_path.exists() || !expected_path.exists() {
            continue;
        }

        let bundle_str = fs::read_to_string(&bundle_path)?;
        let expected_str = fs::read_to_string(&expected_path)?;
        let expected: serde_json::Value = serde_json::from_str(&expected_str)?;

        let expected_valid = expected["valid"].as_bool().unwrap_or(false);

        match serde_json::from_str::<types::GovernanceBundle>(&bundle_str) {
            Ok(bundle) => {
                let result = verifier::verify(&bundle);
                if result.valid == expected_valid {
                    println!("  {} {}", "PASS".green(), name);
                    pass += 1;
                } else {
                    println!(
                        "  {} {} (expected valid={}, got valid={})",
                        "FAIL".red(),
                        name,
                        expected_valid,
                        result.valid
                    );
                    for f in &result.failures {
                        println!("       {}: {}", f.check_id, f.reason);
                    }
                    fail += 1;
                }
            }
            Err(e) => {
                // Parse failure — if expected invalid, that's acceptable
                if !expected_valid {
                    println!("  {} {} (parse error, expected invalid)", "PASS".green(), name);
                    pass += 1;
                } else {
                    println!("  {} {} (parse error: {})", "FAIL".red(), name, e);
                    fail += 1;
                }
            }
        }
    }

    println!();
    println!("  {}", "=".repeat(40));
    println!("  PASS: {}  FAIL: {}", pass, fail);

    if fail == 0 {
        println!(
            "  {}",
            "HATS Level 1 Conformance: PASSED".green().bold()
        );
    } else {
        println!("  {}", "Conformance: FAILED".red().bold());
    }

    println!();
    Ok(())
}
