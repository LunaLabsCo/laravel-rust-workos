//! `cargo xtask matrix`: runs the CI feature matrix (.github/workflows/ci.yml) locally.
//!
//! `cargo xtask matrix --list` prints the rows without running them.

use std::process::{Command, ExitCode};

/// The docs.rs feature list (Cargo.toml `[package.metadata.docs.rs]`).
const DOCS_FEATURES: &str = "session-laravel,session-sealed,store-memory,store-workos,store-db,store-model,sqlite,webhooks,signin,testing";

const GUARD_NO_SESSION: &str = "enable `session-laravel` (default) or `session-sealed`";
const GUARD_NO_STORE: &str = "`session-laravel` needs a user store";

enum Expect {
    Success,
    /// The command must fail, and its output must contain this text.
    FailWith(&'static str),
}

struct Row {
    name: &'static str,
    args: Vec<&'static str>,
    expect: Expect,
}

fn rows() -> Vec<Row> {
    let row = |name, args: &[&'static str]| Row {
        name,
        args: args.to_vec(),
        expect: Expect::Success,
    };
    let tests = |name, features: &'static str| Row {
        name,
        args: vec!["test", "--no-default-features", "--features", features],
        expect: Expect::Success,
    };
    vec![
        row("fmt", &["fmt", "--all", "--check"]),
        row(
            "clippy",
            &[
                "clippy",
                "--all-targets",
                "--features",
                DOCS_FEATURES,
                "--",
                "-D",
                "warnings",
            ],
        ),
        row(
            "feature powerset",
            &[
                "hack",
                "check",
                "--feature-powerset",
                "--depth",
                "2",
                "--at-least-one-of",
                "session-laravel,session-sealed",
                "--at-least-one-of",
                "store-memory,store-workos,store-db,store-model",
                "--features",
                "sqlite",
                "--exclude-features",
                "postgres,mysql",
            ],
        ),
        row(
            "sealed-only",
            &[
                "check",
                "--no-default-features",
                "--features",
                "session-sealed",
            ],
        ),
        Row {
            name: "guard: no session mode",
            args: vec!["check", "--no-default-features"],
            expect: Expect::FailWith(GUARD_NO_SESSION),
        },
        Row {
            name: "guard: session-laravel without a store",
            args: vec![
                "check",
                "--no-default-features",
                "--features",
                "session-laravel",
            ],
            expect: Expect::FailWith(GUARD_NO_STORE),
        },
        Row {
            name: "tests (a) default + testing",
            args: vec!["test", "--features", "testing"],
            expect: Expect::Success,
        },
        tests("tests (b) memory", "session-laravel,store-memory,testing"),
        tests(
            "tests (c) db",
            "session-laravel,store-db,sqlite,testing,webhooks",
        ),
        tests(
            "tests (d) model",
            "session-laravel,store-model,sqlite,testing,webhooks",
        ),
        tests("tests (e) sealed", "session-sealed,testing,webhooks"),
        tests(
            "tests (g) signin",
            "session-laravel,store-memory,signin,testing",
        ),
        row(
            "signin without testing",
            &[
                "check",
                "--no-default-features",
                "--features",
                "signin,store-workos",
            ],
        ),
        tests("tests (f) docs.rs list", DOCS_FEATURES),
        row("docs", &["doc", "--no-deps", "--features", DOCS_FEATURES]),
        Row {
            name: "dependency shape: no reqwest 0.12",
            args: vec!["tree", "--features", DOCS_FEATURES, "-i", "reqwest@0.12"],
            expect: Expect::FailWith("did not match any packages"),
        },
        row("example app", &["test", "-p", "demo"]),
    ]
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("matrix") => matrix(args.iter().any(|a| a == "--list")),
        _ => {
            eprintln!("usage: cargo xtask matrix [--list]");
            ExitCode::FAILURE
        }
    }
}

fn matrix(list_only: bool) -> ExitCode {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let mut failed = Vec::new();

    for row in rows() {
        println!("==> {}: cargo {}", row.name, row.args.join(" "));
        if list_only {
            continue;
        }
        let mut command = Command::new(&cargo);
        command.args(&row.args);
        if row.args.first() == Some(&"doc") {
            // As CI's docs job: broken or private intra-doc links fail.
            command.env("RUSTDOCFLAGS", "-D warnings");
        }
        let output = match command.output() {
            Ok(output) => output,
            Err(error) => {
                eprintln!("    could not run cargo: {error}");
                failed.push(row.name);
                continue;
            }
        };
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let ok = match row.expect {
            Expect::Success => output.status.success(),
            Expect::FailWith(message) => !output.status.success() && text.contains(message),
        };
        if ok {
            println!("    ok");
        } else {
            eprintln!("{text}");
            eprintln!("    FAILED");
            failed.push(row.name);
        }
    }

    if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        eprintln!("failed rows: {}", failed.join(", "));
        ExitCode::FAILURE
    }
}
