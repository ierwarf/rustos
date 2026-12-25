//! CLI entry point for `mutation-ast`.

use std::env;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use mutation_ast::ast::ParsedFile;
use mutation_ast::selector::{
    CheckPatchRequest, InferRequest, ResolveRequest, check_patch_batch, check_patch_syntax,
    infer_batch, infer_in_file, resolve_batch, resolve_in_file,
};
use serde::Serialize;

const USAGE: &str = "\
usage: mutation-ast <subcommand> [--root <dir>]

subcommands:
  resolve-batch  Read JSON array of AST selectors from stdin; emit resolved spans JSON array on stdout.
  infer-batch    Read JSON array of legacy find/replace entries from stdin; emit inferred selectors on stdout.
  check-patch    Read JSON array of patches from stdin; validate resulting Rust syntax with syn::parse_file.
  self-test      Run built-in structural AST anchor smoke checks and emit JSON summary.
";

#[derive(Serialize)]
struct SelfTestResult {
    ok: bool,
    checks: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprint!("{USAGE}");
        return ExitCode::FAILURE;
    };
    if cmd == "-h" || cmd == "--help" {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let mut root = PathBuf::from(".");
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--root" => match args.next() {
                Some(value) => root = PathBuf::from(value),
                None => {
                    eprintln!("error: --root requires a directory path");
                    return ExitCode::FAILURE;
                }
            },
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("error: unknown argument {other:?}\n{USAGE}");
                return ExitCode::FAILURE;
            }
        }
    }

    let result = match cmd.as_str() {
        "resolve-batch" => run_resolve_batch(root),
        "infer-batch" => run_infer_batch(root),
        "check-patch" => run_check_patch(root),
        "self-test" => run_self_test(),
        other => {
            eprintln!("error: unknown subcommand {other:?}\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn read_stdin() -> Result<String, String> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|err| format!("failed reading stdin: {err}"))?;
    Ok(buf)
}

fn emit_json(value: &impl Serialize) -> Result<(), String> {
    let json = serde_json::to_string_pretty(value)
        .map_err(|err| format!("failed serializing JSON output: {err}"))?;
    println!("{json}");
    Ok(())
}

fn run_resolve_batch(root: PathBuf) -> Result<(), String> {
    let input = read_stdin()?;
    let requests: Vec<ResolveRequest> = serde_json::from_str(&input)
        .map_err(|err| format!("invalid resolve-batch JSON input: {err}"))?;
    let responses = resolve_batch(root, requests);
    emit_json(&responses)
}

fn run_infer_batch(root: PathBuf) -> Result<(), String> {
    let input = read_stdin()?;
    let requests: Vec<InferRequest> = serde_json::from_str(&input)
        .map_err(|err| format!("invalid infer-batch JSON input: {err}"))?;
    let responses = infer_batch(root, requests);
    emit_json(&responses)
}

fn run_check_patch(root: PathBuf) -> Result<(), String> {
    let input = read_stdin()?;
    let requests: Vec<CheckPatchRequest> = serde_json::from_str(&input)
        .map_err(|err| format!("invalid check-patch JSON input: {err}"))?;
    let responses = check_patch_batch(root, requests);
    emit_json(&responses)
}

fn run_self_test() -> Result<(), String> {
    let run = || -> Result<usize, String> {
        let mut checks = 0usize;
        let src_a = "// 한글 🚀\nfn target(x: u32) -> bool { if x > 1 { true } else { false } }\n";
        let src_b = "/// new doc\nfn extra() {}\nfn target( x : u32 ) -> bool { /* c */ if x > 1 { true } else { false } }\n";
        let pa = ParsedFile::parse(src_a.to_string()).map_err(|e| e.to_string())?;
        let pb = ParsedFile::parse(src_b.to_string()).map_err(|e| e.to_string())?;
        let inf = infer_in_file(&pa, "x > 1", "1", None).map_err(|e| e.to_string())?;
        checks += 1;
        let ra = resolve_in_file(&pa, &inf.scope, &inf.kind, &inf.match_tokens, &inf.occurrence, None)
            .map_err(|e| e.to_string())?;
        let rb = resolve_in_file(&pb, &inf.scope, &inf.kind, &inf.match_tokens, &inf.occurrence, None)
            .map_err(|e| e.to_string())?;
        if ra.context_sha256 != rb.context_sha256 {
            return Err("context_sha256 drifted across comment/doc/whitespace change".to_string());
        }
        checks += 1;
        if &src_a[ra.start_byte..ra.end_byte] != "x > 1" {
            return Err("UTF-8 byte offset mismatch".to_string());
        }
        checks += 1;
        check_patch_syntax(src_a, ra.start_byte, ra.end_byte, "x >= 1")
            .map_err(|e| e.to_string())?;
        checks += 1;
        Ok(checks)
    };
    match run() {
        Ok(checks) => emit_json(&SelfTestResult {
            ok: true,
            checks,
            error: None,
        }),
        Err(err) => {
            emit_json(&SelfTestResult {
                ok: false,
                checks: 0,
                error: Some(err.clone()),
            })?;
            Err(err)
        }
    }
}
