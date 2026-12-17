use anyhow::{ensure, Context, Result};
use clap::Parser;
use regex::{Regex, RegexBuilder};
use std::{collections::BTreeSet, env, net::SocketAddr, path::PathBuf, process::Command};
use sysinfo::System;

#[derive(Parser, Debug)]
#[command(version, arg_required_else_help = true, about = "Process selector for an existing Proxinject CLI installation")]
struct Args {
    #[arg(short = 'i', long)]
    pid: Vec<u32>,
    #[arg(short = 'n', long)]
    name: Vec<String>,
    #[arg(short = 'P', long)]
    path: Vec<String>,
    #[arg(short = 'r', long)]
    name_regexp: Vec<String>,
    #[arg(short = 'R', long)]
    path_regexp: Vec<String>,
    #[arg(short = 's', long)]
    subprocess: bool,
    #[arg(short = 'l', long)]
    enable_log: bool,
    #[arg(short = 'w', long)]
    new_console_window: bool,
    #[arg(short = 'p', long = "set-proxy", default_value = "127.0.0.1:1080")]
    proxy: SocketAddr,
    #[arg(short = 'e', long)]
    exec: Vec<String>,
    /// Print selection without starting Proxinject.
    #[arg(long)]
    dry_run: bool,
    /// Absolute path to an existing proxinjector-cli.exe.
    #[arg(long)]
    backend: Option<PathBuf>,
}

fn rules(globs: &[String], expressions: &[String]) -> Result<Vec<Regex>> {
    globs.iter().map(|g| {
        regex::escape(&g.replace('\\', "/")).replace(r"\*", ".*").replace(r"\?", ".")
    }).chain(expressions.iter().cloned()).map(|expr| {
        Ok(RegexBuilder::new(&format!("^(?:{expr})$"))
            .case_insensitive(true).build()?)
    }).collect()
}

fn matches_name(name: &str, patterns: &[Regex]) -> bool {
    let stem = if name.to_ascii_lowercase().ends_with(".exe") {
        &name[..name.len() - 4]
    } else {
        name
    };
    patterns.iter().any(|r| r.is_match(stem))
}

fn select(args: &Args) -> Result<BTreeSet<u32>> {
    let names = rules(&args.name, &args.name_regexp)?;
    let paths = rules(&args.path, &args.path_regexp)?;
    let mut sys = System::new();
    sys.refresh_processes();
    let mut ids = BTreeSet::new();
    for (pid, process) in sys.processes() {
        let id = pid.as_u32();
        if id <= 4 || id == std::process::id() {
            continue;
        }
        if args.pid.contains(&id) || matches_name(process.name(), &names)
            || process.exe().is_some_and(|path| {
                let path = path.to_string_lossy().replace('\\', "/");
                paths.iter().any(|r| r.is_match(&path))
            })
        {
            eprintln!("[info] {id}: selected {}", process.name());
            ids.insert(id);
        }
    }
    Ok(ids)
}

fn arguments(args: &Args, ids: &BTreeSet<u32>) -> Vec<String> {
    let mut out = vec!["-p".to_owned(), args.proxy.to_string()];
    for id in ids {
        out.extend(["-i".to_owned(), id.to_string()]);
    }
    for (enabled, flag) in [(args.subprocess, "-s"), (args.enable_log, "-l"), (args.new_console_window, "-w")] {
        if enabled {
            out.push(flag.to_owned());
        }
    }
    for exe in &args.exec {
        out.extend(["-e".to_owned(), exe.clone()]);
    }
    out
}

fn main() -> Result<()> {
    let args = Args::parse();
    let ids = select(&args)?;
    ensure!(!ids.is_empty() || !args.exec.is_empty(), "no matching process; start the application first");
    let params = arguments(&args, &ids);
    if args.dry_run {
        println!("{params:?}");
        return Ok(());
    }
    let backend = args.backend.or_else(|| env::var_os("MYPROXY_BACKEND").map(PathBuf::from))
        .unwrap_or(env::current_exe()?.with_file_name("proxinjector-cli.exe"));
    ensure!(backend.is_absolute() && backend.is_file(),
        "set MYPROXY_BACKEND to the absolute path of proxinjector-cli.exe");
    ensure!(backend.canonicalize()? != env::current_exe()?.canonicalize()?, "recursive backend");
    eprintln!("[info] using {}", backend.display());
    let status = Command::new(&backend).args(params).status().context("start Proxinject CLI")?;
    ensure!(status.success(), "Proxinject exited with {status}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magpie() {
        let args = Args::parse_from(["myproxy", "-n", "magpie", "-p", "127.0.0.1:7890", "-s"]);
        let names = rules(&args.name, &[]).unwrap();
        assert!(matches_name("Magpie.EXE", &names));
        assert!(!matches_name("MagpieHelper.exe", &names));
        assert_eq!(arguments(&args, &BTreeSet::from([34800])), ["-p", "127.0.0.1:7890", "-i", "34800", "-s"]);
    }

    #[test]
    fn patterns() {
        assert!(matches_name("Python.exe", &rules(&["py??on".into()], &[]).unwrap()));
        assert!(rules(&[r"C:\Apps\*.exe".into()], &[]).unwrap()[0].is_match("c:/apps/foo.exe"));
        assert!(rules(&[], &["[".into()]).is_err());
    }
}
