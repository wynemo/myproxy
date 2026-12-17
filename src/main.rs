//! A self-contained reimplementation of the Proxinject CLI in Rust.
//!
//! The command line and behaviour follow PragmaTwice/proxinject's
//! `proxinjector-cli`: select processes, inject `proxinjectee.dll` into them, and
//! hand each one a SOCKS5 proxy through the loopback injector protocol.

#[cfg(windows)]
mod proto;
#[cfg(windows)]
mod server;
#[cfg(windows)]
mod win;

use anyhow::{ensure, Result};
use clap::Parser;
#[cfg(windows)]
use regex::{Regex, RegexBuilder};
#[cfg(windows)]
use std::collections::BTreeSet;
#[cfg(windows)]
use std::net::IpAddr as StdIpAddr;

/// Injection port and config handling live in the Windows binary only.
#[derive(Parser, Debug)]
#[command(
    name = "myproxy",
    version,
    about = "A socks5 proxy injection tool for Windows: just select some processes and make them proxy-able!",
    after_help = "Please visit https://github.com/PragmaTwice/proxinject for more information."
)]
pub struct Args {
    /// pid of a process to inject proxy (integer)
    #[arg(short = 'i', long = "pid")]
    pub pid: Vec<u32>,
    /// short filename of a process with wildcard matching (without directory and file extension)
    #[arg(short = 'n', long = "name")]
    pub name: Vec<String>,
    /// full filename of a process with wildcard matching (with directory and file extension)
    #[arg(short = 'P', long = "path")]
    pub path: Vec<String>,
    /// regular expression for short filename of a process (without directory and file extension)
    #[arg(short = 'r', long = "name-regexp")]
    pub name_regexp: Vec<String>,
    /// regular expression for full filename of a process (with directory and file extension)
    #[arg(short = 'R', long = "path-regexp")]
    pub path_regexp: Vec<String>,
    /// command line started with an executable to create a new process and inject proxy
    #[arg(short = 'e', long = "exec")]
    pub exec: Vec<String>,
    /// enable logging for network connections
    #[arg(short = 'l', long = "enable-log")]
    pub enable_log: bool,
    /// set a proxy address for network connections
    #[arg(short = 'p', long = "set-proxy", default_value = "127.0.0.1:1080")]
    pub proxy: String,
    /// create a new console window while a new console process is executed in -e
    #[arg(short = 'w', long = "new-console-window")]
    pub new_console_window: bool,
    /// inject subprocesses created by these already injected processes
    #[arg(short = 's', long = "subprocess")]
    pub subprocess: bool,
    /// print the matched processes and exit without injecting
    #[arg(long)]
    pub dry_run: bool,
}

#[cfg(windows)]
mod app {
    use super::*;

    /// Parses the `-p` value, which may be an IPv4/IPv6 literal or a domain.
    pub fn parse_proxy(value: &str) -> Result<proto::IpAddr> {
        let value = value.trim();
        let (host, port) = value
            .rsplit_once(':')
            .ok_or_else(|| anyhow::anyhow!("proxy address must be HOST:PORT, got {value:?}"))?;
        let port: u16 = port
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid port in {value:?}"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        Ok(match host.parse::<StdIpAddr>()? {
            StdIpAddr::V4(v4) => proto::IpAddr::V4(v4.octets(), port),
            StdIpAddr::V6(v6) => proto::IpAddr::V6(v6.octets(), port),
        })
    }

    /// Compiles wildcard and regexp patterns into case-insensitive anchored regexes.
    pub fn rules(globs: &[String], expressions: &[String]) -> Result<Vec<Regex>> {
        globs
            .iter()
            .map(|glob| {
                // Wildcards are matched against `/`-normalised paths, as in the reference CLI.
                let escaped = regex::escape(&glob.replace('\\', "/"))
                    .replace(r"\*", ".*")
                    .replace(r"\?", ".");
                format!("^(?:{escaped})$")
            })
            .chain(expressions.iter().cloned())
            .map(|expr| {
                Ok(RegexBuilder::new(&format!("^(?:{expr})$"))
                    .case_insensitive(true)
                    .build()?)
            })
            .collect()
    }

    pub fn matches_name(name: &str, patterns: &[Regex]) -> bool {
        patterns.iter().any(|pattern| pattern.is_match(name))
    }

    /// Collects processes that match any rule, skipping the CLI itself.
    pub fn select(args: &Args) -> Result<BTreeSet<u32>> {
        let names = rules(&args.name, &args.name_regexp)?;
        let paths = rules(&args.path, &args.path_regexp)?;
        let self_pid = std::process::id();
        let mut selected = BTreeSet::new();
        for entry in win::snapshot()? {
            if entry.pid <= 4 || entry.pid == self_pid {
                continue;
            }
            let by_name = matches_name(entry.stem(), &names);
            let by_path = if paths.is_empty() {
                false
            } else {
                win::image_path(entry.pid).is_some_and(|path| {
                    let path = path.to_string_lossy().replace('\\', "/");
                    matches_name(&path, &paths)
                })
            };
            if args.pid.contains(&entry.pid) || by_name || by_path {
                server::info(&format!("{}: selected {}", entry.pid, entry.name));
                selected.insert(entry.pid);
            }
        }
        Ok(selected)
    }

    pub fn run(args: Args) -> Result<()> {
        // The reference CLI requires at least one PID, name or exec selector.
        ensure!(
            !args.pid.is_empty() || !args.name.is_empty() || !args.exec.is_empty(),
            "Expected at least one of `-i`, `-n` or `-e`"
        );
        let proxy = parse_proxy(&args.proxy)?;

        if args.dry_run {
            let selected = select(&args)?;
            for pid in &selected {
                println!("{pid}");
            }
            ensure!(
                !selected.is_empty() || !args.exec.is_empty(),
                "no matching process; start the application first"
            );
            println!(
                "would inject {} with proxy {proxy}{}{}",
                selected.len(),
                if args.subprocess { " (subprocess)" } else { "" },
                if args.enable_log { " (log)" } else { "" }
            );
            return Ok(());
        }

        let server = server::Server::bind()?;
        server::info(&format!("connection port is set to {}", server.port));

        if args.enable_log {
            server.enable_log(true);
            server::info("logging enabled");
        }
        if args.subprocess {
            server.enable_subprocess(true);
            server::info("subprocess injection enabled");
        }
        server::info(&format!("proxy address set to {proxy}"));
        server.set_proxy(proxy);

        for pid in &args.pid {
            if *pid > 0 && server.inject(*pid) {
                server::info(&format!("{pid}: injected"));
            }
        }

        let selected = select(&args)?;
        for pid in &selected {
            if server.inject(*pid) {
                server::info(&format!("{pid}: injected"));
            }
        }

        for command in &args.exec {
            let pid = win::create_process(command, args.new_console_window)?;
            if server.inject(pid) {
                server::info(&format!("{pid}: injected"));
            }
        }

        if !server.has_injected() {
            server::info("no process has been injected, exit");
            return Ok(());
        }

        // Give the injectees time to connect back before treating an empty
        // session set as "all processes have exited".
        let mut idle_since = std::time::Instant::now();
        loop {
            std::thread::sleep(std::time::Duration::from_millis(200));
            if server.live_sessions() > 0 {
                idle_since = std::time::Instant::now();
                continue;
            }
            if idle_since.elapsed() > std::time::Duration::from_secs(10) {
                server::info("all processes have been exited, exit");
                return Ok(());
            }
        }
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    #[cfg(windows)]
    {
        app::run(args)
    }
    #[cfg(not(windows))]
    {
        let _ = args;
        anyhow::bail!("myproxy only injects into Windows processes")
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn wildcard_and_regexp_rules() {
        let names = app::rules(&["py??on".into()], &[]).unwrap();
        assert!(app::matches_name("Python", &names));
        assert!(!app::matches_name("Python3", &names));

        let paths = app::rules(&[r"C:\Apps\*.exe".into()], &[]).unwrap();
        assert!(app::matches_name("c:/apps/foo.exe", &paths));

        let regexes = app::rules(&[], &["py.*|exp.*".into()]).unwrap();
        assert!(app::matches_name("Expression", &regexes));
        assert!(app::rules(&[], &["[".into()]).is_err());
    }

    #[test]
    fn proxy_parsing() {
        assert_eq!(
            app::parse_proxy("127.0.0.1:7890").unwrap(),
            proto::IpAddr::V4([127, 0, 0, 1], 7890)
        );
        assert_eq!(
            app::parse_proxy("[::1]:1080").unwrap(),
            proto::IpAddr::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 1080)
        );
        assert!(app::parse_proxy("127.0.0.1").is_err());
        assert!(app::parse_proxy("127.0.0.1:http").is_err());
    }

    #[test]
    fn cli_matches_reference_flags() {
        let args = Args::parse_from([
            "myproxy", "-n", "magpie", "-p", "127.0.0.1:7890", "-s", "-l", "-i", "42",
        ]);
        assert_eq!(args.name, ["magpie"]);
        assert_eq!(args.pid, [42]);
        assert!(args.subprocess && args.enable_log);
        assert!(!args.new_console_window);
        assert_eq!(args.proxy, "127.0.0.1:7890");
    }

    #[test]
    fn process_name_stem() {
        let entry = win::ProcessEntry {
            pid: 1,
            parent: 0,
            name: "Magpie.EXE".into(),
        };
        assert_eq!(entry.stem(), "Magpie");
        let other = win::ProcessEntry {
            pid: 2,
            parent: 0,
            name: "svchost".into(),
        };
        assert_eq!(other.stem(), "svchost");
    }
}
