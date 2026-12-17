//! Loopback server that injected processes connect back to.
//!
//! Mirrors `src/injector/server.hpp` and `src/injector/injector_cli.hpp` of
//! PragmaTwice/proxinject.

#![cfg(windows)]

use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

use anyhow::{Context, Result};

use crate::{proto, win};

/// Shared injector state, equivalent to `injector_server`.
pub struct Server {
    pub port: u16,
    config: Mutex<proto::InjectorConfig>,
    /// Live injectee connections by PID, used for config broadcasts.
    sessions: Mutex<HashMap<u32, TcpStream>>,
    /// Set once any process was injected successfully.
    injected_any: AtomicBool,
}

fn timestamp() -> String {
    // Times are printed in UTC to stay independent of the host time zone.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as i64;
    let millis = now.subsec_millis();
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (hour, minute, second) = (rem / 3600, rem % 3600 / 60, rem % 60);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{millis:03}")
}

/// Converts days since the Unix epoch to a proleptic Gregorian date.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Prints an informational line in the reference CLI's format.
pub fn info(message: &str) {
    println!("[{}] [info] {message}", timestamp());
}

/// Prints an error line in the reference CLI's format.
pub fn error(message: &str) {
    eprintln!("[{}] [error] {message}", timestamp());
}

impl Server {
    /// Binds a loopback port and starts the accept loop on a background thread.
    pub fn bind() -> Result<Arc<Self>> {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .context("bind loopback injection port")?;
        let port = listener.local_addr()?.port();
        let server = Arc::new(Self {
            port,
            config: Mutex::new(proto::InjectorConfig::default()),
            sessions: Mutex::new(HashMap::new()),
            injected_any: AtomicBool::new(false),
        });
        let acceptor = Arc::clone(&server);
        std::thread::spawn(move || acceptor.accept_loop(listener));
        Ok(server)
    }

    fn accept_loop(self: Arc<Self>, listener: TcpListener) {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    let server = Arc::clone(&self);
                    std::thread::spawn(move || server.serve(stream));
                }
                Err(err) => error(&format!("accept failed: {err}")),
            }
        }
    }

    fn config_snapshot(&self) -> proto::InjectorConfig {
        self.config.lock().unwrap().clone()
    }

    /// Stores the config and pushes it to every connected injectee.
    fn set_config<F>(&self, update: F)
    where
        F: FnOnce(&mut proto::InjectorConfig),
    {
        let payload = {
            let mut config = self.config.lock().unwrap();
            update(&mut config);
            proto::encode_config_message(&config)
        };
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|pid, stream| match write_message(stream, &payload) {
            Ok(()) => true,
            Err(err) => {
                error(&format!("{pid}: config broadcast failed: {err}"));
                false
            }
        });
    }

    pub fn set_proxy(&self, proxy: proto::IpAddr) {
        self.set_config(|config| config.proxy = Some(proxy));
    }

    pub fn enable_log(&self, enable: bool) {
        self.set_config(|config| config.log = enable);
    }

    pub fn enable_subprocess(&self, enable: bool) {
        self.set_config(|config| config.subprocess = enable);
    }

    /// Injects the injectee into `pid`; returns whether it was started.
    pub fn inject(&self, pid: u32) -> bool {
        if pid <= 4 {
            return false;
        }
        if self.sessions.lock().unwrap().contains_key(&pid) {
            return false;
        }
        match win::inject(pid, self.port) {
            Ok(()) => {
                self.injected_any.store(true, Ordering::SeqCst);
                true
            }
            Err(err) => {
                error(&format!("{pid}: injection failed: {err:#}"));
                false
            }
        }
    }

    pub fn has_injected(&self) -> bool {
        self.injected_any.load(Ordering::SeqCst)
    }

    /// Number of injectees currently connected back to this server.
    pub fn live_sessions(&self) -> usize {
        self.sessions.lock().map(|s| s.len()).unwrap_or(0)
    }

    fn serve(&self, mut stream: TcpStream) {
        let _ = stream.set_nodelay(true);
        let mut pid = 0u32;
        loop {
            let message = match read_message(&mut stream) {
                Ok(Some(message)) => message,
                Ok(None) => break,
                Err(err) => {
                    error(&format!("{pid}: receive failed: {err}"));
                    break;
                }
            };
            let event = match proto::InjecteeEvent::decode(&message) {
                Ok(event) => event,
                Err(err) => {
                    error(&format!("{pid}: bad message: {err}"));
                    break;
                }
            };
            match event {
                proto::InjecteeEvent::Pid(value) => {
                    pid = value;
                    info(&format!("{pid}: established injectee connection"));
                    if let Ok(mut sessions) = self.sessions.lock() {
                        if let Ok(clone) = stream.try_clone() {
                            sessions.insert(pid, clone);
                        }
                    }
                    let config = self.config_snapshot();
                    let payload = proto::encode_config_message(&config);
                    if let Err(err) = write_message(&mut stream, &payload) {
                        error(&format!("{pid}: config send failed: {err}"));
                        break;
                    }
                    if config.subprocess {
                        self.inject_children(pid);
                    }
                }
                proto::InjecteeEvent::Connect(connect) => {
                    let addr = connect
                        .addr
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| "unknown".into());
                    match connect.proxy {
                        Some(proxy) => info(&format!(
                            "{pid}: {} {addr} via {proxy}",
                            connect.syscall
                        )),
                        None => info(&format!("{pid}: {} {addr}", connect.syscall)),
                    }
                }
                proto::InjecteeEvent::SubPid(child) => {
                    let injected = self.inject(child);
                    if injected {
                        info(&format!("{child}: injected"));
                    }
                }
            }
        }
        if self
            .sessions
            .lock()
            .map(|mut sessions| sessions.remove(&pid).is_some())
            .unwrap_or(false)
        {
            info(&format!("{pid}: closed"));
        }
    }

    fn inject_children(&self, pid: u32) {
        if let Ok(children) = win::children(pid) {
            for child in children {
                if self.inject(child) {
                    info(&format!("{child}: injected"));
                }
            }
        }
    }
}

fn write_message(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
    let len = (payload.len() as i32).to_le_bytes();
    stream.write_all(&len)?;
    stream.write_all(payload)?;
    stream.flush()
}

fn read_message(stream: &mut TcpStream) -> Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match stream.read_exact(&mut len) {
        Ok(()) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            return Ok(None)
        }
        Err(err) => return Err(err).context("read message length"),
    }
    let len = i32::from_le_bytes(len);
    anyhow::ensure!((0..=16 << 20).contains(&len), "invalid message length {len}");
    let mut payload = vec![0u8; len as usize];
    stream.read_exact(&mut payload).context("read message body")?;
    Ok(Some(payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_581), (2026, 5, 9));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
    }
}
