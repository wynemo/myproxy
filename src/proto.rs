//! Minimal protobuf wire codec for the Proxinject injector protocol.
//!
//! Field numbers and wire types mirror `src/common/schema.hpp` of
//! PragmaTwice/proxinject (protopuf definitions). Messages are framed with a
//! little-endian `i32` length prefix, as in `src/common/async_io.hpp`.

/// A single decoded field value, keyed by field number.
#[derive(Debug, Clone, PartialEq)]
pub enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

/// Decoded message: a flat list of (field number, value) pairs.
#[derive(Debug, Default, Clone)]
pub struct Message<'a> {
    fields: Vec<(u32, Value<'a>)>,
}

impl<'a> Message<'a> {
    pub fn decode(mut buf: &'a [u8]) -> anyhow::Result<Self> {
        let mut fields = Vec::new();
        while !buf.is_empty() {
            let (key, rest) = read_varint(buf).ok_or_else(|| anyhow::anyhow!("truncated field key"))?;
            buf = rest;
            let number = (key >> 3) as u32;
            if number == 0 {
                anyhow::bail!("field number 0");
            }
            match key & 0b111 {
                0 => {
                    let (v, rest) = read_varint(buf).ok_or_else(|| anyhow::anyhow!("truncated varint"))?;
                    buf = rest;
                    fields.push((number, Value::Varint(v)));
                }
                1 => {
                    if buf.len() < 8 {
                        anyhow::bail!("truncated fixed64");
                    }
                    buf = &buf[8..];
                }
                2 => {
                    let (len, rest) = read_varint(buf).ok_or_else(|| anyhow::anyhow!("truncated length"))?;
                    let len = len as usize;
                    if rest.len() < len {
                        anyhow::bail!("truncated length-delimited field");
                    }
                    fields.push((number, Value::Bytes(&rest[..len])));
                    buf = &rest[len..];
                }
                5 => {
                    if buf.len() < 4 {
                        anyhow::bail!("truncated fixed32");
                    }
                    buf = &buf[4..];
                }
                other => anyhow::bail!("unsupported wire type {other}"),
            }
        }
        Ok(Self { fields })
    }

    pub fn varint(&self, number: u32) -> Option<u64> {
        self.fields.iter().find(|(n, _)| *n == number).and_then(|(_, v)| match v {
            Value::Varint(v) => Some(*v),
            _ => None,
        })
    }

    pub fn bytes(&self, number: u32) -> Option<&'a [u8]> {
        self.fields.iter().find(|(n, _)| *n == number).and_then(|(_, v)| match v {
            Value::Bytes(v) => Some(*v),
            _ => None,
        })
    }

    /// Decode a nested message field.
    pub fn message(&self, number: u32) -> anyhow::Result<Option<Message<'a>>> {
        match self.bytes(number) {
            Some(raw) => Ok(Some(Message::decode(raw)?)),
            None => Ok(None),
        }
    }

    pub fn string(&self, number: u32) -> Option<std::borrow::Cow<'a, str>> {
        self.bytes(number).map(String::from_utf8_lossy)
    }
}

/// Reads a base-128 varint, returning the value and remaining bytes.
pub fn read_varint(buf: &[u8]) -> Option<(u64, &[u8])> {
    let mut value = 0u64;
    let mut shift = 0;
    for (i, &byte) in buf.iter().enumerate() {
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some((value, &buf[i + 1..]));
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

pub fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn write_key(out: &mut Vec<u8>, number: u32, wire_type: u8) {
    write_varint(out, u64::from((number << 3) | u32::from(wire_type)));
}

fn write_uint(out: &mut Vec<u8>, number: u32, value: u64) {
    write_key(out, number, 0);
    write_varint(out, value);
}

fn write_bytes(out: &mut Vec<u8>, number: u32, value: &[u8]) {
    write_key(out, number, 2);
    write_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

/// An IPv4/IPv6/domain endpoint, schema `IpAddr`.
///
/// Field 1: `v4_addr` (uint32, network byte order as big-endian integer),
/// field 2: `v6_addr` (bytes), field 3: `port` (uint32), field 4: `domain`.
#[derive(Debug, Clone, PartialEq)]
pub enum IpAddr {
    V4([u8; 4], u16),
    V6([u8; 16], u16),
    Domain(String, u16),
}

impl IpAddr {
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut nested = Vec::new();
        match self {
            IpAddr::V4(addr, port) => {
                write_uint(&mut nested, 1, u32::from_be_bytes(*addr) as u64);
                write_uint(&mut nested, 3, u64::from(*port));
            }
            IpAddr::V6(addr, port) => {
                write_bytes(&mut nested, 2, addr);
                write_uint(&mut nested, 3, u64::from(*port));
            }
            IpAddr::Domain(name, port) => {
                write_bytes(&mut nested, 4, name.as_bytes());
                write_uint(&mut nested, 3, u64::from(*port));
            }
        }
        write_bytes(out, 1, &nested);
    }
}

impl std::fmt::Display for IpAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpAddr::V4(addr, port) => write!(f, "{}:{}", std::net::Ipv4Addr::from(*addr), port),
            IpAddr::V6(addr, port) => write!(f, "[{}]:{}", std::net::Ipv6Addr::from(*addr), port),
            IpAddr::Domain(name, port) => write!(f, "{name}:{port}"),
        }
    }
}

/// `InjectorConfig`: field 1 `addr`, field 2 `log`, field 3 `subprocess`.
#[derive(Debug, Clone, Default)]
pub struct InjectorConfig {
    pub proxy: Option<IpAddr>,
    pub log: bool,
    pub subprocess: bool,
}

impl InjectorConfig {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        if let Some(proxy) = &self.proxy {
            proxy.encode(&mut body);
        }
        if self.log {
            write_uint(&mut body, 2, 1);
        }
        if self.subprocess {
            write_uint(&mut body, 3, 1);
        }
        body
    }
}

/// `InjectorMessage`: field 1 `opcode`, field 2 `config`.
pub fn encode_config_message(config: &InjectorConfig) -> Vec<u8> {
    let mut msg = Vec::new();
    write_bytes(&mut msg, 1, b"config");
    write_bytes(&mut msg, 2, &config.encode());
    msg
}

/// `InjecteeConnect`: field 1 `handle`, field 2 `addr`, field 3 `proxy`, field 4 `syscall`.
#[derive(Debug, Clone)]
pub struct InjecteeConnect {
    pub handle: u64,
    pub addr: Option<IpAddr>,
    pub proxy: Option<IpAddr>,
    pub syscall: String,
}

impl<'a> InjecteeConnect {
    fn decode(msg: &Message<'a>) -> anyhow::Result<Self> {
        Ok(Self {
            handle: msg.varint(1).unwrap_or(0),
            addr: decode_ip_addr(msg.message(2)?),
            proxy: decode_ip_addr(msg.message(3)?),
            syscall: msg.string(4).unwrap_or_default().into_owned(),
        })
    }
}

fn decode_ip_addr(msg: Option<Message<'_>>) -> Option<IpAddr> {
    let msg = msg?;
    let port = msg.varint(3)? as u16;
    if let Some(v4) = msg.varint(1) {
        return Some(IpAddr::V4((v4 as u32).to_be_bytes(), port));
    }
    if let Some(v6) = msg.bytes(2) {
        if v6.len() == 16 {
            let mut addr = [0u8; 16];
            addr.copy_from_slice(v6);
            return Some(IpAddr::V6(addr, port));
        }
    }
    msg.bytes(4).map(|domain| IpAddr::Domain(String::from_utf8_lossy(domain).into_owned(), port))
}

/// An event reported by an injected process, `InjecteeMessage`.
#[derive(Debug, Clone)]
pub enum InjecteeEvent {
    /// The injectee announced its PID (field 3).
    Pid(u32),
    /// A connection was made through the proxy (field 2).
    Connect(InjecteeConnect),
    /// The injectee asks whether a child PID should be injected (field 4).
    SubPid(u32),
}

impl InjecteeEvent {
    pub fn decode(raw: &[u8]) -> anyhow::Result<Self> {
        let msg = Message::decode(raw)?;
        match msg.string(1).as_deref() {
            Some("pid") => Ok(InjecteeEvent::Pid(msg.varint(3).unwrap_or(0) as u32)),
            Some("connect") => match msg.message(2)? {
                Some(connect) => Ok(InjecteeEvent::Connect(InjecteeConnect::decode(&connect)?)),
                None => anyhow::bail!("connect opcode without payload"),
            },
            Some("subpid") => Ok(InjecteeEvent::SubPid(msg.varint(4).unwrap_or(0) as u32)),
            Some(other) => anyhow::bail!("unknown opcode {other:?}"),
            None => anyhow::bail!("message without opcode"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for value in [0u64, 1, 127, 128, 300, u32::MAX as u64, u64::MAX] {
            let mut buf = Vec::new();
            write_varint(&mut buf, value);
            assert_eq!(read_varint(&buf), Some((value, &[][..])));
        }
    }

    #[test]
    fn config_message_layout() {
        let config = InjectorConfig {
            proxy: Some(IpAddr::V4([127, 0, 0, 1], 7890)),
            log: true,
            subprocess: false,
        };
        let raw = encode_config_message(&config);
        assert_eq!(&raw[..2], &[0x0a, 0x06]);
        assert_eq!(&raw[2..8], b"config");
        let decoded = Message::decode(&raw).unwrap();
        assert_eq!(decoded.string(1).as_deref(), Some("config"));
        let inner = decoded.message(2).unwrap().unwrap();
        let addr = inner.message(1).unwrap().unwrap();
        assert_eq!(addr.varint(1), Some(0x7f00_0001));
        assert_eq!(addr.varint(3), Some(7890));
        assert_eq!(inner.varint(2), Some(1));
        assert_eq!(inner.varint(3), None);
    }

    #[test]
    fn decode_injectee_messages() {
        let mut pid = Vec::new();
        write_bytes(&mut pid, 1, b"pid");
        write_uint(&mut pid, 3, 34800);
        match InjecteeEvent::decode(&pid).unwrap() {
            InjecteeEvent::Pid(value) => assert_eq!(value, 34800),
            other => panic!("unexpected {other:?}"),
        }

        // `syscall` belongs to the nested InjecteeConnect message (field 4).
        let mut connect = Vec::new();
        write_uint(&mut connect, 1, 0x1234);
        let mut addr = Vec::new();
        write_bytes(&mut addr, 4, b"example.com");
        write_uint(&mut addr, 3, 443);
        write_bytes(&mut connect, 2, &addr);
        write_bytes(&mut connect, 4, b"connect");
        let mut syscall = Vec::new();
        write_bytes(&mut syscall, 1, b"connect");
        write_bytes(&mut syscall, 2, &connect);

        match InjecteeEvent::decode(&syscall).unwrap() {
            InjecteeEvent::Connect(event) => {
                assert_eq!(event.handle, 0x1234);
                assert_eq!(event.syscall, "connect");
                assert_eq!(event.addr, Some(IpAddr::Domain("example.com".into(), 443)));
                assert_eq!(event.proxy, None);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn ip_addr_display() {
        assert_eq!(IpAddr::V4([127, 0, 0, 1], 1080).to_string(), "127.0.0.1:1080");
        assert_eq!(IpAddr::V6([0; 16], 80).to_string(), "[::]:80");
    }
}
