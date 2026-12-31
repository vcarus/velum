//! SOCKS5-style Shadowsocks target address wire codec (`ATYP 0x01 / 0x03 / 0x04`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::BufMut;
use velum_core_types::{DialError, TargetAddr, TargetHost};

/// IPv4 address type tag (`ATYP = 0x01`).
const ATYP_IPV4: u8 = 0x01;
/// Domain name address type tag (`ATYP = 0x03`).
const ATYP_DOMAIN: u8 = 0x03;
/// IPv6 address type tag (`ATYP = 0x04`).
const ATYP_IPV6: u8 = 0x04;

/// Maximum domain length encodable in a 1-byte length prefix.
pub const MAX_DOMAIN_LEN: usize = 255;

/// Encoded byte length of an IPv6 address target (`1 + 16 + 2 = 19` bytes), used for conservative
/// per-packet UDP MTU overhead calculation.
pub const MAX_IP_ADDR_WIRE_LEN: usize = 19;

/// Computes the exact wire byte length of `target`.
pub fn encoded_addr_len(target: &TargetAddr) -> Result<usize, DialError> {
    match &target.host {
        TargetHost::Ip(IpAddr::V4(_)) => Ok(1 + 4 + 2),
        TargetHost::Ip(IpAddr::V6(_)) => Ok(1 + 16 + 2),
        TargetHost::Domain(domain) => {
            if domain.is_empty() || domain.len() > MAX_DOMAIN_LEN {
                return Err(DialError::PreConnect(format!(
                    "Shadowsocks domain length {} out of range 1..={MAX_DOMAIN_LEN}",
                    domain.len()
                )));
            }
            Ok(1 + 1 + domain.len() + 2)
        }
    }
}

/// Appends `target` in Shadowsocks/SOCKS5 address wire format into `out`.
pub fn encode_target_addr(target: &TargetAddr, out: &mut impl BufMut) -> Result<(), DialError> {
    match &target.host {
        TargetHost::Ip(IpAddr::V4(v4)) => {
            out.put_u8(ATYP_IPV4);
            out.put_slice(&v4.octets());
            out.put_u16(target.port);
            Ok(())
        }
        TargetHost::Ip(IpAddr::V6(v6)) => {
            out.put_u8(ATYP_IPV6);
            out.put_slice(&v6.octets());
            out.put_u16(target.port);
            Ok(())
        }
        TargetHost::Domain(domain) => {
            let len = u8::try_from(domain.len()).map_err(|_| {
                DialError::PreConnect(format!(
                    "Shadowsocks domain length {} exceeds {MAX_DOMAIN_LEN}",
                    domain.len()
                ))
            })?;
            if len == 0 {
                return Err(DialError::PreConnect(
                    "Shadowsocks domain target must not be empty".into(),
                ));
            }
            out.put_u8(ATYP_DOMAIN);
            out.put_u8(len);
            out.put_slice(domain.as_bytes());
            out.put_u16(target.port);
            Ok(())
        }
    }
}

/// Decodes one Shadowsocks/SOCKS5 wire address from the start of `buf`, returning the canonicalized
/// [`TargetAddr`] and total bytes consumed.
pub fn decode_target_addr(buf: &[u8]) -> io::Result<(TargetAddr, usize)> {
    let Some(&atyp) = buf.first() else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty Shadowsocks address buffer",
        ));
    };
    match atyp {
        ATYP_IPV4 => {
            if buf.len() < 7 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated IPv4 Shadowsocks address",
                ));
            }
            let octets: [u8; 4] = buf[1..5]
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid IPv4 octets"))?;
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((
                TargetAddr::new(
                    TargetHost::from_ip(IpAddr::V4(Ipv4Addr::from(octets))),
                    port,
                ),
                7,
            ))
        }
        ATYP_IPV6 => {
            if buf.len() < 19 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated IPv6 Shadowsocks address",
                ));
            }
            let octets: [u8; 16] = buf[1..17]
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid IPv6 octets"))?;
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((
                TargetAddr::new(
                    TargetHost::from_ip(IpAddr::V6(Ipv6Addr::from(octets))),
                    port,
                ),
                19,
            ))
        }
        ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated domain length in Shadowsocks address",
                ));
            }
            let domain_len = usize::from(buf[1]);
            if domain_len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "zero-length domain in Shadowsocks address",
                ));
            }
            let total = 2 + domain_len + 2;
            if buf.len() < total {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated domain Shadowsocks address",
                ));
            }
            let domain = std::str::from_utf8(&buf[2..2 + domain_len]).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "non-UTF-8 domain in Shadowsocks address",
                )
            })?;
            let port = u16::from_be_bytes([buf[2 + domain_len], buf[3 + domain_len]]);
            Ok((TargetAddr::from_domain(domain, port), total))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported Shadowsocks address type {other:#x}"),
        )),
    }
}
