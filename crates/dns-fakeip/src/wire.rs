//! Loop-safe RFC 1035 DNS wire parser and encoder with strict pointer-hop bounds (V001).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Fixed DNS header length in bytes (RFC 1035 Section 4.1.1).
pub const DNS_HEADER_LEN: usize = 12;

/// Maximum compression pointer hops permitted while decoding a single domain name (V001).
pub const MAX_POINTER_HOPS: usize = 16;

/// Maximum wire length of a DNS domain name in bytes (RFC 1035 Section 2.3.4).
pub const MAX_NAME_WIRE_LEN: usize = 255;

/// Maximum length of a single DNS label in bytes (RFC 1035 Section 2.3.4).
pub const MAX_LABEL_LEN: usize = 63;

/// Internet DNS class (`IN`, RFC 1035 Section 3.2.4).
pub const CLASS_IN: u16 = 1;

/// DNS wire parsing or encoding error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsWireError {
    /// Packet ended before a required header, label, or record field completed.
    Truncated,
    /// Compression pointer jumped forward, pointed inside or past the active cursor, or exceeded
    /// [`MAX_POINTER_HOPS`].
    PointerLoop,
    /// Label length prefix used reserved top-two-bit values (`01` or `10`).
    InvalidLabelType(u8),
    /// Domain name exceeded [`MAX_NAME_WIRE_LEN`] or contained an invalid label length.
    InvalidName(String),
    /// Record RDATA length or inner structure disagreed with its RR type.
    InvalidRdata(String),
    /// Message section count exceeded `u16::MAX` during encoding.
    TooManyRecords,
    /// Received a DNS response (`QR = 1`) where a query (`QR = 0`) was expected.
    UnexpectedResponse,
    /// Received a DNS query (`QR = 0`) where a response (`QR = 1`) was expected.
    UnexpectedQuery,
}

impl fmt::Display for DnsWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "DNS wire packet truncated"),
            Self::PointerLoop => write!(f, "DNS name compression pointer loop or forward jump"),
            Self::InvalidLabelType(bits) => write!(f, "invalid DNS label type bits 0x{bits:02x}"),
            Self::InvalidName(msg) => write!(f, "invalid DNS domain name: {msg}"),
            Self::InvalidRdata(msg) => write!(f, "invalid DNS RDATA: {msg}"),
            Self::TooManyRecords => write!(f, "DNS message section exceeds 65535 records"),
            Self::UnexpectedResponse => {
                write!(f, "received DNS response (QR=1) where query expected")
            }
            Self::UnexpectedQuery => write!(f, "received DNS query (QR=0) where response expected"),
        }
    }
}

impl std::error::Error for DnsWireError {}

/// DNS resource record and query type codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordType {
    /// IPv4 host address (`1`).
    A,
    /// Authoritative name server (`2`).
    Ns,
    /// Canonical name alias (`5`).
    Cname,
    /// Start of authority (`6`).
    Soa,
    /// Domain name pointer (`12`).
    Ptr,
    /// Mail exchange (`15`).
    Mx,
    /// Text strings (`16`).
    Txt,
    /// IPv6 host address (`28`).
    Aaaa,
    /// Service locator (`33`).
    Srv,
    /// EDNS0 pseudo-record (`41`).
    Opt,
    /// Service binding (`64`).
    Svcb,
    /// HTTPS service binding (`65`).
    Https,
    /// Certification authority authorization (`257`).
    Caa,
    /// Any other numeric RR type code preserved losslessly.
    Other(u16),
}

impl RecordType {
    /// Converts a raw big-endian 16-bit QTYPE/TYPE value into a [`RecordType`].
    #[must_use]
    pub const fn from_u16(code: u16) -> Self {
        match code {
            1 => Self::A,
            2 => Self::Ns,
            5 => Self::Cname,
            6 => Self::Soa,
            12 => Self::Ptr,
            15 => Self::Mx,
            16 => Self::Txt,
            28 => Self::Aaaa,
            33 => Self::Srv,
            41 => Self::Opt,
            64 => Self::Svcb,
            65 => Self::Https,
            257 => Self::Caa,
            other => Self::Other(other),
        }
    }

    /// Converts this [`RecordType`] back into its 16-bit wire code.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Soa => 6,
            Self::Ptr => 12,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Opt => 41,
            Self::Svcb => 64,
            Self::Https => 65,
            Self::Caa => 257,
            Self::Other(code) => code,
        }
    }
}

/// DNS 4-bit response code (`RCODE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResponseCode {
    /// No error condition (`0`).
    NoError,
    /// Format error (`1`).
    FormErr,
    /// Server failure (`2`).
    ServFail,
    /// Non-existent domain (`3`).
    NxDomain,
    /// Not implemented (`4`).
    NotImp,
    /// Query refused (`5`).
    Refused,
    /// Any other 4-bit RCODE (`6..=15`).
    Other(u8),
}

impl ResponseCode {
    /// Converts the lower 4 bits of a DNS header flags field into a [`ResponseCode`].
    #[must_use]
    pub const fn from_u8(code: u8) -> Self {
        match code & 0x0f {
            0 => Self::NoError,
            1 => Self::FormErr,
            2 => Self::ServFail,
            3 => Self::NxDomain,
            4 => Self::NotImp,
            5 => Self::Refused,
            other => Self::Other(other),
        }
    }

    /// Converts this [`ResponseCode`] into its 4-bit wire representation.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::NoError => 0,
            Self::FormErr => 1,
            Self::ServFail => 2,
            Self::NxDomain => 3,
            Self::NotImp => 4,
            Self::Refused => 5,
            Self::Other(code) => code & 0x0f,
        }
    }
}

/// Parsed 12-byte RFC 1035 DNS header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsHeader {
    /// Transaction identifier echoed in responses (must be `0` over DoQ per RFC 9250 Section 4.2.1).
    pub id: u16,
    /// `false` for a query, `true` for a response.
    pub qr: bool,
    /// 4-bit operation code (`0` = standard query).
    pub opcode: u8,
    /// Authoritative answer flag.
    pub aa: bool,
    /// Truncation flag.
    pub tc: bool,
    /// Recursion desired flag.
    pub rd: bool,
    /// Recursion available flag.
    pub ra: bool,
    /// Authentic data flag (DNSSEC).
    pub ad: bool,
    /// Checking disabled flag (DNSSEC).
    pub cd: bool,
    /// 4-bit response code.
    pub rcode: ResponseCode,
    /// Question entry count.
    pub qdcount: u16,
    /// Answer RR count.
    pub ancount: u16,
    /// Authority RR count.
    pub nscount: u16,
    /// Additional RR count.
    pub arcount: u16,
}

impl DnsHeader {
    /// Parses a 12-byte DNS header from `packet[..12]`.
    pub fn parse(packet: &[u8]) -> Result<Self, DnsWireError> {
        if packet.len() < DNS_HEADER_LEN {
            return Err(DnsWireError::Truncated);
        }
        let id = u16::from_be_bytes([packet[0], packet[1]]);
        let flags = u16::from_be_bytes([packet[2], packet[3]]);
        let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
        let ancount = u16::from_be_bytes([packet[6], packet[7]]);
        let nscount = u16::from_be_bytes([packet[8], packet[9]]);
        let arcount = u16::from_be_bytes([packet[10], packet[11]]);

        let opcode = u8::try_from((flags >> 11) & 0x0f).unwrap_or(0);
        let rcode_raw = u8::try_from(flags & 0x0f).unwrap_or(0);

        Ok(Self {
            id,
            qr: (flags & 0x8000) != 0,
            opcode,
            aa: (flags & 0x0400) != 0,
            tc: (flags & 0x0200) != 0,
            rd: (flags & 0x0100) != 0,
            ra: (flags & 0x0080) != 0,
            ad: (flags & 0x0020) != 0,
            cd: (flags & 0x0010) != 0,
            rcode: ResponseCode::from_u8(rcode_raw),
            qdcount,
            ancount,
            nscount,
            arcount,
        })
    }

    /// Encodes the 12-byte header into `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut flags: u16 = 0;
        if self.qr {
            flags |= 0x8000;
        }
        flags |= u16::from(self.opcode & 0x0f) << 11;
        if self.aa {
            flags |= 0x0400;
        }
        if self.tc {
            flags |= 0x0200;
        }
        if self.rd {
            flags |= 0x0100;
        }
        if self.ra {
            flags |= 0x0080;
        }
        if self.ad {
            flags |= 0x0020;
        }
        if self.cd {
            flags |= 0x0010;
        }
        flags |= u16::from(self.rcode.to_u8());

        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&self.qdcount.to_be_bytes());
        out.extend_from_slice(&self.ancount.to_be_bytes());
        out.extend_from_slice(&self.nscount.to_be_bytes());
        out.extend_from_slice(&self.arcount.to_be_bytes());
    }
}

/// DNS question section entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    /// Queried domain name without trailing dot (empty string for root `.`).
    pub name: String,
    /// Query record type.
    pub qtype: RecordType,
    /// Query class (`1` = `IN`).
    pub qclass: u16,
}

/// Parsed DNS resource record payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRdata {
    /// IPv4 address (`A`).
    A(Ipv4Addr),
    /// IPv6 address (`AAAA`).
    Aaaa(Ipv6Addr),
    /// Canonical name alias (`CNAME`).
    Cname(String),
    /// Authoritative name server (`NS`).
    Ns(String),
    /// Reverse pointer (`PTR`).
    Ptr(String),
    /// Mail exchange (`MX`).
    Mx {
        /// Mail server preference.
        preference: u16,
        /// Target mail exchange hostname.
        exchange: String,
    },
    /// One or more character strings (`TXT`).
    Txt(Vec<Vec<u8>>),
    /// Service locator (`SRV`).
    Srv {
        /// Priority value.
        priority: u16,
        /// Weight value.
        weight: u16,
        /// Service port.
        port: u16,
        /// Target hostname.
        target: String,
    },
    /// Start of authority (`SOA`).
    Soa {
        /// Primary name server.
        mname: String,
        /// Responsible mailbox name.
        rname: String,
        /// Zone serial number.
        serial: u32,
        /// Refresh interval in seconds.
        refresh: u32,
        /// Retry interval in seconds.
        retry: u32,
        /// Expire limit in seconds.
        expire: u32,
        /// Negative caching TTL in seconds.
        minimum: u32,
    },
    /// Uninterpreted raw RDATA bytes (`OPT`, `SVCB`, `HTTPS`, `CAA`, and unknown RR types).
    Raw(Vec<u8>),
}

/// DNS resource record in the answer, authority, or additional section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// Owner domain name without trailing dot.
    pub name: String,
    /// Resource record type.
    pub rtype: RecordType,
    /// Resource record class (`1` = `IN`).
    pub rclass: u16,
    /// Cache time-to-live in seconds.
    pub ttl: u32,
    /// Parsed resource record data.
    pub rdata: DnsRdata,
}

/// Complete parsed or constructed DNS wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    /// Message header.
    pub header: DnsHeader,
    /// Question entries.
    pub questions: Vec<DnsQuestion>,
    /// Answer records.
    pub answers: Vec<DnsRecord>,
    /// Authority records.
    pub authorities: Vec<DnsRecord>,
    /// Additional records.
    pub additionals: Vec<DnsRecord>,
}

impl DnsMessage {
    /// Builds a standard recursive `IN`-class DNS query for `(name, qtype)`.
    pub fn build_query(id: u16, name: &str, qtype: RecordType) -> Result<Self, DnsWireError> {
        let normalized = normalize_domain_name(name);
        // Validate wire encodability eagerly so callers fail before sending.
        let mut scratch = Vec::new();
        encode_name(&normalized, &mut scratch)?;
        Ok(Self {
            header: DnsHeader {
                id,
                qr: false,
                opcode: 0,
                aa: false,
                tc: false,
                rd: true,
                ra: false,
                ad: false,
                cd: false,
                rcode: ResponseCode::NoError,
                qdcount: 1,
                ancount: 0,
                nscount: 0,
                arcount: 0,
            },
            questions: vec![DnsQuestion {
                name: normalized,
                qtype,
                qclass: CLASS_IN,
            }],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        })
    }

    /// Builds a response mirroring `query`'s id, opcode, RD bit, and questions with the given
    /// `rcode` and `answers`.
    #[must_use]
    pub fn build_response_for(query: &Self, rcode: ResponseCode, answers: Vec<DnsRecord>) -> Self {
        let qdcount = u16::try_from(query.questions.len()).unwrap_or(u16::MAX);
        let ancount = u16::try_from(answers.len()).unwrap_or(u16::MAX);
        Self {
            header: DnsHeader {
                id: query.header.id,
                qr: true,
                opcode: query.header.opcode,
                aa: false,
                tc: false,
                rd: query.header.rd,
                ra: true,
                ad: false,
                cd: false,
                rcode,
                qdcount,
                ancount,
                nscount: 0,
                arcount: 0,
            },
            questions: query.questions.clone(),
            answers,
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    /// Parses a DNS wire packet, defeating compression pointer loops and oversized count claims.
    pub fn parse(packet: &[u8]) -> Result<Self, DnsWireError> {
        let header = DnsHeader::parse(packet)?;
        let mut cursor = DNS_HEADER_LEN;

        let qd = usize::from(header.qdcount);
        // Bound preallocation by minimum wire entry size (5 bytes per question, 11 per RR) so
        // malformed headers claiming 65535 records never trigger large allocations.
        let mut questions = Vec::with_capacity(qd.min(packet.len().saturating_sub(cursor) / 5));
        for _ in 0..qd {
            let name = decode_name(packet, &mut cursor)?;
            let qtype = RecordType::from_u16(read_u16(packet, &mut cursor)?);
            let qclass = read_u16(packet, &mut cursor)?;
            questions.push(DnsQuestion {
                name,
                qtype,
                qclass,
            });
        }

        let answers = parse_record_section(packet, &mut cursor, usize::from(header.ancount))?;
        let authorities = parse_record_section(packet, &mut cursor, usize::from(header.nscount))?;
        let additionals = parse_record_section(packet, &mut cursor, usize::from(header.arcount))?;

        Ok(Self {
            header,
            questions,
            answers,
            authorities,
            additionals,
        })
    }

    /// Encodes the full DNS message into uncompressed RFC 1035 wire format.
    pub fn encode(&self) -> Result<Vec<u8>, DnsWireError> {
        let qdcount =
            u16::try_from(self.questions.len()).map_err(|_| DnsWireError::TooManyRecords)?;
        let ancount =
            u16::try_from(self.answers.len()).map_err(|_| DnsWireError::TooManyRecords)?;
        let nscount =
            u16::try_from(self.authorities.len()).map_err(|_| DnsWireError::TooManyRecords)?;
        let arcount =
            u16::try_from(self.additionals.len()).map_err(|_| DnsWireError::TooManyRecords)?;

        let mut header = self.header;
        header.qdcount = qdcount;
        header.ancount = ancount;
        header.nscount = nscount;
        header.arcount = arcount;

        let mut out = Vec::with_capacity(128);
        header.encode(&mut out);

        for q in &self.questions {
            encode_name(&q.name, &mut out)?;
            out.extend_from_slice(&q.qtype.to_u16().to_be_bytes());
            out.extend_from_slice(&q.qclass.to_be_bytes());
        }
        for rr in &self.answers {
            encode_record(rr, &mut out)?;
        }
        for rr in &self.authorities {
            encode_record(rr, &mut out)?;
        }
        for rr in &self.additionals {
            encode_record(rr, &mut out)?;
        }
        Ok(out)
    }

    /// Extracts all `IN`-class `A` and `AAAA` IP addresses from the answer section.
    #[must_use]
    pub fn extract_ips(&self) -> Vec<IpAddr> {
        let mut ips = Vec::new();
        for rr in &self.answers {
            if rr.rclass != CLASS_IN {
                continue;
            }
            match rr.rdata {
                DnsRdata::A(v4) => ips.push(IpAddr::V4(v4)),
                DnsRdata::Aaaa(v6) => ips.push(IpAddr::V6(v6)),
                _ => {}
            }
        }
        ips
    }
}

/// Rewrites the 2-byte big-endian transaction ID at the front of a validated DNS packet.
pub fn rewrite_packet_id(packet: &mut [u8], id: u16) -> Result<(), DnsWireError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsWireError::Truncated);
    }
    let bytes = id.to_be_bytes();
    packet[0] = bytes[0];
    packet[1] = bytes[1];
    Ok(())
}

/// Normalizes a domain name to ASCII lowercase with any trailing root dots stripped.
#[must_use]
pub fn normalize_domain_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn parse_record_section(
    packet: &[u8],
    cursor: &mut usize,
    count: usize,
) -> Result<Vec<DnsRecord>, DnsWireError> {
    let mut records = Vec::with_capacity(count.min(packet.len().saturating_sub(*cursor) / 11));
    for _ in 0..count {
        let name = decode_name(packet, cursor)?;
        let rtype = RecordType::from_u16(read_u16(packet, cursor)?);
        let rclass = read_u16(packet, cursor)?;
        let ttl = read_u32(packet, cursor)?;
        let rdlength = usize::from(read_u16(packet, cursor)?);
        let rdata_start = *cursor;
        let rdata_end = rdata_start
            .checked_add(rdlength)
            .ok_or(DnsWireError::Truncated)?;
        if rdata_end > packet.len() {
            return Err(DnsWireError::Truncated);
        }
        let rdata = parse_rdata(packet, rtype, rdata_start, rdata_end)?;
        *cursor = rdata_end;
        records.push(DnsRecord {
            name,
            rtype,
            rclass,
            ttl,
            rdata,
        });
    }
    Ok(records)
}

fn parse_rdata(
    packet: &[u8],
    rtype: RecordType,
    start: usize,
    end: usize,
) -> Result<DnsRdata, DnsWireError> {
    let slice = &packet[start..end];
    match rtype {
        RecordType::A => {
            let octets: [u8; 4] = slice
                .try_into()
                .map_err(|_| DnsWireError::InvalidRdata("A record must be 4 bytes".into()))?;
            Ok(DnsRdata::A(Ipv4Addr::from(octets)))
        }
        RecordType::Aaaa => {
            let octets: [u8; 16] = slice
                .try_into()
                .map_err(|_| DnsWireError::InvalidRdata("AAAA record must be 16 bytes".into()))?;
            Ok(DnsRdata::Aaaa(Ipv6Addr::from(octets)))
        }
        RecordType::Cname => {
            let mut pos = start;
            let name = decode_name(packet, &mut pos)?;
            if pos != end {
                return Err(DnsWireError::InvalidRdata("CNAME trailing bytes".into()));
            }
            Ok(DnsRdata::Cname(name))
        }
        RecordType::Ns => {
            let mut pos = start;
            let name = decode_name(packet, &mut pos)?;
            if pos != end {
                return Err(DnsWireError::InvalidRdata("NS trailing bytes".into()));
            }
            Ok(DnsRdata::Ns(name))
        }
        RecordType::Ptr => {
            let mut pos = start;
            let name = decode_name(packet, &mut pos)?;
            if pos != end {
                return Err(DnsWireError::InvalidRdata("PTR trailing bytes".into()));
            }
            Ok(DnsRdata::Ptr(name))
        }
        RecordType::Mx => {
            let mut pos = start;
            if end.saturating_sub(pos) < 3 {
                return Err(DnsWireError::InvalidRdata("MX record too short".into()));
            }
            let preference = read_u16(packet, &mut pos)?;
            let exchange = decode_name(packet, &mut pos)?;
            if pos != end {
                return Err(DnsWireError::InvalidRdata("MX trailing bytes".into()));
            }
            Ok(DnsRdata::Mx {
                preference,
                exchange,
            })
        }
        RecordType::Txt => {
            let mut strings = Vec::new();
            let mut idx = 0usize;
            while idx < slice.len() {
                let len = usize::from(slice[idx]);
                idx += 1;
                let str_end = idx.checked_add(len).ok_or(DnsWireError::Truncated)?;
                if str_end > slice.len() {
                    return Err(DnsWireError::InvalidRdata("truncated TXT string".into()));
                }
                strings.push(slice[idx..str_end].to_vec());
                idx = str_end;
            }
            Ok(DnsRdata::Txt(strings))
        }
        RecordType::Srv => {
            let mut pos = start;
            if end.saturating_sub(pos) < 7 {
                return Err(DnsWireError::InvalidRdata("SRV record too short".into()));
            }
            let priority = read_u16(packet, &mut pos)?;
            let weight = read_u16(packet, &mut pos)?;
            let port = read_u16(packet, &mut pos)?;
            let target = decode_name(packet, &mut pos)?;
            if pos != end {
                return Err(DnsWireError::InvalidRdata("SRV trailing bytes".into()));
            }
            Ok(DnsRdata::Srv {
                priority,
                weight,
                port,
                target,
            })
        }
        RecordType::Soa => {
            let mut pos = start;
            let mname = decode_name(packet, &mut pos)?;
            let rname = decode_name(packet, &mut pos)?;
            if end.saturating_sub(pos) != 20 {
                return Err(DnsWireError::InvalidRdata(
                    "SOA fixed fields must be 20 bytes".into(),
                ));
            }
            let serial = read_u32(packet, &mut pos)?;
            let refresh = read_u32(packet, &mut pos)?;
            let retry = read_u32(packet, &mut pos)?;
            let expire = read_u32(packet, &mut pos)?;
            let minimum = read_u32(packet, &mut pos)?;
            Ok(DnsRdata::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            })
        }
        RecordType::Opt
        | RecordType::Svcb
        | RecordType::Https
        | RecordType::Caa
        | RecordType::Other(_) => Ok(DnsRdata::Raw(slice.to_vec())),
    }
}

fn encode_record(rr: &DnsRecord, out: &mut Vec<u8>) -> Result<(), DnsWireError> {
    encode_name(&rr.name, out)?;
    out.extend_from_slice(&rr.rtype.to_u16().to_be_bytes());
    out.extend_from_slice(&rr.rclass.to_be_bytes());
    out.extend_from_slice(&rr.ttl.to_be_bytes());

    let mut rdata_buf = Vec::new();
    match &rr.rdata {
        DnsRdata::A(v4) => rdata_buf.extend_from_slice(&v4.octets()),
        DnsRdata::Aaaa(v6) => rdata_buf.extend_from_slice(&v6.octets()),
        DnsRdata::Cname(name) | DnsRdata::Ns(name) | DnsRdata::Ptr(name) => {
            encode_name(name, &mut rdata_buf)?;
        }
        DnsRdata::Mx {
            preference,
            exchange,
        } => {
            rdata_buf.extend_from_slice(&preference.to_be_bytes());
            encode_name(exchange, &mut rdata_buf)?;
        }
        DnsRdata::Txt(items) => {
            for item in items {
                let len = u8::try_from(item.len()).map_err(|_| {
                    DnsWireError::InvalidRdata("TXT chunk exceeds 255 bytes".into())
                })?;
                rdata_buf.push(len);
                rdata_buf.extend_from_slice(item);
            }
        }
        DnsRdata::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            rdata_buf.extend_from_slice(&priority.to_be_bytes());
            rdata_buf.extend_from_slice(&weight.to_be_bytes());
            rdata_buf.extend_from_slice(&port.to_be_bytes());
            encode_name(target, &mut rdata_buf)?;
        }
        DnsRdata::Soa {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => {
            encode_name(mname, &mut rdata_buf)?;
            encode_name(rname, &mut rdata_buf)?;
            rdata_buf.extend_from_slice(&serial.to_be_bytes());
            rdata_buf.extend_from_slice(&refresh.to_be_bytes());
            rdata_buf.extend_from_slice(&retry.to_be_bytes());
            rdata_buf.extend_from_slice(&expire.to_be_bytes());
            rdata_buf.extend_from_slice(&minimum.to_be_bytes());
        }
        DnsRdata::Raw(bytes) => rdata_buf.extend_from_slice(bytes),
    }

    let rdlen = u16::try_from(rdata_buf.len())
        .map_err(|_| DnsWireError::InvalidRdata("RDATA exceeds 65535 bytes".into()))?;
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(&rdata_buf);
    Ok(())
}

/// Decodes a compressed or uncompressed RFC 1035 domain name starting at `*cursor`.
///
/// Every compression pointer must jump to a strictly smaller offset than the previous segment's
/// start (`target < max_allowed_target`) and total jumps are capped at [`MAX_POINTER_HOPS`] (16),
/// making pointer cycles and forward jumps mathematically impossible (V001).
pub fn decode_name(packet: &[u8], cursor: &mut usize) -> Result<String, DnsWireError> {
    let mut pos = *cursor;
    // Pointer targets must precede the starting offset of the current label run to defeat cycles.
    let mut max_allowed_target = pos;
    let mut jumped = false;
    let mut hops = 0usize;
    let mut wire_len = 0usize;
    let mut labels: Vec<String> = Vec::new();

    loop {
        if pos >= packet.len() {
            return Err(DnsWireError::Truncated);
        }
        let len_byte = packet[pos];
        let label_type = len_byte & 0xc0;
        match label_type {
            0x00 => {
                let len = usize::from(len_byte);
                pos += 1;
                if len == 0 {
                    wire_len += 1;
                    if wire_len > MAX_NAME_WIRE_LEN {
                        return Err(DnsWireError::InvalidName(
                            "decoded domain name exceeds 255 wire bytes".into(),
                        ));
                    }
                    if !jumped {
                        *cursor = pos;
                    }
                    return Ok(labels.join("."));
                }
                let label_end = pos.checked_add(len).ok_or(DnsWireError::Truncated)?;
                if label_end > packet.len() {
                    return Err(DnsWireError::Truncated);
                }
                wire_len = wire_len.saturating_add(1 + len);
                // Reserve 1 byte for the terminating root label.
                if wire_len >= MAX_NAME_WIRE_LEN {
                    return Err(DnsWireError::InvalidName(
                        "decoded domain name exceeds 255 wire bytes".into(),
                    ));
                }
                let raw_label = &packet[pos..label_end];
                let label = std::str::from_utf8(raw_label).map_err(|_| {
                    DnsWireError::InvalidName("label contains non-UTF-8 bytes".into())
                })?;
                if label.contains('.') || label.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err(DnsWireError::InvalidName(
                        "label contains forbidden dot or control character".into(),
                    ));
                }
                labels.push(label.to_ascii_lowercase());
                pos = label_end;
            }
            0xc0 => {
                if pos + 1 >= packet.len() {
                    return Err(DnsWireError::Truncated);
                }
                let offset = usize::from(u16::from_be_bytes([len_byte & 0x3f, packet[pos + 1]]));
                hops += 1;
                if hops > MAX_POINTER_HOPS || offset >= max_allowed_target || offset >= packet.len()
                {
                    return Err(DnsWireError::PointerLoop);
                }
                if !jumped {
                    *cursor = pos + 2;
                    jumped = true;
                }
                max_allowed_target = offset;
                pos = offset;
            }
            other => return Err(DnsWireError::InvalidLabelType(other)),
        }
    }
}

/// Encodes a domain name as uncompressed RFC 1035 length-prefixed labels terminated by `0x00`.
pub fn encode_name(name: &str, out: &mut Vec<u8>) -> Result<(), DnsWireError> {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return Ok(());
    }
    let start_len = out.len();
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return Err(DnsWireError::InvalidName(format!(
                "invalid label length in '{name}'"
            )));
        }
        let len_u8 = u8::try_from(label.len())
            .map_err(|_| DnsWireError::InvalidName(format!("label too long in '{name}'")))?;
        out.push(len_u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    if out.len().saturating_sub(start_len) > MAX_NAME_WIRE_LEN {
        return Err(DnsWireError::InvalidName(format!(
            "encoded domain name exceeds 255 bytes: '{name}'"
        )));
    }
    Ok(())
}

fn read_u16(packet: &[u8], cursor: &mut usize) -> Result<u16, DnsWireError> {
    let end = cursor.checked_add(2).ok_or(DnsWireError::Truncated)?;
    if end > packet.len() {
        return Err(DnsWireError::Truncated);
    }
    let val = u16::from_be_bytes([packet[*cursor], packet[*cursor + 1]]);
    *cursor = end;
    Ok(val)
}

fn read_u32(packet: &[u8], cursor: &mut usize) -> Result<u32, DnsWireError> {
    let end = cursor.checked_add(4).ok_or(DnsWireError::Truncated)?;
    if end > packet.len() {
        return Err(DnsWireError::Truncated);
    }
    let val = u32::from_be_bytes([
        packet[*cursor],
        packet[*cursor + 1],
        packet[*cursor + 2],
        packet[*cursor + 3],
    ]);
    *cursor = end;
    Ok(val)
}
