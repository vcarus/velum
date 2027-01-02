//! `GEOIP` and `IP-ASN` lookup trait, `maxminddb` MMDB reader, and deterministic test maps (V001).

use std::net::IpAddr;
use std::sync::Arc;

use maxminddb::{MaxMindDbError, Reader, geoip2};
use velum_core_types::TargetHost;

use crate::IpCidrNet;

/// Read-only country and ASN lookup interface used during rule evaluation.
pub trait GeoAsnLookup: Send + Sync {
    /// Returns the uppercase ISO 3166-1 alpha-2 country code for `ip`, if known.
    fn lookup_country(&self, ip: IpAddr) -> Option<String>;

    /// Returns the uppercase ISO 3166-1 alpha-2 country code for `ip` on the stack without heap
    /// allocation when available, used on the hot `GEOIP` rule-evaluation path (V001).
    fn lookup_country_code(&self, ip: IpAddr) -> Option<[u8; 2]> {
        let code = self.lookup_country(ip)?;
        ascii_iso_code(code.as_str())
    }

    /// Returns the Autonomous System Number (ASN) for `ip`, if known.
    fn lookup_asn(&self, ip: IpAddr) -> Option<u32>;

    /// Returns the Autonomous System Organization name for `ip`, if known (V009).
    fn lookup_asn_org(&self, _ip: IpAddr) -> Option<String> {
        None
    }

    /// Returns `true` when at least one Country or ASN database table is loaded (V009).
    fn is_loaded(&self) -> bool {
        false
    }
}

/// No-op [`GeoAsnLookup`] returning `None` for all addresses when no MMDB is loaded.
#[derive(Debug, Default, Clone, Copy)]
pub struct EmptyGeoAsn;

impl GeoAsnLookup for EmptyGeoAsn {
    fn lookup_country(&self, _ip: IpAddr) -> Option<String> {
        None
    }

    fn lookup_country_code(&self, _ip: IpAddr) -> Option<[u8; 2]> {
        None
    }

    fn lookup_asn(&self, _ip: IpAddr) -> Option<u32> {
        None
    }
}

fn ascii_iso_code(code: &str) -> Option<[u8; 2]> {
    let bytes = code.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1].is_ascii_alphabetic() {
        Some([bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()])
    } else {
        None
    }
}

#[derive(Debug, Clone)]
struct SharedBytes(Arc<Vec<u8>>);

impl AsRef<[u8]> for SharedBytes {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// Production `maxminddb`-backed `GEOIP` and `IP-ASN` database reader (V001).
///
/// Supports separate Country and ASN MMDB files or a single combined MMDB buffer, canonicalizes
/// IPv4-mapped IPv6 addresses, and extracts RFC 6052 NAT64 (`64:ff9b::/96`) embedded IPv4
/// addresses as a fallback so IPv4 MMDB records match NAT64 flows.
#[derive(Debug)]
pub struct MaxMindGeoAsn {
    country: Option<Reader<SharedBytes>>,
    asn: Option<Reader<SharedBytes>>,
}

/// Alias matching the architecture plan's `MmdbReader` name.
pub type MmdbReader = MaxMindGeoAsn;

impl MaxMindGeoAsn {
    /// Creates an empty reader with neither Country nor ASN databases loaded.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            country: None,
            asn: None,
        }
    }

    /// Loads optional Country and ASN MMDB byte buffers via `maxminddb::Reader::from_source`.
    pub fn from_bytes(
        country_bytes: Option<Arc<Vec<u8>>>,
        asn_bytes: Option<Arc<Vec<u8>>>,
    ) -> Result<Self, MaxMindDbError> {
        let country = match country_bytes {
            Some(buf) => Some(Reader::from_source(SharedBytes(buf))?),
            None => None,
        };
        let asn = match asn_bytes {
            Some(buf) => Some(Reader::from_source(SharedBytes(buf))?),
            None => None,
        };
        Ok(Self { country, asn })
    }

    /// Loads a Country MMDB buffer.
    pub fn from_country_bytes(bytes: Arc<Vec<u8>>) -> Result<Self, MaxMindDbError> {
        Self::from_bytes(Some(bytes), None)
    }

    /// Loads an ASN MMDB buffer.
    pub fn from_asn_bytes(bytes: Arc<Vec<u8>>) -> Result<Self, MaxMindDbError> {
        Self::from_bytes(None, Some(bytes))
    }

    /// Loads a single MMDB buffer containing both Country and ASN fields.
    pub fn from_combined_bytes(bytes: Arc<Vec<u8>>) -> Result<Self, MaxMindDbError> {
        Self::from_bytes(Some(Arc::clone(&bytes)), Some(bytes))
    }

    fn query_country_single<'a>(reader: &'a Reader<SharedBytes>, ip: IpAddr) -> Option<&'a str> {
        let result = reader.lookup(ip).ok()?;
        let record: geoip2::Country<'a> = result.decode().ok()??;
        record
            .country
            .iso_code
            .or(record.registered_country.iso_code)
    }

    fn lookup_country_str(&self, ip: IpAddr) -> Option<&str> {
        let reader = self.country.as_ref()?;
        let host = TargetHost::from_ip(ip);
        let canonical = host.as_ip().unwrap_or(ip);
        if let Some(code) = Self::query_country_single(reader, canonical) {
            return Some(code);
        }
        host.extract_nat64_ipv4()
            .and_then(|v4| Self::query_country_single(reader, IpAddr::V4(v4)))
    }

    fn query_asn_single(reader: &Reader<SharedBytes>, ip: IpAddr) -> Option<u32> {
        let result = reader.lookup(ip).ok()?;
        let record: geoip2::Asn<'_> = result.decode().ok()??;
        record.autonomous_system_number
    }

    fn query_asn_org_single(reader: &Reader<SharedBytes>, ip: IpAddr) -> Option<String> {
        let result = reader.lookup(ip).ok()?;
        let record: geoip2::Asn<'_> = result.decode().ok()??;
        record.autonomous_system_organization.map(str::to_owned)
    }
}

impl GeoAsnLookup for MaxMindGeoAsn {
    fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        self.lookup_country_str(ip).map(str::to_ascii_uppercase)
    }

    fn lookup_country_code(&self, ip: IpAddr) -> Option<[u8; 2]> {
        self.lookup_country_str(ip).and_then(ascii_iso_code)
    }

    fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        let reader = self.asn.as_ref()?;
        let host = TargetHost::from_ip(ip);
        let canonical = host.as_ip().unwrap_or(ip);
        if let Some(asn) = Self::query_asn_single(reader, canonical) {
            return Some(asn);
        }
        host.extract_nat64_ipv4()
            .and_then(|v4| Self::query_asn_single(reader, IpAddr::V4(v4)))
    }

    fn lookup_asn_org(&self, ip: IpAddr) -> Option<String> {
        let reader = self.asn.as_ref()?;
        let host = TargetHost::from_ip(ip);
        let canonical = host.as_ip().unwrap_or(ip);
        if let Some(org) = Self::query_asn_org_single(reader, canonical) {
            return Some(org);
        }
        host.extract_nat64_ipv4()
            .and_then(|v4| Self::query_asn_org_single(reader, IpAddr::V4(v4)))
    }

    fn is_loaded(&self) -> bool {
        self.country.is_some() || self.asn.is_some()
    }
}

/// Deterministic in-memory CIDR-to-country/ASN table for unit tests and static overrides.
#[derive(Debug, Default, Clone)]
pub struct StaticGeoAsnMap {
    countries: Vec<(IpCidrNet, String)>,
    asns: Vec<(IpCidrNet, u32, Option<String>)>,
}

impl StaticGeoAsnMap {
    /// Creates an empty [`StaticGeoAsnMap`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Associates CIDR prefix `net` with uppercase country code `country_code`.
    pub fn insert_country(&mut self, net: IpCidrNet, country_code: impl Into<String>) {
        self.countries
            .push((net, country_code.into().to_ascii_uppercase()));
    }

    /// Associates CIDR prefix `net` with Autonomous System Number `asn`.
    pub fn insert_asn(&mut self, net: IpCidrNet, asn: u32) {
        self.asns.push((net, asn, None));
    }

    /// Associates CIDR prefix `net` with Autonomous System Number `asn` and organization name
    /// `org` (V009).
    pub fn insert_asn_with_org(&mut self, net: IpCidrNet, asn: u32, org: impl Into<String>) {
        self.asns.push((net, asn, Some(org.into())));
    }
}

impl GeoAsnLookup for StaticGeoAsnMap {
    fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        self.countries
            .iter()
            .find(|(net, _)| net.contains(ip))
            .map(|(_, code)| code.clone())
    }

    fn lookup_country_code(&self, ip: IpAddr) -> Option<[u8; 2]> {
        self.countries
            .iter()
            .find(|(net, _)| net.contains(ip))
            .and_then(|(_, code)| ascii_iso_code(code.as_str()))
    }

    fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        self.asns
            .iter()
            .find(|(net, _, _)| net.contains(ip))
            .map(|(_, asn, _)| *asn)
    }

    fn lookup_asn_org(&self, ip: IpAddr) -> Option<String> {
        self.asns
            .iter()
            .find(|(net, _, _)| net.contains(ip))
            .and_then(|(_, _, org)| org.clone())
    }

    fn is_loaded(&self) -> bool {
        !self.countries.is_empty() || !self.asns.is_empty()
    }
}
