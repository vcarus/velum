use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use proptest::prelude::*;
use velum_core_types::{
    BoxFuture, DnsResolveError, DnsResolver, DnsTier, DomainSource, InboundSource, SessionMeta,
    TargetAddr, TargetHost, TransportProtocol,
};

use crate::{
    CompiledRule, CompiledRuleKind, Condition, DomainTrie, EmptyGeoAsn, GeoAsnLookup, IpCidrNet,
    MAX_RULE_NESTING_DEPTH, MaxMindGeoAsn, Phase1Result, PortSpec, ProtocolPredicate, RouterEngine,
    RouterSnapshot, RuleAction, RuleAttribution, RuleDecision, RuleResources, StaticGeoAsnMap,
    parse_domain_set, parse_rule_line, parse_rule_set,
};

fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = pin!(future);
    loop {
        if let Poll::Ready(val) = pinned.as_mut().poll(&mut cx) {
            return val;
        }
    }
}

fn domain_meta(domain: &str, port: u16) -> SessionMeta {
    SessionMeta {
        protocol: TransportProtocol::Tcp,
        inbound: InboundSource::Tun,
        target: TargetAddr::from_domain(domain, port),
        domain_source: Some(DomainSource::FakeIp),
        src_addr: Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10)),
            51000,
        )),
        process_name: Some(Arc::from("/usr/bin/curl")),
        process_pid: Some(4242),
    }
}

fn ip_meta(ip: IpAddr, port: u16) -> SessionMeta {
    SessionMeta {
        protocol: TransportProtocol::Tcp,
        inbound: InboundSource::Tun,
        target: TargetAddr::new(TargetHost::from_ip(ip), port),
        domain_source: None,
        src_addr: Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            52000,
        )),
        process_name: Some(Arc::from(
            "/Applications/Example.app/Contents/MacOS/Example",
        )),
        process_pid: Some(777),
    }
}

struct MockDns {
    responses: HashMap<String, Result<Vec<IpAddr>, DnsResolveError>>,
    tier2_calls: AtomicUsize,
    tier1_calls: AtomicUsize,
}

impl MockDns {
    fn new() -> Self {
        Self {
            responses: HashMap::new(),
            tier2_calls: AtomicUsize::new(0),
            tier1_calls: AtomicUsize::new(0),
        }
    }

    fn insert(&mut self, domain: &str, res: Result<Vec<IpAddr>, DnsResolveError>) {
        self.responses.insert(domain.to_ascii_lowercase(), res);
    }

    fn tier2_calls(&self) -> usize {
        self.tier2_calls.load(Ordering::SeqCst)
    }

    fn tier1_calls(&self) -> usize {
        self.tier1_calls.load(Ordering::SeqCst)
    }
}

impl DnsResolver for MockDns {
    fn resolve_ips<'a>(
        &'a self,
        domain: &'a str,
        tier: DnsTier,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, DnsResolveError>> {
        match tier {
            DnsTier::DirectTier1 => {
                self.tier1_calls.fetch_add(1, Ordering::SeqCst);
            }
            DnsTier::RuleTier2 => {
                self.tier2_calls.fetch_add(1, Ordering::SeqCst);
            }
        }
        let result = self
            .responses
            .get(&domain.to_ascii_lowercase())
            .cloned()
            .unwrap_or(Err(DnsResolveError::Empty));
        Box::pin(async move { result })
    }

    fn lookup_fake_ip(&self, _ip: IpAddr) -> Option<Arc<str>> {
        None
    }
}

/// Minimal MaxMind DB v2.0 binary encoder for verifying real `maxminddb::Reader` decoding.
struct MiniMmdbBuilder {
    /// Binary trie nodes: `[left, right]` where `0` = unset, `< 0` = data index, `> 0` = child node.
    nodes: Vec<[i32; 2]>,
    data_blobs: Vec<Vec<u8>>,
}

impl MiniMmdbBuilder {
    fn new() -> Self {
        Self {
            nodes: vec![[0, 0]],
            data_blobs: Vec::new(),
        }
    }

    fn insert_v4(&mut self, addr: Ipv4Addr, prefix_len: u8, iso_code: &str, asn: u32) {
        let mut bits = [false; 128];
        // IPv4 lives under ::/96 in IPv6 MaxMind DB trees.
        let v4 = u32::from(addr);
        for i in 0..32usize {
            bits[96 + i] = ((v4 >> (31 - i)) & 1) == 1;
        }
        self.insert_bits(&bits[..96 + usize::from(prefix_len)], iso_code, asn);
    }

    fn insert_v6(&mut self, addr: Ipv6Addr, prefix_len: u8, iso_code: &str, asn: u32) {
        let mut bits = [false; 128];
        let v6 = u128::from(addr);
        for (i, slot) in bits.iter_mut().enumerate() {
            *slot = ((v6 >> (127 - i)) & 1) == 1;
        }
        self.insert_bits(&bits[..usize::from(prefix_len)], iso_code, asn);
    }

    fn insert_bits(&mut self, prefix_bits: &[bool], iso_code: &str, asn: u32) {
        let blob = encode_mmdb_record(iso_code, asn);
        let data_idx = i32::try_from(self.data_blobs.len()).expect("data idx") + 1;
        self.data_blobs.push(blob);

        let mut cur = 0usize;
        for (idx, &bit) in prefix_bits.iter().enumerate() {
            let side = usize::from(bit);
            if idx + 1 == prefix_bits.len() {
                self.nodes[cur][side] = -data_idx;
                return;
            }
            if self.nodes[cur][side] <= 0 {
                let next = self.nodes.len();
                self.nodes.push([0, 0]);
                self.nodes[cur][side] = i32::try_from(next).expect("node idx");
            }
            cur = usize::try_from(self.nodes[cur][side]).expect("valid child");
        }
    }

    fn build(self) -> Vec<u8> {
        let node_count = u32::try_from(self.nodes.len()).expect("node count fits u32");
        let mut data_section = Vec::new();
        let mut data_offsets = Vec::with_capacity(self.data_blobs.len());
        for blob in &self.data_blobs {
            data_offsets.push(u32::try_from(data_section.len()).expect("offset fits u32"));
            data_section.extend_from_slice(blob);
        }

        let mut out = Vec::new();
        for [left, right] in &self.nodes {
            for &entry in &[left, right] {
                let rec: u32 = if *entry == 0 {
                    node_count
                } else if *entry > 0 {
                    u32::try_from(*entry).expect("child index")
                } else {
                    let blob_idx = usize::try_from(-*entry - 1).expect("blob idx");
                    node_count + 16 + data_offsets[blob_idx]
                };
                let bytes = rec.to_be_bytes();
                out.extend_from_slice(&bytes[1..4]);
            }
        }
        // Mandatory 16-byte zero separator between search tree and data section.
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&data_section);
        // Metadata marker and encoded metadata map.
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        out.extend_from_slice(&encode_mmdb_metadata(node_count));
        out
    }
}

fn encode_mmdb_utf8(s: &str, out: &mut Vec<u8>) {
    let bytes = s.as_bytes();
    assert!(bytes.len() < 29, "test helper expects short strings");
    let len = u8::try_from(bytes.len()).expect("len < 29");
    out.push((2u8 << 5) | len);
    out.extend_from_slice(bytes);
}

fn encode_mmdb_u16(val: u16, out: &mut Vec<u8>) {
    if val == 0 {
        out.push(5u8 << 5);
    } else if val <= 0xff {
        out.push((5u8 << 5) | 1);
        out.push(val.to_be_bytes()[1]);
    } else {
        out.push((5u8 << 5) | 2);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_mmdb_u32(val: u32, out: &mut Vec<u8>) {
    let be = val.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(4);
    let slice = &be[first_nz..];
    let len = u8::try_from(slice.len()).expect("<= 4");
    out.push((6u8 << 5) | len);
    out.extend_from_slice(slice);
}

fn encode_mmdb_u64(val: u64, out: &mut Vec<u8>) {
    let be = val.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(8);
    let slice = &be[first_nz..];
    let len = u8::try_from(slice.len()).expect("<= 8");
    // Extended type 9 (uint64) encodes as type 0 + len in control byte, then 9 - 7 = 2.
    out.push(len);
    out.push(2);
    out.extend_from_slice(slice);
}

fn encode_mmdb_record(iso_code: &str, asn: u32) -> Vec<u8> {
    let mut out = Vec::new();
    // Map with 2 keys: "country" and "autonomous_system_number".
    out.push((7u8 << 5) | 2);
    encode_mmdb_utf8("country", &mut out);
    out.push((7u8 << 5) | 1);
    encode_mmdb_utf8("iso_code", &mut out);
    encode_mmdb_utf8(iso_code, &mut out);
    encode_mmdb_utf8("autonomous_system_number", &mut out);
    encode_mmdb_u32(asn, &mut out);
    out
}

fn encode_mmdb_metadata(node_count: u32) -> Vec<u8> {
    let mut out = Vec::new();
    // Map with 9 metadata fields required by MaxMind DB v2.0.
    out.push((7u8 << 5) | 9);

    encode_mmdb_utf8("binary_format_major_version", &mut out);
    encode_mmdb_u16(2, &mut out);

    encode_mmdb_utf8("binary_format_minor_version", &mut out);
    encode_mmdb_u16(0, &mut out);

    encode_mmdb_utf8("build_epoch", &mut out);
    encode_mmdb_u64(1_700_000_000, &mut out);

    encode_mmdb_utf8("database_type", &mut out);
    encode_mmdb_utf8("Velum-Test", &mut out);

    encode_mmdb_utf8("description", &mut out);
    out.push((7u8 << 5) | 1);
    encode_mmdb_utf8("en", &mut out);
    encode_mmdb_utf8("Velum MMDB Test", &mut out);

    encode_mmdb_utf8("ip_version", &mut out);
    encode_mmdb_u16(6, &mut out);

    encode_mmdb_utf8("languages", &mut out);
    // Extended type 11 (array) encodes as type 0 + len 1, then 11 - 7 = 4.
    out.push(1);
    out.push(4);
    encode_mmdb_utf8("en", &mut out);

    encode_mmdb_utf8("node_count", &mut out);
    encode_mmdb_u32(node_count, &mut out);

    encode_mmdb_utf8("record_size", &mut out);
    encode_mmdb_u16(24, &mut out);

    out
}

#[test]
fn domain_trie_exact_suffix_boundaries_and_precedence() {
    let mut trie = DomainTrie::new();
    trie.insert_suffix("example.com", 10);
    trie.insert_exact("api.example.com", 5);
    trie.insert_exact("late.example.com", 25);

    assert_eq!(trie.len(), 3);
    assert!(trie.node_count() > 0);
    assert_eq!(trie.lookup("example.com"), Some(10));
    assert_eq!(trie.lookup("EXAMPLE.COM."), Some(10));
    assert_eq!(trie.lookup("sub.example.com"), Some(10));
    assert_eq!(trie.lookup("a.b.example.com"), Some(10));
    // Must never match partial label suffix.
    assert_eq!(trie.lookup("notexample.com"), None);
    // Earlier exact rule (5) beats later suffix rule (10).
    assert_eq!(trie.lookup("api.example.com"), Some(5));
    // Earlier suffix rule (10) beats later exact rule (25).
    assert_eq!(trie.lookup("late.example.com"), Some(10));

    let set =
        parse_domain_set("# comment\n\n.example.org // trailing comment\nexact.example.net\n");
    assert!(set.contains("example.org"));
    assert!(set.contains("sub.example.org"));
    assert!(!set.contains("notexample.org"));
    assert!(set.contains("exact.example.net"));
    assert!(!set.contains("sub.exact.example.net"));
}

#[test]
fn ip_cidr_canonical_mapped_and_nat64_matching() {
    let v4_net = IpCidrNet::parse("192.0.2.0/24").expect("v4 cidr");
    let v6_net = IpCidrNet::parse("2001:db8::/32").expect("v6 cidr");

    assert!(v4_net.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))));
    assert!(!v4_net.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
    // IPv4-mapped IPv6 matches IPv4 CIDR.
    let mapped: IpAddr = "::ffff:192.0.2.77".parse().expect("mapped v6");
    assert!(v4_net.contains(mapped));
    // RFC 6052 NAT64 64:ff9b::/96 extracts embedded IPv4 192.0.2.77 (0xc000:024d).
    let nat64: IpAddr = "64:ff9b::c000:024d".parse().expect("nat64 v6");
    assert!(v4_net.contains(nat64));
    assert!(!v6_net.contains(nat64));
    assert!(v6_net.contains("2001:db8:abcd::1".parse().expect("doc v6")));
    assert!(!v6_net.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
}

#[test]
fn real_maxminddb_binary_decoding_country_asn_and_nat64() {
    let mut builder = MiniMmdbBuilder::new();
    builder.insert_v4(Ipv4Addr::new(192, 0, 2, 0), 24, "CN", 64512);
    builder.insert_v4(Ipv4Addr::new(198, 51, 100, 0), 24, "US", 64513);
    builder.insert_v6("2001:db8:1::".parse().expect("v6"), 48, "JP", 64514);
    let mmdb_bytes = Arc::new(builder.build());

    let reader = MaxMindGeoAsn::from_combined_bytes(mmdb_bytes).expect("valid miniature MMDB");
    assert_eq!(
        reader
            .lookup_country(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)))
            .as_deref(),
        Some("CN")
    );
    assert_eq!(
        reader.lookup_asn(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))),
        Some(64512)
    );
    assert_eq!(
        reader
            .lookup_country("::ffff:198.51.100.9".parse().expect("mapped"))
            .as_deref(),
        Some("US")
    );
    assert_eq!(
        reader.lookup_asn("::ffff:198.51.100.9".parse().expect("mapped")),
        Some(64513)
    );
    // RFC 6052 NAT64 64:ff9b::192.0.2.99 (c000:0263) resolves via embedded IPv4!
    let nat64_cn: IpAddr = "64:ff9b::c000:0263".parse().expect("nat64 cn");
    assert_eq!(reader.lookup_country(nat64_cn).as_deref(), Some("CN"));
    assert_eq!(reader.lookup_asn(nat64_cn), Some(64512));
    assert_eq!(
        reader
            .lookup_country("2001:db8:1::99".parse().expect("jp v6"))
            .as_deref(),
        Some("JP")
    );
    assert_eq!(
        reader.lookup_asn("2001:db8:1::99".parse().expect("jp v6")),
        Some(64514)
    );
    assert_eq!(
        reader.lookup_country(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
        None
    );
}

#[test]
fn parser_rule_set_warnings_attribution_and_all_predicates() {
    let mut resources = RuleResources::new();
    resources.insert_domain_set_text("ads.list", ".ads.example.com\ntracker.example.org\n");
    resources.insert_rule_set_text(
        "media.list",
        "\
# Media rule-set with unsupported entries that must warn and skip
URL-REGEX,^https://example.com/ad
USER-AGENT,BadBot*
DOMAIN-SUFFIX,video.example.net
IP-CIDR,203.0.113.0/24,no-resolve
",
    );

    let rules_text = "\
DOMAIN-SET,ads.list,REJECT,pre-matching
DOMAIN,exact.example.com,DIRECT
DOMAIN-KEYWORD,telemetry,REJECT,pre-matching
RULE-SET,media.list,MediaProxy
PROCESS-NAME,curl,CurlPolicy
IN-PORT,1080-1085,LocalProxy
DEST-PORT,8443;9000-9010,AltPort
SRC-IP,192.0.2.0/24,LanPolicy
PROTOCOL,QUIC,REJECT
AND,((DOMAIN-SUFFIX,corp.example.org),(DEST-PORT,443)),CorpProxy
OR,((PROTOCOL,HTTP),(NOT,((DEST-PORT,80)))),OrPolicy
FINAL,FallbackProxy,dns-failed
";

    let snapshot = RouterSnapshot::from_rules_text(rules_text, &resources, Arc::new(EmptyGeoAsn))
        .expect("compile rules");

    // Two unsupported RULE-SET entries (URL-REGEX, USER-AGENT) produced warnings without error.
    assert_eq!(snapshot.warnings().len(), 2);
    assert_eq!(snapshot.warnings()[0].source.as_deref(), Some("media.list"));
    assert_eq!(snapshot.warnings()[0].line, 2);
    assert_eq!(snapshot.warnings()[1].line, 3);

    // DNS pre-matching rejects ads and telemetry without resolving IPs.
    let pre = snapshot
        .evaluate_dns_pre_match("sub.ads.example.com")
        .expect("pre-match reject");
    assert_eq!(pre.action, RuleAction::Reject);
    assert_eq!(pre.attribution.rule_index, 0);
    assert!(
        snapshot
            .evaluate_dns_pre_match("my-telemetry.example.com")
            .is_some()
    );
    assert!(
        snapshot
            .evaluate_dns_pre_match("exact.example.com")
            .is_none()
    );

    // RULE-SET attribution records both rule_set_name and exact line number inside the file.
    let media_meta = domain_meta("cdn.video.example.net", 443);
    let Phase1Result::Decided(media_dec) = snapshot.evaluate_phase1(&media_meta, Some(6152)) else {
        panic!("expected immediate decision");
    };
    assert_eq!(media_dec.action, RuleAction::Policy("MediaProxy".into()));
    assert_eq!(
        media_dec.attribution.rule_set_name.as_deref(),
        Some("media.list")
    );
    assert_eq!(media_dec.attribution.rule_set_line, Some(4));

    // PROCESS-NAME matches basename case-insensitively on full executable path.
    let mut proc_meta = domain_meta("unknown.example.com", 443);
    proc_meta.process_name = Some(Arc::from("/opt/local/bin/CURL"));
    let Phase1Result::Decided(proc_dec) = snapshot.evaluate_phase1(&proc_meta, None) else {
        panic!("expected process match");
    };
    assert_eq!(proc_dec.action, RuleAction::Policy("CurlPolicy".into()));

    // IN-PORT range matches.
    let mut port_meta = domain_meta("unknown.example.com", 443);
    port_meta.process_name = None;
    let Phase1Result::Decided(in_dec) = snapshot.evaluate_phase1(&port_meta, Some(1082)) else {
        panic!("expected in-port match");
    };
    assert_eq!(in_dec.action, RuleAction::Policy("LocalProxy".into()));

    // DEST-PORT list + range matches.
    let mut dest_meta = domain_meta("unknown.example.com", 9005);
    dest_meta.process_name = None;
    let Phase1Result::Decided(dest_dec) = snapshot.evaluate_phase1(&dest_meta, None) else {
        panic!("expected dest-port match");
    };
    assert_eq!(dest_dec.action, RuleAction::Policy("AltPort".into()));

    // PROTOCOL,QUIC matches UDP/443 or SniffQuicSni.
    let mut quic_meta = domain_meta("unknown.example.com", 443);
    quic_meta.process_name = None;
    quic_meta.protocol = TransportProtocol::Udp;
    quic_meta.domain_source = Some(DomainSource::SniffQuicSni);
    let Phase1Result::Decided(quic_dec) = snapshot.evaluate_phase1(&quic_meta, None) else {
        panic!("expected quic match");
    };
    assert_eq!(quic_dec.action, RuleAction::Reject);

    // AND combinator matches corp.example.org:443.
    let mut corp_meta = domain_meta("mail.corp.example.org", 443);
    corp_meta.process_name = None;
    let Phase1Result::Decided(corp_dec) = snapshot.evaluate_phase1(&corp_meta, None) else {
        panic!("expected AND match");
    };
    assert_eq!(corp_dec.action, RuleAction::Policy("CorpProxy".into()));

    // SRC-IP matches 192.0.2.10.
    let src_meta = ip_meta(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 80);
    let Phase1Result::Decided(src_dec) = snapshot.evaluate_phase1(&src_meta, None) else {
        panic!("expected SRC-IP match");
    };
    assert_eq!(src_dec.action, RuleAction::Policy("LanPolicy".into()));
}

#[test]
fn two_phase_zero_leak_dns_and_dns_failed_final() {
    let mut geo = StaticGeoAsnMap::new();
    geo.insert_country(IpCidrNet::parse("192.0.2.0/24").expect("cn"), "CN");
    geo.insert_country(IpCidrNet::parse("198.51.100.0/24").expect("us"), "US");
    geo.insert_asn(IpCidrNet::parse("198.51.100.0/24").expect("us"), 64520);

    let rules_text = "\
DOMAIN-SUFFIX,direct.example.com,DIRECT
IP-CIDR,203.0.113.0/24,NoResolveHit,no-resolve
GEOIP,LAN,DIRECT,no-resolve
GEOIP,CN,DIRECT
IP-ASN,64520,AsnProxy
DEST-PORT,8080,LatePort
FINAL,ProxyGroup,dns-failed
";
    let snapshot = Arc::new(
        RouterSnapshot::from_rules_text(rules_text, &RuleResources::new(), Arc::new(geo))
            .expect("compile rules"),
    );
    let engine = RouterEngine::new(snapshot);

    let mut dns = MockDns::new();
    dns.insert(
        "domestic.example.net",
        Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50))]),
    );
    dns.insert(
        "foreign.example.org",
        Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))]),
    );
    dns.insert(
        "broken.example.org",
        Err(DnsResolveError::Transport("timeout".into())),
    );

    // 1. Earlier DOMAIN-SUFFIX matches in Phase 1 with ZERO DNS calls.
    let d1 = block_on(engine.evaluate(&domain_meta("a.direct.example.com", 443), None, &dns));
    assert_eq!(d1.action, RuleAction::Direct);
    assert_eq!(dns.tier2_calls(), 0);
    assert_eq!(dns.tier1_calls(), 0);

    // 2. Unlisted domain skips no-resolve IP-CIDR & GEOIP,LAN and pauses at rule 3 (GEOIP,CN).
    let dom_meta = domain_meta("domestic.example.net", 443);
    assert_eq!(
        engine.evaluate_phase1(&dom_meta, None),
        Phase1Result::NeedsTier2Dns {
            domain: Arc::from("domestic.example.net"),
            resume_index: 3,
        }
    );
    let d2 = block_on(engine.evaluate(&dom_meta, None, &dns));
    assert_eq!(d2.action, RuleAction::Direct);
    assert_eq!(
        d2.resolved_ip,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)))
    );
    assert_eq!(dns.tier2_calls(), 1);
    assert_eq!(dns.tier1_calls(), 0);

    // 3. Foreign domain misses GEOIP,CN and matches IP-ASN,64520 after single Tier-2 query.
    let d3 = block_on(engine.evaluate(&domain_meta("foreign.example.org", 443), None, &dns));
    assert_eq!(d3.action, RuleAction::Policy("AsnProxy".into()));
    assert_eq!(
        d3.resolved_ip,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88)))
    );
    assert_eq!(dns.tier2_calls(), 2);

    // 4. Transport failure on Tier-2 immediately triggers FINAL,ProxyGroup,dns-failed (skipping LatePort).
    let d4 = block_on(engine.evaluate(&domain_meta("broken.example.org", 8080), None, &dns));
    assert_eq!(d4.action, RuleAction::Policy("ProxyGroup".into()));
    assert_eq!(d4.attribution.rule_index, 6);
    assert_eq!(dns.tier2_calls(), 3);

    // 5. Real-IP target matching no-resolve IP-CIDR never invokes DNS.
    let d5 = block_on(engine.evaluate(
        &ip_meta(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 443),
        None,
        &dns,
    ));
    assert_eq!(d5.action, RuleAction::Policy("NoResolveHit".into()));
    assert_eq!(dns.tier2_calls(), 3);

    // 6. Hot reload swap via ArcSwap updates subsequent decisions lock-free.
    let new_snap = Arc::new(
        RouterSnapshot::from_rules_text(
            "FINAL,NewGroup\n",
            &RuleResources::new(),
            Arc::new(EmptyGeoAsn),
        )
        .expect("new snap"),
    );
    let old = engine.swap(new_snap);
    assert_eq!(old.rules().len(), 7);
    let d6 = block_on(engine.evaluate(&domain_meta("anything.example.com", 443), None, &dns));
    assert_eq!(d6.action, RuleAction::Policy("NewGroup".into()));
}

#[test]
fn combinators_short_circuit_dns_and_nat64_end_to_end() {
    let mut geo = StaticGeoAsnMap::new();
    geo.insert_country(IpCidrNet::parse("192.0.2.0/24").expect("cn"), "CN");
    geo.insert_asn(IpCidrNet::parse("192.0.2.0/24").expect("cn"), 64599);

    let mut resources = RuleResources::new();
    resources.insert_rule_set_text(
        "pre.list",
        "DOMAIN-SUFFIX,blocked.example.com\nIP-CIDR,192.0.2.0/24\n",
    );

    let rules_text = "\
RULE-SET,pre.list,REJECT,no-resolve,pre-matching
AND,((DOMAIN-SUFFIX,short.example.com),(IP-CIDR,192.0.2.0/24)),ShortAnd
OR,((DOMAIN-SUFFIX,orhit.example.com),(GEOIP,CN)),OrHit
NOT,((GEOIP,CN)),NotCn
DEST-PORT,8080,FallbackPort
FINAL,DefaultProxy
";
    let snapshot =
        RouterSnapshot::from_rules_text(rules_text, &resources, Arc::new(geo)).expect("compile");

    // RULE-SET with pre-matching rejects domain entries at DNS time and ignores IP entries.
    let pre = snapshot
        .evaluate_dns_pre_match("x.blocked.example.com")
        .expect("pre-match rule-set");
    assert_eq!(pre.action, RuleAction::Reject);
    assert_eq!(pre.attribution.rule_set_name.as_deref(), Some("pre.list"));
    assert_eq!(pre.attribution.rule_set_line, Some(1));

    // OR short-circuits on DOMAIN-SUFFIX without requiring Tier-2 DNS.
    let Phase1Result::Decided(or_dec) =
        snapshot.evaluate_phase1(&domain_meta("sub.orhit.example.com", 443), None)
    else {
        panic!("OR must short-circuit without DNS");
    };
    assert_eq!(or_dec.action, RuleAction::Policy("OrHit".into()));

    // AND fails fast on non-matching DOMAIN-SUFFIX; OR at index 2 pauses for its GEOIP,CN branch.
    assert_eq!(
        snapshot.evaluate_phase1(&domain_meta("other.example.net", 8080), None),
        Phase1Result::NeedsTier2Dns {
            domain: Arc::from("other.example.net"),
            resume_index: 2,
        }
    );

    // Without dns-failed on FINAL, Transport error skips OR(GEOIP,CN) and matches NOT((GEOIP,CN)).
    let err = DnsResolveError::Transport("unreachable".into());
    let phase2_err =
        snapshot.evaluate_phase2(&domain_meta("other.example.net", 8080), None, 2, Err(&err));
    assert_eq!(phase2_err.action, RuleAction::Policy("NotCn".into()));

    // With CN IP resolved, OR at index 2 matches OrHit.
    let cn_ips = [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))];
    let phase2_cn = snapshot.evaluate_phase2(
        &domain_meta("other.example.net", 8080),
        None,
        2,
        Ok(&cn_ips),
    );
    assert_eq!(phase2_cn.action, RuleAction::Policy("OrHit".into()));
    assert_eq!(phase2_cn.resolved_ip, Some(cn_ips[0]));

    // RFC 6052 NAT64 64:ff9b::192.0.2.77 (c000:024d) matches IP-CIDR/GEOIP inside RULE-SET & NOT.
    let nat64_ip: IpAddr = "64:ff9b::c000:024d".parse().expect("nat64");
    let Phase1Result::Decided(nat64_dec) = snapshot.evaluate_phase1(&ip_meta(nat64_ip, 443), None)
    else {
        panic!("IP target decides in Phase 1");
    };
    assert_eq!(nat64_dec.action, RuleAction::Reject);
    assert_eq!(nat64_dec.attribution.rule_set_line, Some(2));
}

#[test]
fn parser_enforces_max_rule_nesting_depth_without_stack_overflow() {
    let build_nested = |depth: usize| -> String {
        let mut expr = "(DOMAIN,example.com)".to_owned();
        for _ in 0..depth {
            expr = format!("(NOT,({expr}))");
        }
        // Strip outermost parens so top-level rule starts with NOT,(...)
        let trimmed = expr
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .expect("wrapped");
        format!("{trimmed},DIRECT")
    };

    let resources = RuleResources::new();
    // Exact MAX_RULE_NESTING_DEPTH succeeds.
    let at_limit = build_nested(MAX_RULE_NESTING_DEPTH);
    assert!(parse_rule_line(&at_limit, 1, &resources).is_ok());

    // One past MAX_RULE_NESTING_DEPTH fails cleanly with RuleParseError.
    let over_limit = build_nested(MAX_RULE_NESTING_DEPTH + 1);
    let err = parse_rule_line(&over_limit, 7, &resources).expect_err("must reject excessive depth");
    assert_eq!(err.line, 7);
    assert!(err.message.contains("nesting depth"));

    // Adversarial deeply nested RULE-SET entry emits a warning and skips cleanly.
    let mut deep_rs = "(DOMAIN,example.com)".to_owned();
    for _ in 0..128 {
        deep_rs = format!("(NOT,({deep_rs}))");
    }
    let deep_rs_line = deep_rs
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .expect("wrapped");
    let (entries, warnings) = parse_rule_set("untrusted.list", deep_rs_line, false);
    assert!(entries.is_empty());
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].message.contains("nesting depth"));
}

#[test]
fn dns_pre_match_respects_earlier_allow_rules_top_to_bottom() {
    let mut resources = RuleResources::new();
    resources.insert_rule_set_text("allow.list", "DOMAIN,vip.ads.example.com\n");

    let rules_text = "\
DOMAIN,safe.ads.example.com,DIRECT
RULE-SET,allow.list,ProxyGroup
DOMAIN-SUFFIX,ads.example.com,REJECT,pre-matching
FINAL,DIRECT
";
    let snapshot = RouterSnapshot::from_rules_text(rules_text, &resources, Arc::new(EmptyGeoAsn))
        .expect("compile");

    // Earlier unconditional allow rules prevent the later pre-matching REJECT from firing.
    assert_eq!(
        snapshot.evaluate_dns_pre_match("safe.ads.example.com"),
        None
    );
    assert_eq!(snapshot.evaluate_dns_pre_match("vip.ads.example.com"), None);

    // Other subdomains still hit the pre-matching REJECT rule at DNS time.
    let rejected = snapshot
        .evaluate_dns_pre_match("tracker.ads.example.com")
        .expect("non-whitelisted ad subdomain rejected");
    assert_eq!(rejected.action, RuleAction::Reject);
    assert_eq!(rejected.attribution.rule_index, 2);
}

#[test]
fn domain_trie_indexes_non_ascii_utf8_and_reports_insertion_status() {
    let mut trie = DomainTrie::new();
    assert!(!trie.insert_exact("", 0));
    assert!(!trie.insert_suffix("...", 1));

    // Internationalized UTF-8 label (non-CJK Latin-1 diacritic) indexes via 256-entry root table.
    let utf8_domain = "caf\u{00e9}.example.com";
    let utf8_tld = "example.m\u{00fc}nchen";
    assert!(trie.insert_exact(utf8_domain, 3));
    assert!(trie.insert_suffix(utf8_tld, 4));
    assert_eq!(trie.lookup(utf8_domain), Some(3));
    assert_eq!(trie.lookup("sub.example.m\u{00fc}nchen"), Some(4));
    assert_eq!(trie.lookup("notexample.m\u{00fc}nchen"), None);

    let rules_text = format!(
        "DOMAIN,{utf8_domain},DirectUtf8\nDOMAIN-SUFFIX,{utf8_tld},SuffixUtf8\nFINAL,DIRECT\n"
    );
    let snapshot =
        RouterSnapshot::from_rules_text(&rules_text, &RuleResources::new(), Arc::new(EmptyGeoAsn))
            .expect("compile utf8 rules");
    let Phase1Result::Decided(d1) = snapshot.evaluate_phase1(&domain_meta(utf8_domain, 443), None)
    else {
        panic!("expected immediate decision");
    };
    assert_eq!(d1.action, RuleAction::Policy("DirectUtf8".into()));

    let Phase1Result::Decided(d2) =
        snapshot.evaluate_phase1(&domain_meta("api.example.m\u{00fc}nchen", 443), None)
    else {
        panic!("expected immediate decision");
    };
    assert_eq!(d2.action, RuleAction::Policy("SuffixUtf8".into()));
}

#[test]
fn parser_quote_aware_comments_unquoting_and_nested_domain_set() {
    let mut resources = RuleResources::new();
    resources.insert_domain_set_text("ads", ".ads.example.com\n");

    let rules_text = "\
DOMAIN,example.com,DIRECT ; semicolon comment
DOMAIN,tab.example.org,DIRECT\t# tab hash comment
PROCESS-NAME,\"App, Inc.\", \"Quoted # ; // Group\" // trailing comment
AND,((DOMAIN-SET,\"ads\"),(DEST-PORT,443)),REJECT ; nested domain-set
FINAL,\"My Group\" ; final inline comment
";
    let snapshot = RouterSnapshot::from_rules_text(rules_text, &resources, Arc::new(EmptyGeoAsn))
        .expect("compile quoted and commented rules");

    let Phase1Result::Decided(d1) =
        snapshot.evaluate_phase1(&domain_meta("example.com", 443), None)
    else {
        panic!("expected direct");
    };
    assert_eq!(d1.action, RuleAction::Direct);

    let Phase1Result::Decided(d2) =
        snapshot.evaluate_phase1(&domain_meta("tab.example.org", 443), None)
    else {
        panic!("expected direct");
    };
    assert_eq!(d2.action, RuleAction::Direct);

    let mut proc_meta = domain_meta("other.example.net", 80);
    proc_meta.process_name = Some(Arc::from("/Applications/App, Inc."));
    let Phase1Result::Decided(d3) = snapshot.evaluate_phase1(&proc_meta, None) else {
        panic!("expected quoted process rule");
    };
    assert_eq!(d3.action, RuleAction::Policy("Quoted # ; // Group".into()));

    let mut ads_443 = domain_meta("banner.ads.example.com", 443);
    ads_443.process_name = None;
    let Phase1Result::Decided(d4) = snapshot.evaluate_phase1(&ads_443, None) else {
        panic!("expected nested DOMAIN-SET AND match");
    };
    assert_eq!(d4.action, RuleAction::Reject);

    let mut ads_80 = domain_meta("banner.ads.example.com", 80);
    ads_80.process_name = None;
    let Phase1Result::Decided(d5) = snapshot.evaluate_phase1(&ads_80, None) else {
        panic!("expected unquoted FINAL match");
    };
    assert_eq!(d5.action, RuleAction::Policy("My Group".into()));
}

#[test]
fn serde_json_roundtrip_decision_and_value_types() {
    let decision = RuleDecision {
        action: RuleAction::Policy("SMART".into()),
        attribution: RuleAttribution {
            rule_index: 4,
            source_line: 19,
            rule_summary: Arc::from("DOMAIN-SUFFIX,example.com,SMART"),
            rule_set_name: Some(Arc::from("global.list")),
            rule_set_line: Some(12),
            eval_micros: 15,
        },
        resolved_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
    };
    let encoded = serde_json::to_string(&decision).expect("serialize decision");
    let decoded: RuleDecision = serde_json::from_str(&encoded).expect("deserialize decision");
    assert_eq!(decoded, decision);

    let cidr = IpCidrNet::parse("2001:db8::/32").expect("v6 cidr");
    let cidr_json = serde_json::to_string(&cidr).expect("serialize cidr");
    assert_eq!(cidr_json, "\"2001:db8::/32\"");
    let cidr_back: IpCidrNet = serde_json::from_str(&cidr_json).expect("deserialize cidr");
    assert_eq!(cidr_back, cidr);

    let ports = PortSpec::parse("80,443,8000-8080").expect("ports");
    let ports_json = serde_json::to_string(&ports).expect("serialize ports");
    let ports_back: PortSpec = serde_json::from_str(&ports_json).expect("deserialize ports");
    assert_eq!(ports_back, ports);

    let proto_json = serde_json::to_string(&ProtocolPredicate::Quic).expect("serialize proto");
    let proto_back: ProtocolPredicate =
        serde_json::from_str(&proto_json).expect("deserialize proto");
    assert_eq!(proto_back, ProtocolPredicate::Quic);
}

#[derive(Debug, Clone)]
enum GenRuleSpec {
    Domain(String, u8),
    Suffix(String, u8),
    Keyword(String, u8),
    DestPort(u16, u8),
}

fn reference_linear_eval(rules: &[CompiledRule], domain: &str, port: u16) -> RuleAction {
    for rule in rules {
        let matched = match &rule.kind {
            CompiledRuleKind::Match(Condition::Domain(d)) => domain.eq_ignore_ascii_case(d),
            CompiledRuleKind::Match(Condition::DomainSuffix(s)) => {
                domain.eq_ignore_ascii_case(s)
                    || domain
                        .to_ascii_lowercase()
                        .ends_with(&format!(".{}", s.to_ascii_lowercase()))
            }
            CompiledRuleKind::Match(Condition::DomainKeyword(k)) => domain
                .to_ascii_lowercase()
                .contains(&k.to_ascii_lowercase()),
            CompiledRuleKind::Match(Condition::DestPort(spec)) => spec.matches(port),
            CompiledRuleKind::Final { .. } => true,
            _ => false,
        };
        if matched {
            return rule.action.clone();
        }
    }
    RuleAction::Direct
}

fn rule_spec_strategy() -> impl Strategy<Value = GenRuleSpec> {
    let domains = prop_oneof![
        Just("example.com".to_owned()),
        Just("api.example.com".to_owned()),
        Just("sub.api.example.com".to_owned()),
        Just("notexample.com".to_owned()),
        Just("example.org".to_owned()),
    ];
    let keywords = prop_oneof![
        Just("api".to_owned()),
        Just("example".to_owned()),
        Just("sub".to_owned()),
    ];
    let ports = prop_oneof![Just(80u16), Just(443u16), Just(8080u16)];
    prop_oneof![
        (domains.clone(), 0u8..4).prop_map(|(d, p)| GenRuleSpec::Domain(d, p)),
        (domains, 0u8..4).prop_map(|(d, p)| GenRuleSpec::Suffix(d, p)),
        (keywords, 0u8..4).prop_map(|(k, p)| GenRuleSpec::Keyword(k, p)),
        (ports, 0u8..4).prop_map(|(pt, p)| GenRuleSpec::DestPort(pt, p)),
    ]
}

proptest! {
    #[test]
    fn trie_indexed_snapshot_matches_linear_precedence(
        specs in proptest::collection::vec(rule_spec_strategy(), 1..25),
        query_domain in prop_oneof![
            Just("example.com"),
            Just("api.example.com"),
            Just("sub.api.example.com"),
            Just("notexample.com"),
            Just("other.example.net"),
        ],
        query_port in prop_oneof![Just(80u16), Just(443u16), Just(8080u16)],
    ) {
        let mut compiled = Vec::with_capacity(specs.len() + 1);
        for (idx, spec) in specs.into_iter().enumerate() {
            let line = u32::try_from(idx + 1).expect("line");
            let (cond, policy_id) = match spec {
                GenRuleSpec::Domain(d, p) => (Condition::Domain(d), p),
                GenRuleSpec::Suffix(s, p) => (Condition::DomainSuffix(s), p),
                GenRuleSpec::Keyword(k, p) => (Condition::DomainKeyword(k), p),
                GenRuleSpec::DestPort(pt, p) => (Condition::DestPort(PortSpec::single(pt)), p),
            };
            compiled.push(CompiledRule {
                index: idx,
                source_line: line,
                summary: Arc::from(format!("rule-{idx}")),
                kind: CompiledRuleKind::Match(cond),
                action: RuleAction::Policy(format!("P{policy_id}")),
                pre_matching: false,
            });
        }
        compiled.push(CompiledRule {
            index: compiled.len(),
            source_line: 999,
            summary: Arc::from("FINAL,DIRECT"),
            kind: CompiledRuleKind::Final { dns_failed: false },
            action: RuleAction::Direct,
            pre_matching: false,
        });

        let expected = reference_linear_eval(&compiled, query_domain, query_port);
        let snapshot = RouterSnapshot::new(compiled, Arc::new(EmptyGeoAsn), Vec::new());
        let meta = domain_meta(query_domain, query_port);
        let Phase1Result::Decided(actual) = snapshot.evaluate_phase1(&meta, None) else {
            prop_assert!(false, "domain/port rules must never require DNS");
            unreachable!();
        };
        prop_assert_eq!(actual.action, expected);
    }

    #[test]
    fn fuzz_rule_line_parser_never_panics(line in ".*") {
        let resources = RuleResources::new();
        let _ = parse_rule_line(&line, 1, &resources);
        let _ = parse_rule_set("fuzz.list", &line, false);
    }
}

#[test]
fn domain_wildcard_and_platform_tags_evaluate_accurately() {
    let mut resources = RuleResources::new();
    resources.insert_rule_set_text(
        "wild.list",
        "DOMAIN-WILDCARD,rs-?.example.org\nDOMAIN,rs-ios.example.org #!ios-only\n",
    );

    let rules_text = "\
DOMAIN-WILDCARD,ad-*.example.com,REJECT,pre-matching#!macos-only
AND,((DOMAIN-WILDCARD,api-?.cdn.*.example.net),(DEST-PORT,443)),PROXY
DOMAIN,ios-only.example.com,REJECT #!ios-only
DOMAIN,mac-only.example.com,PROXY #!macos-only
RULE-SET,wild.list,PROXY
FINAL,DIRECT
";
    let snap = RouterSnapshot::from_rules_text(rules_text, &resources, Arc::new(EmptyGeoAsn))
        .expect("compile snapshot");

    // Pre-matching on DOMAIN-WILDCARD with attached `#!macos-only`.
    if cfg!(target_os = "macos") {
        assert_eq!(
            snap.evaluate_dns_pre_match("AD-123.EXAMPLE.COM.")
                .map(|d| d.action),
            Some(RuleAction::Reject)
        );
        assert!(snap.evaluate_dns_pre_match("clean.example.com").is_none());
    }

    // Nested AND + DOMAIN-WILDCARD (`?` matches 1 char, `*` matches 0+ chars).
    let Phase1Result::Decided(d_match) =
        snap.evaluate_phase1(&domain_meta("api-1.cdn.us-west.example.net", 443), None)
    else {
        panic!("expected Phase1 decided");
    };
    assert_eq!(d_match.action, RuleAction::Policy("PROXY".to_owned()));

    let Phase1Result::Decided(d_no_match) =
        snap.evaluate_phase1(&domain_meta("api-12.cdn.us.example.net", 443), None)
    else {
        panic!("expected Phase1 decided");
    };
    assert_eq!(d_no_match.action, RuleAction::Direct);

    // RULE-SET DOMAIN-WILDCARD match.
    let Phase1Result::Decided(d_rs) =
        snap.evaluate_phase1(&domain_meta("rs-a.example.org", 443), None)
    else {
        panic!("expected Phase1 decided");
    };
    assert_eq!(d_rs.action, RuleAction::Policy("PROXY".to_owned()));

    // Platform tag filtering on macOS.
    if cfg!(target_os = "macos") {
        let Phase1Result::Decided(d_mac) =
            snap.evaluate_phase1(&domain_meta("mac-only.example.com", 443), None)
        else {
            panic!("expected Phase1 decided");
        };
        assert_eq!(d_mac.action, RuleAction::Policy("PROXY".to_owned()));

        let Phase1Result::Decided(d_ios) =
            snap.evaluate_phase1(&domain_meta("ios-only.example.com", 443), None)
        else {
            panic!("expected Phase1 decided");
        };
        assert_eq!(d_ios.action, RuleAction::Direct);
    }

    // Platform tag inside an inline comment must NOT filter out the rule.
    let comment_rules = "\
DOMAIN,commented.example.com,PROXY # note mentioning #!ios-only
FINAL,DIRECT
";
    let snap2 = RouterSnapshot::from_rules_text(
        comment_rules,
        &RuleResources::new(),
        Arc::new(EmptyGeoAsn),
    )
    .expect("compile commented platform tag");
    let Phase1Result::Decided(d_comment) =
        snap2.evaluate_phase1(&domain_meta("commented.example.com", 443), None)
    else {
        panic!("expected Phase1 decided");
    };
    assert_eq!(d_comment.action, RuleAction::Policy("PROXY".to_owned()));
}

#[test]
fn rule_hit_counters_and_explain_evaluation_trace_skipped_reasons_and_sources() {
    let rules_text = "\
IN-PORT,1089,PROXY
PROCESS-NAME,safari,DIRECT
IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
DOMAIN,hit.example.com,PROXY
FINAL,DIRECT
";
    let (rules, warnings) =
        crate::parse_rules_text(rules_text, &RuleResources::new()).expect("parse");
    let sources = vec![
        crate::RuleSource::Temp,
        crate::RuleSource::Profile,
        crate::RuleSource::Module(Arc::from("lan-bypass")),
        crate::RuleSource::Profile,
        crate::RuleSource::Profile,
    ];
    let snap = RouterSnapshot::new_with_sources(rules, sources, Arc::new(EmptyGeoAsn), warnings);

    // Explain evaluation traces notable skipped rules without mutating hit counters.
    let meta = domain_meta("hit.example.com", 443);
    let trace = snap.explain_evaluation(&meta, Some(6152), None, false);
    assert_eq!(trace.winning_source, crate::RuleSource::Profile);
    assert_eq!(
        trace.decision.action,
        RuleAction::Policy("PROXY".to_owned())
    );
    assert_eq!(trace.skipped.len(), 3);
    assert!(trace.skipped[0].reason.contains("IN-PORT"));
    assert!(trace.skipped[1].reason.contains("PROCESS-NAME"));
    assert!(trace.skipped[2].reason.contains("no-resolve"));
    assert_eq!(trace.skipped[0].source, crate::RuleSource::Temp);
    assert_eq!(
        trace.skipped[2].source,
        crate::RuleSource::Module(Arc::from("lan-bypass"))
    );
    assert!(snap.rule_hit_counts().iter().all(|s| s.hits == 0));

    // Real evaluations increment per-rule hit counts and reset_hit_counts zeroes them.
    let _ = snap.evaluate_phase1(&meta, Some(6152));
    let _ = snap.evaluate_phase1(&meta, Some(1089));
    let stats = snap.rule_hit_counts();
    assert_eq!(stats[0].hits, 1);
    assert_eq!(stats[3].hits, 1);

    snap.reset_hit_counts();
    assert!(snap.rule_hit_counts().iter().all(|s| s.hits == 0));

    // [M2] Readonly evaluation does NOT increment hit counters, and `explain_evaluation` with
    // `tier2_dns_failed = true` short-circuits to `FINAL,...,dns-failed`.
    let _ = snap.evaluate_phase1_readonly(&meta, Some(6152));
    assert!(snap.rule_hit_counts().iter().all(|s| s.hits == 0));

    let dns_fail_rules = "\
IP-CIDR,203.0.113.0/24,DIRECT
DOMAIN,after-ip.example.com,REJECT
FINAL,PROXY,dns-failed
";
    let dns_fail_snap = RouterSnapshot::from_rules_text(
        dns_fail_rules,
        &RuleResources::new(),
        Arc::new(EmptyGeoAsn),
    )
    .expect("dns-failed snap");
    let fail_trace = dns_fail_snap.explain_evaluation(
        &domain_meta("after-ip.example.com", 443),
        None,
        None,
        true,
    );
    assert_eq!(
        fail_trace.decision.action,
        RuleAction::Policy("PROXY".to_owned())
    );
    assert!(
        fail_trace
            .decision
            .attribution
            .rule_summary
            .contains("dns-failed")
    );
}

#[test]
fn router_engine_outbound_mode_overrides_rule_direct_and_global() {
    use crate::OutboundMode;

    let rules_text = "\
        DOMAIN,ads.example.com,REJECT,pre-matching\n\
        DOMAIN,direct.example.com,DIRECT\n\
        IP-CIDR,203.0.113.0/24,PROXY\n\
        FINAL,SMART\n";
    let snapshot = Arc::new(
        RouterSnapshot::from_rules_text(rules_text, &RuleResources::new(), Arc::new(EmptyGeoAsn))
            .expect("compile rules"),
    );
    let engine = RouterEngine::new(snapshot);
    let dns = MockDns::new();

    // Default Rule mode preserves pre-matching and normal rule evaluation.
    assert_eq!(
        engine.routing_mode(),
        (OutboundMode::Rule, Arc::from("DIRECT"))
    );
    assert!(engine.evaluate_dns_pre_match("ads.example.com").is_some());
    let rule_dec = block_on(engine.evaluate(&domain_meta("ads.example.com", 443), None, &dns));
    assert_eq!(rule_dec.action, RuleAction::Reject);

    // Direct mode bypasses pre-matching and all rules immediately.
    engine.set_routing_mode(OutboundMode::Direct, None);
    assert_eq!(
        engine.routing_mode(),
        (OutboundMode::Direct, Arc::from("DIRECT"))
    );
    assert!(engine.evaluate_dns_pre_match("ads.example.com").is_none());
    let Phase1Result::Decided(direct_p1) =
        engine.evaluate_phase1(&domain_meta("ads.example.com", 443), None)
    else {
        panic!("Direct mode must decide immediately in Phase 1");
    };
    assert_eq!(direct_p1.action, RuleAction::Direct);
    assert_eq!(
        direct_p1.attribution.rule_summary.as_ref(),
        "OUTBOUND-MODE,DIRECT"
    );
    assert_eq!(direct_p1.attribution.source_line, 0);
    let direct_ro =
        block_on(engine.evaluate_readonly(&domain_meta("foreign.example.org", 443), None, &dns));
    assert_eq!(direct_ro.action, RuleAction::Direct);

    // Global mode routes external targets to global_policy while keeping loopback/link-local direct.
    engine.set_routing_mode(OutboundMode::Global, Some(Arc::from("Proxy")));
    assert_eq!(
        engine.routing_mode(),
        (OutboundMode::Global, Arc::from("Proxy"))
    );
    assert!(engine.evaluate_dns_pre_match("ads.example.com").is_none());

    let global_dec = block_on(engine.evaluate(&domain_meta("direct.example.com", 443), None, &dns));
    assert_eq!(global_dec.action, RuleAction::Policy("Proxy".to_owned()));
    assert_eq!(
        global_dec.attribution.rule_summary.as_ref(),
        "OUTBOUND-MODE,GLOBAL"
    );

    for local_meta in [
        ip_meta("127.0.0.1".parse().unwrap(), 6152),
        ip_meta("::1".parse().unwrap(), 6152),
        ip_meta("169.254.10.20".parse().unwrap(), 80),
        ip_meta("fe80::1".parse().unwrap(), 80),
        domain_meta("localhost", 8080),
        domain_meta("LOCALHOST.", 8080),
    ] {
        let dec = block_on(engine.evaluate(&local_meta, None, &dns));
        assert_eq!(
            dec.action,
            RuleAction::Direct,
            "loopback/link-local target {:?} must bypass Global proxy",
            local_meta.target.host
        );
        assert_eq!(
            dec.attribution.rule_summary.as_ref(),
            "OUTBOUND-MODE,GLOBAL"
        );
    }

    // Global mode with built-in DIRECT and REJECT target names maps to built-in RuleAction.
    engine.set_routing_mode(OutboundMode::Global, Some(Arc::from("DIRECT")));
    let g_dir = block_on(engine.evaluate(&domain_meta("example.com", 443), None, &dns));
    assert_eq!(g_dir.action, RuleAction::Direct);

    engine.set_routing_mode(OutboundMode::Global, Some(Arc::from("REJECT")));
    let g_rej = block_on(engine.evaluate(&domain_meta("example.com", 443), None, &dns));
    assert_eq!(g_rej.action, RuleAction::Reject);

    // Switching back to Rule preserves global_policy when None is passed.
    engine.set_routing_mode(OutboundMode::Rule, None);
    assert_eq!(
        engine.routing_mode(),
        (OutboundMode::Rule, Arc::from("REJECT"))
    );
    assert!(engine.evaluate_dns_pre_match("ads.example.com").is_some());
}

#[test]
fn domain_set_matcher_memory_footprint_and_deduplication_sanity() {
    use crate::{DomainSetMatcher, parse_domain_set, parse_domain_set_matcher};

    // 10,000 unique domains (plus duplicate lines) must fit comfortably under 600 KiB.
    let mut payload = String::with_capacity(260_000);
    for i in 0..5_000usize {
        payload.push_str(&format!(".s{i}.cdn.example.com\n"));
        payload.push_str(&format!("host-{i}.service.example.org\n"));
    }
    // Duplicate entries must consume zero extra slab or table slots.
    let base = DomainSetMatcher::from_text(&payload);
    assert_eq!(base.len(), 10_000);

    let mut with_dups = payload.clone();
    for i in 0..500usize {
        with_dups.push_str(&format!(".S{i}.CDN.EXAMPLE.COM. # dup comment\n"));
        with_dups.push_str(&format!("HOST-{i}.SERVICE.EXAMPLE.ORG.\n"));
    }
    let dedup = parse_domain_set_matcher(&with_dups);
    assert_eq!(dedup.len(), base.len());
    assert_eq!(dedup.slab_bytes(), base.slab_bytes());
    assert_eq!(dedup.table_bytes(), base.table_bytes());

    let total_bytes = dedup.slab_bytes() + dedup.table_bytes();
    assert!(
        total_bytes < 600 * 1024,
        "10,000-domain DomainSetMatcher used {total_bytes} bytes (>= 600 KiB)"
    );

    // Spot-check exact, apex, subdomain, non-boundary, and >260-byte long-domain parity.
    let trie = parse_domain_set(&with_dups);
    let long_sub = format!("{}.s42.cdn.example.com", "a".repeat(260));
    let long_miss = format!("{}.other.example.net", "b".repeat(260));
    for q in [
        "s0.cdn.example.com",
        "edge.s0.cdn.example.com.",
        "nots0.cdn.example.com",
        "HOST-4999.service.example.org",
        "sub.host-4999.service.example.org",
        long_sub.as_str(),
        long_miss.as_str(),
        "",
        ".",
    ] {
        assert_eq!(
            dedup.contains(q),
            trie.contains(q),
            "mismatch on query {q:?}"
        );
    }
}

fn arb_domain_set_line() -> impl Strategy<Value = String> {
    let base_domains = prop_oneof![
        Just("example.com"),
        Just("EXAMPLE.COM"),
        Just("sub.example.com"),
        Just("a.b.c.example.org"),
        Just("foo-bar.net"),
        Just("notexample.com"),
        Just("x.y"),
        Just("com"),
    ];
    let prefix = prop_oneof![Just(""), Just("."), Just(".."), Just("  .")];
    let suffix = prop_oneof![
        Just(""),
        Just("."),
        Just(" # inline comment"),
        Just(" // slash comment"),
        Just(" ; semi comment"),
        Just("  "),
    ];
    (prefix, base_domains, suffix).prop_map(|(pre, dom, suf)| format!("{pre}{dom}{suf}"))
}

fn arb_query_domain() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("example.com".to_owned()),
        Just("EXAMPLE.COM.".to_owned()),
        Just("api.example.com".to_owned()),
        Just("deep.sub.example.com.".to_owned()),
        Just("notexample.com".to_owned()),
        Just("sub.notexample.com".to_owned()),
        Just("a.b.c.example.org".to_owned()),
        Just("z.a.b.c.example.org".to_owned()),
        Just("foo-bar.net".to_owned()),
        Just("sub.foo-bar.net".to_owned()),
        Just("x.y".to_owned()),
        Just("com".to_owned()),
        Just(".example.com".to_owned()),
        Just("".to_owned()),
        Just(".".to_owned()),
        // > 260-byte hostname exercising the heap-fallback lowercase path.
        Just(format!("{}.sub.example.com", "label12345".repeat(27))),
        Just(format!("{}.notexample.com", "label12345".repeat(27))),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]
    #[test]
    fn proptest_domain_set_matcher_matches_domain_trie_exactly(
        lines in prop::collection::vec(arb_domain_set_line(), 0..40),
        queries in prop::collection::vec(arb_query_domain(), 1..20),
    ) {
        let payload = lines.join("\n");
        let matcher = crate::DomainSetMatcher::from_text(&payload);
        let trie = parse_domain_set(&payload);
        for query in queries {
            prop_assert_eq!(
                matcher.contains(&query),
                trie.contains(&query),
                "payload={:?}, query={:?}",
                payload,
                query
            );
        }
    }
}

/// Pure linear reference evaluator over a `RULE-SET`'s entries matching the exact pre-accelerator
/// loop in `RouterSnapshot`.
fn linear_eval_ruleset_entries(
    entries: &[crate::RuleSetEntry],
    meta: &SessionMeta,
    inbound_port: Option<u16>,
    resolved_ips: Option<&[IpAddr]>,
    geo_asn: &dyn GeoAsnLookup,
    force_no_resolve: bool,
) -> Result<Option<(usize, Option<IpAddr>)>, ()> {
    let ctx = crate::rule::EvalCtx {
        meta,
        inbound_port,
        resolved_ips,
        geo_asn,
        force_no_resolve,
    };
    for (idx, entry) in entries.iter().enumerate() {
        match entry.condition.eval(&ctx) {
            crate::rule::CondEval::Matched(ip) => return Ok(Some((idx, ip))),
            crate::rule::CondEval::NeedsDns => return Err(()),
            crate::rule::CondEval::NotMatched => {}
        }
    }
    Ok(None)
}

fn arb_ruleset_entry_line() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("DOMAIN,api.example.com".to_owned()),
        Just("DOMAIN,sub.alpha.org".to_owned()),
        Just("DOMAIN-SUFFIX,example.com".to_owned()),
        Just("DOMAIN-SUFFIX,alpha.org".to_owned()),
        Just("DOMAIN-SUFFIX,sub.alpha.org".to_owned()),
        Just("DOMAIN-KEYWORD,shop".to_owned()),
        Just("DOMAIN-KEYWORD,cdn".to_owned()),
        Just("DEST-PORT,443".to_owned()),
        Just("DEST-PORT,80".to_owned()),
        Just("IP-CIDR,0.0.0.0/0,no-resolve".to_owned()),
        Just("IP-CIDR,0.0.0.0/0".to_owned()),
        Just("IP-CIDR,255.255.255.255/32,no-resolve".to_owned()),
        Just("IP-CIDR,10.0.0.0/8,no-resolve".to_owned()),
        Just("IP-CIDR,10.1.0.0/16".to_owned()),
        Just("IP-CIDR,10.1.2.0/24,no-resolve".to_owned()),
        Just("IP-CIDR,10.1.2.3/32".to_owned()),
        Just("IP-CIDR,192.168.1.0/24,no-resolve".to_owned()),
        Just("IP-CIDR,203.0.113.0/24".to_owned()),
        Just("IP-CIDR6,::/0,no-resolve".to_owned()),
        Just("IP-CIDR6,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128,no-resolve".to_owned()),
        Just("IP-CIDR6,64:ff9b::/96,no-resolve".to_owned()),
        Just("IP-CIDR6,2001:db8::/32".to_owned()),
        Just("IP-CIDR6,2001:db8:1::/48,no-resolve".to_owned()),
        Just("GEOIP,CN,no-resolve".to_owned()),
        Just("GEOIP,US".to_owned()),
        Just("IP-ASN,13335,no-resolve".to_owned()),
        Just("AND,((DEST-PORT,80),(IP-CIDR,10.1.2.0/24))".to_owned()),
        Just("OR,((DOMAIN-KEYWORD,video),(IP-CIDR,192.168.1.0/24,no-resolve))".to_owned()),
        Just("NOT,((DEST-PORT,443))".to_owned()),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]
    #[test]
    fn proptest_ruleset_accelerator_matches_linear_scan_exactly(
        lines in prop::collection::vec(arb_ruleset_entry_line(), 0..40),
        force_no_resolve in any::<bool>(),
        port in prop_oneof![Just(80u16), Just(443u16), Just(8080u16)],
        domain in prop_oneof![
            Just("api.example.com"),
            Just("www.example.com"),
            Just("sub.alpha.org"),
            Just("shop.cdn.net"),
            Just("video.unknown.tld"),
            Just("miss.other.tld"),
        ],
        ip_idx_a in 0usize..10,
        ip_idx_b in 0usize..10,
    ) {
        let test_ips: [IpAddr; 10] = [
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            IpAddr::V4(Ipv4Addr::new(10, 1, 9, 9)),
            IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
            IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
            IpAddr::V6("2001:db8:1::1".parse().unwrap()),
            IpAddr::V6("2001:db8:2::1".parse().unwrap()),
            IpAddr::V6("64:ff9b::10.1.2.3".parse().unwrap()),
            IpAddr::V6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()),
        ];

        let ruleset_text = lines.join("\n");
        let mut resources = RuleResources::new();
        resources.insert_rule_set_text("prop.list", ruleset_text.clone());

        let mut geo = StaticGeoAsnMap::new();
        geo.insert_country(
            IpCidrNet::v4(Ipv4Addr::new(203, 0, 113, 7), 32).unwrap(),
            "US",
        );
        geo.insert_country(
            IpCidrNet::v4(Ipv4Addr::new(192, 168, 1, 42), 32).unwrap(),
            "CN",
        );
        geo.insert_asn(IpCidrNet::v4(Ipv4Addr::new(10, 1, 2, 3), 32).unwrap(), 13335);
        let geo: Arc<dyn GeoAsnLookup> = Arc::new(geo);

        let no_resolve_opt = if force_no_resolve { ",no-resolve" } else { "" };
        let rule_line = format!("RULE-SET,prop.list,REJECT{no_resolve_opt},pre-matching\nFINAL,DIRECT");
        let snap = RouterSnapshot::from_rules_text(&rule_line, &resources, Arc::clone(&geo))
            .expect("compile snapshot");
        let (entries, _) = parse_rule_set("prop.list", &ruleset_text, force_no_resolve);

        // 1) Phase 1 unresolved domain check.
        let meta_dom = domain_meta(domain, port);
        let p1_actual = snap.evaluate_phase1_readonly(&meta_dom, Some(7890));
        let p1_linear = linear_eval_ruleset_entries(
            &entries,
            &meta_dom,
            Some(7890),
            None,
            geo.as_ref(),
            force_no_resolve,
        );
        match (p1_actual, p1_linear) {
            (Phase1Result::NeedsTier2Dns { resume_index, .. }, Err(())) => {
                prop_assert_eq!(resume_index, 0);
            }
            (Phase1Result::Decided(dec), Ok(Some((entry_idx, exp_ip)))) => {
                prop_assert_eq!(dec.action, RuleAction::Reject);
                prop_assert_eq!(dec.attribution.rule_set_line, Some(entries[entry_idx].source_line));
                prop_assert_eq!(
                    dec.attribution.rule_summary.as_ref(),
                    entries[entry_idx].summary.as_ref()
                );
                prop_assert_eq!(dec.resolved_ip, exp_ip);
            }
            (Phase1Result::Decided(dec), Ok(None)) => {
                prop_assert_eq!(dec.action, RuleAction::Direct);
                prop_assert_eq!(dec.attribution.rule_set_line, None);
            }
            (other, exp) => {
                prop_assert!(false, "Phase1 mismatch: actual={other:?}, linear={exp:?}");
            }
        }

        // 2) Phase 2 multi-IP slice check (preserving exact rule_set_line + resolved_ip).
        let multi_ips = [test_ips[ip_idx_a], test_ips[ip_idx_b]];
        let p2_actual = snap.evaluate_phase2_readonly(&meta_dom, Some(7890), 0, Ok(&multi_ips));
        let p2_linear = linear_eval_ruleset_entries(
            &entries,
            &meta_dom,
            Some(7890),
            Some(&multi_ips),
            geo.as_ref(),
            force_no_resolve,
        )
        .expect("Phase 2 never returns NeedsDns");
        match p2_linear {
            Some((entry_idx, exp_ip)) => {
                prop_assert_eq!(p2_actual.action, RuleAction::Reject);
                prop_assert_eq!(
                    p2_actual.attribution.rule_set_line,
                    Some(entries[entry_idx].source_line)
                );
                prop_assert_eq!(
                    p2_actual.attribution.rule_summary.as_ref(),
                    entries[entry_idx].summary.as_ref()
                );
                prop_assert_eq!(p2_actual.resolved_ip, exp_ip.or(Some(multi_ips[0])));
            }
            None => {
                prop_assert_eq!(p2_actual.action, RuleAction::Direct);
                prop_assert_eq!(p2_actual.attribution.rule_set_line, None);
            }
        }

        // 3) IP-literal Phase 1 check (including IPv4-mapped IPv6 and NAT64).
        let meta_ip = ip_meta(test_ips[ip_idx_a], port);
        let ip_slice = [test_ips[ip_idx_a]];
        let ip_actual = snap.evaluate_phase1_readonly(&meta_ip, Some(7890));
        let ip_linear = linear_eval_ruleset_entries(
            &entries,
            &meta_ip,
            Some(7890),
            Some(&ip_slice),
            geo.as_ref(),
            force_no_resolve,
        )
        .expect("IP target never returns NeedsDns");
        match (ip_actual, ip_linear) {
            (Phase1Result::Decided(dec), Some((entry_idx, exp_ip))) => {
                prop_assert_eq!(dec.action, RuleAction::Reject);
                prop_assert_eq!(dec.attribution.rule_set_line, Some(entries[entry_idx].source_line));
                prop_assert_eq!(dec.resolved_ip, exp_ip.or(Some(test_ips[ip_idx_a])));
            }
            (Phase1Result::Decided(dec), None) => {
                prop_assert_eq!(dec.action, RuleAction::Direct);
                prop_assert_eq!(dec.attribution.rule_set_line, None);
            }
            (other, exp) => {
                prop_assert!(false, "IP Phase1 mismatch: actual={other:?}, linear={exp:?}");
            }
        }

        // 4) DNS pre-matching equivalence.
        let pre_actual = snap.evaluate_dns_pre_match(domain);
        let pre_linear = entries
            .iter()
            .position(|e| e.condition.eval_domain_only(domain) == Some(true));
        match (pre_actual, pre_linear) {
            (Some(dec), Some(entry_idx)) => {
                prop_assert_eq!(dec.action, RuleAction::Reject);
                prop_assert_eq!(dec.attribution.rule_set_line, Some(entries[entry_idx].source_line));
            }
            (None, None) => {}
            (other, exp) => {
                prop_assert!(false, "pre-match mismatch: actual={other:?}, linear={exp:?}");
            }
        }
    }
}

#[test]
fn ruleset_accelerator_65k_rules_across_27_rulesets_scaling_latency() {
    use std::fmt::Write as _;
    use std::time::Instant;

    const NUM_SETS: usize = 27;
    const TOTAL_DOMAINS: usize = 50_000;
    const TOTAL_CIDRS: usize = 15_000;

    let mut resources = RuleResources::new();
    let mut top_rules = String::new();

    for set_idx in 0..NUM_SETS {
        let mut body = String::with_capacity(64 * 1024);
        let dom_start = set_idx * TOTAL_DOMAINS / NUM_SETS;
        let dom_end = (set_idx + 1) * TOTAL_DOMAINS / NUM_SETS;
        for d in dom_start..dom_end {
            let _ = writeln!(body, "DOMAIN-SUFFIX,svc-{d:05}.s{set_idx:02}.example.net");
        }
        let cidr_start = set_idx * TOTAL_CIDRS / NUM_SETS;
        let cidr_end = (set_idx + 1) * TOTAL_CIDRS / NUM_SETS;
        for c in cidr_start..cidr_end {
            if c % 5 == 0 {
                // IPv6 /48 entry
                let hi = (c >> 16) & 0xffff;
                let lo = c & 0xffff;
                let _ = writeln!(body, "IP-CIDR6,2001:db8:{hi:x}:{lo:x}::/64,no-resolve");
            } else {
                // IPv4 /24 entry across 11.x.y.0/24..14.x.y.0/24
                let a = 11 + ((c >> 16) & 0x3);
                let b = (c >> 8) & 0xff;
                let octet3 = c & 0xff;
                let _ = writeln!(body, "IP-CIDR,{a}.{b}.{octet3}.0/24,no-resolve");
            }
        }
        let name = format!("set-{set_idx:02}.list");
        resources.insert_rule_set_text(name.clone(), body);
        let _ = writeln!(top_rules, "RULE-SET,{name},Policy{set_idx:02},no-resolve");
    }
    top_rules.push_str("FINAL,DIRECT\n");

    let compile_start = Instant::now();
    let snap = RouterSnapshot::from_rules_text(&top_rules, &resources, Arc::new(EmptyGeoAsn))
        .expect("compile 65k rules across 27 rulesets");
    let compile_ms = compile_start.elapsed().as_secs_f64() * 1000.0;

    let head_meta = domain_meta("edge.svc-00010.s00.example.net", 443);
    let mid_meta = domain_meta("edge.svc-25000.s13.example.net", 443);
    let tail_ip_c = TOTAL_CIDRS - 1;
    let tail_a = u8::try_from(11 + ((tail_ip_c >> 16) & 0x3)).unwrap();
    let tail_b = u8::try_from((tail_ip_c >> 8) & 0xff).unwrap();
    let tail_c = u8::try_from(tail_ip_c & 0xff).unwrap();
    let tail_cidr_meta = ip_meta(IpAddr::V4(Ipv4Addr::new(tail_a, tail_b, tail_c, 42)), 443);
    let miss_meta = domain_meta("unmatched.fallthrough.invalid", 443);

    // Sanity check exact routing decisions before timing.
    assert!(matches!(
        snap.evaluate_phase1_readonly(&head_meta, None),
        Phase1Result::Decided(ref d) if d.action == RuleAction::Policy("Policy00".into())
    ));
    assert!(matches!(
        snap.evaluate_phase1_readonly(&mid_meta, None),
        Phase1Result::Decided(ref d) if d.action == RuleAction::Policy("Policy13".into())
    ));
    assert!(matches!(
        snap.evaluate_phase1_readonly(&tail_cidr_meta, None),
        Phase1Result::Decided(ref d) if d.action == RuleAction::Policy("Policy26".into())
    ));
    assert!(matches!(
        snap.evaluate_phase1_readonly(&miss_meta, None),
        Phase1Result::Decided(ref d) if d.action == RuleAction::Direct
    ));

    let iters = 2_000u32;
    let bench = |meta: &SessionMeta| -> f64 {
        let start = Instant::now();
        for _ in 0..iters {
            let res = snap.evaluate_phase1_readonly(meta, None);
            std::hint::black_box(res);
        }
        start.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iters)
    };

    let head_us = bench(&head_meta);
    let mid_us = bench(&mid_meta);
    let tail_us = bench(&tail_cidr_meta);
    let miss_us = bench(&miss_meta);
    eprintln!(
        "65k rules / 27 rulesets: compile={compile_ms:.1}ms head={head_us:.2}us mid={mid_us:.2}us tail_cidr={tail_us:.2}us fallthrough={miss_us:.2}us"
    );

    // Release builds stay well under 10 us across all four cases; keep debug builds bounded too.
    let ceiling_us = if cfg!(debug_assertions) { 250.0 } else { 10.0 };
    assert!(head_us < ceiling_us, "head_us={head_us:.2} >= {ceiling_us}");
    assert!(mid_us < ceiling_us, "mid_us={mid_us:.2} >= {ceiling_us}");
    assert!(tail_us < ceiling_us, "tail_us={tail_us:.2} >= {ceiling_us}");
    assert!(miss_us < ceiling_us, "miss_us={miss_us:.2} >= {ceiling_us}");
}

#[test]
fn geo_asn_lookup_org_and_is_loaded_defaults_and_static_map() {
    let ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    let other_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

    let empty = EmptyGeoAsn;
    assert!(!empty.is_loaded());
    assert_eq!(empty.lookup_asn_org(ip), None);

    let mmdb_empty = MaxMindGeoAsn::empty();
    assert!(!mmdb_empty.is_loaded());
    assert_eq!(mmdb_empty.lookup_asn_org(ip), None);

    let mut static_map = StaticGeoAsnMap::new();
    assert!(!static_map.is_loaded());
    assert_eq!(static_map.lookup_asn_org(ip), None);

    static_map.insert_asn_with_org(
        IpCidrNet::v4(Ipv4Addr::new(1, 1, 1, 0), 24).expect("cidr"),
        13335,
        "Cloudflare, Inc.",
    );
    static_map.insert_asn(
        IpCidrNet::v4(Ipv4Addr::new(8, 8, 8, 0), 24).expect("cidr"),
        15169,
    );
    assert!(static_map.is_loaded());
    assert_eq!(static_map.lookup_asn(ip), Some(13335));
    assert_eq!(
        static_map.lookup_asn_org(ip).as_deref(),
        Some("Cloudflare, Inc.")
    );
    assert_eq!(static_map.lookup_asn(other_ip), Some(15169));
    assert_eq!(static_map.lookup_asn_org(other_ip), None);
}
