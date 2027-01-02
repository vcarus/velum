//! Comprehensive unit and property tests for `velum-config-surge` (V001).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use proptest::prelude::*;
use velum_core_types::TargetHost;

use crate::{
    BautaTomlSummary, BlockQuicMode, BuiltInPolicy, DEFAULT_TEST_TIMEOUT_SECS, HostValue,
    IpVersionPref, MlDsaAlgorithm, MtProtoSecret, MtProtoSecretMode, ProfileDocument, ProxyConfig,
    ProxyGroupKind, RuleExpr, RuleKind, ShadowsocksCipher, UdpUnsupportedBehaviour,
    VELUM_DISABLED_PREFIX, WarningCode, import_surge_profile, import_surge_profile_with_raw_toml,
    tg_proxy_links,
};

const FULL_SAMPLE_PROFILE: &str = "\
#!MANAGED-CONFIG https://example.com/profile.conf interval=86400
# Top comment line
; Semicolon preamble comment

[General]
# Listener configuration
http-listen = 127.0.0.1:6152 # local HTTP
socks5-listen = 127.0.0.1:6153, 127.0.0.1:1089
mtproto-listen = 127.0.0.1:1090
mtproto-secret = ee00112233445566778899aabbccddeeff6578616d706c652e636f6d
allow-wifi-access = true
ipv6 = false
ipv6-vif = false
vif-lockdown = true
include-all-networks = true
include-local-networks = false
tun-excluded-routes = 192.0.2.0/24, 198.51.100.0/24
skip-proxy = 127.0.0.1, localhost, *.example.org
exclude-simple-hostnames = true
hijack-dns = 192.0.2.53:53, *:53
dns-server = 192.0.2.1, 198.51.100.1
encrypted-dns-server = quic://dns.example.net
rule-dns-server = quic://rule-dns.example.org
always-real-ip = *.example.net, portal.example.org
read-etc-hosts = true
use-local-host-item-for-proxy = true
block-quic = adaptive
udp-policy-not-supported-behaviour = REJECT
geoip-maxmind-url = https://example.com/Country.mmdb
internet-test-url = http://example.com/generate_204
proxy-test-url = http://example.org/generate_204
proxy-test-udp = 192.0.2.53@dns.example.com
test-timeout = 8
http-api = secret@127.0.0.1:6171
wifi-assist = true

[Proxy]
# Built-ins and native policies
DirectAlias = direct
RejectAlias = reject
GifReject = reject-tinygif
DropReject = reject-drop
BautaEdge = bauta, edge.example.com, 443, username=alice, password=super-secret-bauta-pw, sni=volto.example.net, ml-dsa-cert-fingerprint-sha256=AA:BB:CC:DD, ml-dsa-algorithm=ml-dsa-44, ech-config=AEX+TEST, obfuscation-key=b2Jmc19zZWNyZXRfa2V5X3Rlc3Q=, fec=true, fec-burst-mb=6, fec-rate-mbps=16, initial-rtt-ms=250, ip-version=v4-only, underlying-proxy=RelaySS # keep note
MasquePub = masque, [::ffff:203.0.113.20], 443, username=bob, password=super-secret-masque-pw, sni=masque.example.com, server-cert-fingerprint-sha256=11:22:33:44, ip-version=prefer-v4
RelaySS = ss, 203.0.113.10, 8388, encrypt-method=2022-blake3-aes-256-gcm, password=super-secret-ss-psk, udp-relay=true, eih=eih-secret-one:eih-secret-two, ip-version=dual
LegacySnell = snell, 198.51.100.9, 9000, psk=ignored, version=4

[Proxy Group]
Proxy = select, Auto, BautaEdge, MasquePub, DIRECT # primary group
Auto = smart, BautaEdge, MasquePub, policy-path=https://example.com/sub.txt, policy-regex-filter=\"(?i)edge|masque\", include-other-group=\"SubA, SubB\", hidden=true, url=http://example.org/test, interval=300, tolerance=50
LegacyUrlTest = url-test, BautaEdge, MasquePub

[Host]
example.com = 192.0.2.10
dual.example.com = 192.0.2.11, 2001:db8::11
*.corp.example.net = server:192.0.2.53
local.example.org = server:system
alias.example.com = target.example.net

[Rule]
# Top rule comment
DOMAIN,api.example.com,Proxy
DOMAIN-SUFFIX,ads.example.net,REJECT,pre-matching
#!velum-disabled DOMAIN-KEYWORD,paused,DIRECT
IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
IP-CIDR6,2001:db8::/32,DIRECT,no-resolve
GEOIP,CN,DIRECT
IP-ASN,64496,Proxy,no-resolve
AND,((DOMAIN-SUFFIX,example.org),(OR,((DEST-PORT,443),(NOT,((PROTOCOL,UDP)))))),Proxy,no-resolve
URL-REGEX,^https://example.com/skip,REJECT
FINAL,Proxy,dns-failed

[MITM]
enable = true
hostname = *.example.com

[Script]
demo = type=http-request,pattern=^https://example.com

[URL Rewrite]
^https://example.com/a https://example.com/b 302

[Header Rewrite]
^https://example.com/ header-add X-Test 1
";

#[test]
fn lossless_round_trip_preserves_bytes_verbatim() {
    let doc = ProfileDocument::parse(FULL_SAMPLE_PROFILE).expect("parse succeeds");
    assert_eq!(doc.to_string(), FULL_SAMPLE_PROFILE);

    // Mixed CRLF and missing final newline also round-trip byte-for-byte.
    let crlf_no_eof = "# header\r\n[General]\r\nipv6 = false # note\r\n[Rule]\r\nFINAL,DIRECT";
    let crlf_doc = ProfileDocument::parse(crlf_no_eof).expect("parse succeeds");
    assert_eq!(crlf_doc.to_string(), crlf_no_eof);

    let empty = ProfileDocument::parse("").expect("empty parse succeeds");
    assert_eq!(empty.to_string(), "");
}

#[test]
fn compile_extracts_all_general_proxy_group_host_and_rule_fields() {
    let doc = ProfileDocument::parse(FULL_SAMPLE_PROFILE).expect("parse succeeds");
    let profile = doc.compile().expect("compile succeeds");

    // General config checks.
    let g = &profile.general;
    assert_eq!(
        g.http_listen,
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6152))
    );
    assert_eq!(
        g.socks5_listen,
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6153))
    );
    assert_eq!(
        g.socks5_listen_addrs,
        vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6153),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1089),
        ]
    );
    assert_eq!(
        g.mtproto_listen,
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1090))
    );
    let mtp = g.mtproto_secret.as_ref().expect("mtproto secret parsed");
    assert_eq!(mtp.mode(), MtProtoSecretMode::FakeTlsEe);
    assert_eq!(mtp.cover_domain(), Some("example.com"));
    assert!(g.allow_wifi_access);
    assert!(!g.ipv6);
    assert!(!g.ipv6_vif);
    assert!(g.vif_lockdown);
    assert!(g.include_all_networks);
    assert!(!g.include_local_networks);
    assert_eq!(
        g.tun_excluded_routes,
        vec!["192.0.2.0/24", "198.51.100.0/24"]
    );
    assert_eq!(
        g.skip_proxy,
        vec!["127.0.0.1", "localhost", "*.example.org"]
    );
    assert!(g.exclude_simple_hostnames);
    assert_eq!(g.hijack_dns, vec!["192.0.2.53:53", "*:53"]);
    assert_eq!(g.dns_server, vec!["192.0.2.1", "198.51.100.1"]);
    assert_eq!(g.encrypted_dns_server, vec!["quic://dns.example.net"]);
    assert_eq!(g.rule_dns_server, vec!["quic://rule-dns.example.org"]);
    assert_eq!(
        g.always_real_ip,
        vec!["*.example.net", "portal.example.org"]
    );
    assert!(g.read_etc_hosts);
    assert!(g.use_local_host_item_for_proxy);
    assert_eq!(g.block_quic, BlockQuicMode::Adaptive);
    assert_eq!(
        g.udp_policy_not_supported_behaviour,
        UdpUnsupportedBehaviour::Reject
    );
    assert_eq!(
        g.geoip_maxmind_url.as_deref(),
        Some("https://example.com/Country.mmdb")
    );
    assert_eq!(
        g.internet_test_url.as_deref(),
        Some("http://example.com/generate_204")
    );
    assert_eq!(
        g.proxy_test_url.as_deref(),
        Some("http://example.org/generate_204")
    );
    assert_eq!(
        g.proxy_test_udp.as_deref(),
        Some("192.0.2.53@dns.example.com")
    );
    assert_eq!(g.test_timeout_secs, 8);

    // Proxies: 4 built-ins + bauta + masque + ss = 7 (LegacySnell skipped with warning).
    assert_eq!(profile.proxies.len(), 7);
    assert_eq!(
        profile.proxy("DirectAlias").map(|p| &p.config),
        Some(&ProxyConfig::BuiltIn(BuiltInPolicy::Direct))
    );
    assert_eq!(
        profile.proxy("RejectAlias").map(|p| &p.config),
        Some(&ProxyConfig::BuiltIn(BuiltInPolicy::Reject))
    );
    assert_eq!(
        profile.proxy("GifReject").map(|p| &p.config),
        Some(&ProxyConfig::BuiltIn(BuiltInPolicy::RejectTinygif))
    );
    assert_eq!(
        profile.proxy("DropReject").map(|p| &p.config),
        Some(&ProxyConfig::BuiltIn(BuiltInPolicy::RejectDrop))
    );

    let ProxyConfig::Bauta(bauta) = &profile.proxy("BautaEdge").expect("BautaEdge").config else {
        panic!("expected Bauta proxy");
    };
    assert_eq!(bauta.host, TargetHost::from_domain("edge.example.com"));
    assert_eq!(bauta.port, 443);
    assert_eq!(bauta.username.as_deref(), Some("alice"));
    assert_eq!(
        bauta.password.as_ref().map(|p| p.as_str()),
        Some("super-secret-bauta-pw")
    );
    assert_eq!(bauta.sni.as_deref(), Some("volto.example.net"));
    assert_eq!(
        bauta.ml_dsa_cert_fingerprint_sha256.as_deref(),
        Some("AA:BB:CC:DD")
    );
    assert_eq!(bauta.ml_dsa_algorithm, Some(MlDsaAlgorithm::MlDsa44));
    assert_eq!(bauta.ech_config.as_deref(), Some("AEX+TEST"));
    assert_eq!(
        bauta.obfuscation_key.as_ref().map(|k| k.as_str()),
        Some("b2Jmc19zZWNyZXRfa2V5X3Rlc3Q=")
    );
    assert!(bauta.fec);
    assert_eq!(bauta.fec_burst_mb, Some(6));
    assert_eq!(bauta.fec_rate_mbps, Some(16));
    assert_eq!(bauta.initial_rtt_ms, Some(250));
    assert_eq!(bauta.ip_version, IpVersionPref::V4Only);
    assert_eq!(bauta.underlying_proxy.as_deref(), Some("RelaySS"));

    // IPv4-mapped IPv6 in MasquePub is canonicalized to IPv4 via TargetHost::from_ip.
    let ProxyConfig::Masque(masque) = &profile.proxy("MasquePub").expect("MasquePub").config else {
        panic!("expected Masque proxy");
    };
    assert_eq!(
        masque.host,
        TargetHost::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20)))
    );
    assert_eq!(masque.ip_version, IpVersionPref::PreferV4);

    let ProxyConfig::Shadowsocks(ss) = &profile.proxy("RelaySS").expect("RelaySS").config else {
        panic!("expected Shadowsocks proxy");
    };
    assert_eq!(ss.cipher, ShadowsocksCipher::Blake3_2022Aes256Gcm);
    assert!(ss.udp_relay);
    assert_eq!(ss.eih.len(), 2);
    assert_eq!(ss.eih[0].as_str(), "eih-secret-one");
    assert_eq!(ss.eih[1].as_str(), "eih-secret-two");

    // Proxy groups: Select and Smart kept, LegacyUrlTest warned & skipped.
    assert_eq!(profile.proxy_groups.len(), 2);
    let select = profile.proxy_group("Proxy").expect("Proxy group");
    assert_eq!(select.kind, ProxyGroupKind::Select);
    assert_eq!(
        select.members,
        vec!["Auto", "BautaEdge", "MasquePub", "DIRECT"]
    );

    let smart = profile.proxy_group("Auto").expect("Auto group");
    assert_eq!(smart.kind, ProxyGroupKind::Smart);
    assert_eq!(smart.members, vec!["BautaEdge", "MasquePub"]);
    assert_eq!(smart.policy_paths, vec!["https://example.com/sub.txt"]);
    assert_eq!(
        smart.policy_regex_filter.as_deref(),
        Some("(?i)edge|masque")
    );
    assert_eq!(smart.include_other_groups, vec!["SubA", "SubB"]);
    assert!(smart.hidden);
    assert_eq!(smart.test_url.as_deref(), Some("http://example.org/test"));
    assert_eq!(smart.interval_secs, Some(300));
    assert_eq!(smart.tolerance_ms, Some(50));

    // Hosts.
    assert_eq!(profile.hosts.len(), 5);
    assert_eq!(
        profile.hosts[0].value,
        HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))])
    );
    assert_eq!(
        profile.hosts[1].value,
        HostValue::Ips(vec![
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
            IpAddr::V6("2001:db8::11".parse::<Ipv6Addr>().expect("valid v6")),
        ])
    );
    assert_eq!(
        profile.hosts[2].value,
        HostValue::DnsServer("192.0.2.53".to_owned())
    );
    assert_eq!(profile.hosts[3].value, HostValue::System);
    assert_eq!(
        profile.hosts[4].value,
        HostValue::Alias("target.example.net".to_owned())
    );

    // Rules: 9 supported rules (URL-REGEX warned & skipped), including 1 disabled rule.
    assert_eq!(profile.rules.len(), 9);
    assert!(profile.rules[0].enabled);
    assert!(profile.rules[1].options.pre_matching);
    assert!(!profile.rules[2].enabled);
    assert!(profile.rules[3].options.no_resolve);
    assert!(profile.rules[8].options.dns_failed);
    assert_eq!(profile.rules[8].policy, "Proxy");

    // Nested logical rule AST verification.
    let logical = &profile.rules[7];
    assert!(logical.enabled);
    assert_eq!(logical.policy, "Proxy");
    assert!(logical.options.no_resolve);
    match &logical.expr {
        RuleExpr::And(children) => {
            assert_eq!(children.len(), 2);
            assert!(matches!(
                &children[0],
                RuleExpr::Leaf {
                    kind: RuleKind::DomainSuffix,
                    pattern: Some(p),
                    ..
                } if p == "example.org"
            ));
            match &children[1] {
                RuleExpr::Or(or_children) => {
                    assert_eq!(or_children.len(), 2);
                    assert!(matches!(
                        &or_children[0],
                        RuleExpr::Leaf {
                            kind: RuleKind::DestPort,
                            pattern: Some(p),
                            ..
                        } if p == "443"
                    ));
                    assert!(matches!(
                        &or_children[1],
                        RuleExpr::Not(inner) if matches!(
                            inner.as_ref(),
                            RuleExpr::Leaf {
                                kind: RuleKind::Protocol,
                                pattern: Some(p),
                                ..
                            } if p == "UDP"
                        )
                    ));
                }
                other => panic!("expected Or child, got {other:?}"),
            }
        }
        other => panic!("expected And expr, got {other:?}"),
    }

    // Verify expected warnings were recorded with accurate categories.
    let codes: Vec<WarningCode> = profile.warnings.iter().map(|w| w.code).collect();
    assert!(!codes.contains(&WarningCode::ExtraListenAddress));
    assert!(codes.contains(&WarningCode::IgnoredGeneralKey));
    assert!(codes.contains(&WarningCode::UnsupportedProxyType));
    assert!(codes.contains(&WarningCode::UnsupportedProxyGroupType));
    assert!(codes.contains(&WarningCode::UnsupportedRuleType));
    assert_eq!(
        codes
            .iter()
            .filter(|&&c| c == WarningCode::UnsupportedSection)
            .count(),
        4
    );
}

#[test]
fn defaults_enforce_vif_lockdown_and_udp_reject() {
    let doc = ProfileDocument::parse("[General]\nipv6 = false\n").expect("parse succeeds");
    let profile = doc.compile().expect("compile succeeds");
    assert!(profile.general.vif_lockdown);
    assert_eq!(
        profile.general.udp_policy_not_supported_behaviour,
        UdpUnsupportedBehaviour::Reject
    );
    assert_eq!(profile.general.test_timeout_secs, DEFAULT_TEST_TIMEOUT_SECS);
    assert_eq!(profile.general.block_quic, BlockQuicMode::Adaptive);
}

#[test]
fn debug_output_redacts_all_secrets() {
    let doc = ProfileDocument::parse(FULL_SAMPLE_PROFILE).expect("parse succeeds");
    let profile = doc.compile().expect("compile succeeds");
    let debug_text = format!("{profile:?}");

    assert!(!debug_text.contains("super-secret-bauta-pw"));
    assert!(!debug_text.contains("super-secret-masque-pw"));
    assert!(!debug_text.contains("super-secret-ss-psk"));
    assert!(!debug_text.contains("b2Jmc19zZWNyZXRfa2V5X3Rlc3Q="));
    assert!(!debug_text.contains("eih-secret-one"));
    assert!(!debug_text.contains("eih-secret-two"));
    assert!(!debug_text.contains("00112233445566778899aabbccddeeff"));
    assert!(debug_text.contains("[REDACTED]"));
}

#[test]
fn surgical_cst_mutations_preserve_comments_and_untouched_lines() {
    let src = "\
# Preamble kept
[General]
ipv6 = false # keep this comment
test-timeout = 5

[Proxy]
# Proxy section note
A = direct # comment A
B = reject # comment B
C = reject-drop

[Proxy Group]
Main = select, A, B, policy-path=https://example.com/sub.txt, hidden=false # group comment
Backup = smart, B, C

[Host]
example.com = 192.0.2.1 # host note

[Rule]
# Keep rule comment
DOMAIN,first.example.com,Main # inline rule comment
DOMAIN,second.example.com,DIRECT
FINAL,Main
";

    let mut doc = ProfileDocument::parse(src).expect("parse succeeds");

    // General edits.
    assert_eq!(doc.get_general_raw("ipv6"), Some("false"));
    doc.set_general_key("ipv6", "true");
    assert_eq!(doc.get_general_raw("ipv6"), Some("true"));
    assert!(
        doc.to_string()
            .contains("ipv6 = true # keep this comment\n")
    );
    doc.set_general_key("vif-lockdown", "true");
    assert_eq!(doc.get_general_raw("vif-lockdown"), Some("true"));
    assert!(doc.remove_general_key("test-timeout"));
    assert!(!doc.remove_general_key("nonexistent-key"));

    // Proxy edits and reorder.
    doc.upsert_proxy_line("A", "direct");
    assert!(doc.to_string().contains("A = direct # comment A\n"));
    doc.upsert_proxy_line("D", "masque, 203.0.113.5, 443, sni=d.example.com");
    doc.reorder_proxies(&["C".to_owned(), "A".to_owned()]);
    let compiled_mid = doc.compile().expect("compiles after proxy reorder");
    let proxy_names: Vec<&str> = compiled_mid
        .proxies
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(proxy_names, vec!["C", "A", "B", "D"]);
    assert!(doc.remove_proxy("D"));
    assert!(!doc.remove_proxy("D"));

    // Proxy group member edit preserves options and inline comment.
    doc.set_proxy_group_members("Main", &["C".to_owned(), "A".to_owned()])
        .expect("set members");
    assert!(doc.to_string().contains(
        "Main = select, C, A, policy-path=https://example.com/sub.txt, hidden=false # group comment\n"
    ));
    doc.reorder_proxy_groups(&["Backup".to_owned(), "Main".to_owned()]);
    let group_names: Vec<String> = doc
        .compile()
        .expect("compiles")
        .proxy_groups
        .into_iter()
        .map(|g| g.name)
        .collect();
    assert_eq!(group_names, vec!["Backup", "Main"]);

    // Host edits.
    doc.upsert_host_line("example.com", "192.0.2.2");
    assert!(
        doc.to_string()
            .contains("example.com = 192.0.2.2 # host note\n")
    );
    doc.upsert_host_line("new.example.org", "198.51.100.2");
    assert!(doc.remove_host("new.example.org"));

    // Rule edits, disable/enable toggle preserving index, insert, update, remove, reorder.
    assert_eq!(doc.rule_count(), 3);
    doc.set_rule_enabled(0, false).expect("disable rule 0");
    assert_eq!(doc.rule_count(), 3);
    assert!(
        doc.to_string()
            .contains("#!velum-disabled DOMAIN,first.example.com,Main # inline rule comment\n")
    );
    // Re-disabling is idempotent.
    doc.set_rule_enabled(0, false).expect("idempotent disable");
    assert!(
        !doc.to_string()
            .contains(&format!("{VELUM_DISABLED_PREFIX}{VELUM_DISABLED_PREFIX}"))
    );
    doc.set_rule_enabled(0, true).expect("re-enable rule 0");
    assert!(
        doc.to_string()
            .contains("\nDOMAIN,first.example.com,Main # inline rule comment\n")
    );

    doc.insert_rule_line(1, "DOMAIN,inserted.example.com,REJECT");
    assert_eq!(doc.rule_count(), 4);
    doc.update_rule_line(0, "DOMAIN,updated.example.com,Main")
        .expect("update rule 0");
    assert!(
        doc.to_string()
            .contains("DOMAIN,updated.example.com,Main # inline rule comment\n")
    );
    doc.reorder_rules(&[1, 0, 2, 3]).expect("reorder rules");
    let rules = doc.compile().expect("compiles").rules;
    assert_eq!(rules.len(), 4);
    assert!(matches!(
        &rules[0].expr,
        RuleExpr::Leaf { pattern: Some(p), .. } if p == "inserted.example.com"
    ));
    assert!(matches!(
        &rules[1].expr,
        RuleExpr::Leaf { pattern: Some(p), .. } if p == "updated.example.com"
    ));

    // Invalid permutation must fail without mutating the document.
    let before_invalid = doc.to_string();
    assert!(doc.reorder_rules(&[0, 0, 2, 3]).is_err());
    assert!(doc.reorder_rules(&[0, 1]).is_err());
    assert_eq!(doc.to_string(), before_invalid);

    doc.remove_rule_line(0).expect("remove rule 0");
    assert_eq!(doc.rule_count(), 3);
    assert!(doc.to_string().contains("# Preamble kept\n"));
    assert!(doc.to_string().contains("# Proxy section note\n"));
    assert!(doc.to_string().contains("# Keep rule comment\n"));
}

#[test]
fn mtproto_secret_modes_and_tg_links() {
    let key: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];

    // Standard 16-byte secret (hex and base64url).
    let std_hex = "0123456789abcdeffedcba9876543210";
    let s1 = MtProtoSecret::parse(std_hex).expect("std hex");
    assert_eq!(s1.mode(), MtProtoSecretMode::Standard);
    assert_eq!(s1.key(), &key);
    assert_eq!(s1.cover_domain(), None);
    assert_eq!(s1.to_hex().as_str(), std_hex);
    let s1_b64 = MtProtoSecret::parse(&s1.to_base64url()).expect("std b64url");
    assert_eq!(s1, s1_b64);

    // Padded dd + 16-byte secret.
    let dd_hex = "dd0123456789abcdeffedcba9876543210";
    let s2 = MtProtoSecret::parse(dd_hex).expect("dd hex");
    assert_eq!(s2.mode(), MtProtoSecretMode::PaddedDd);
    assert_eq!(s2.key(), &key);
    assert_eq!(s2.cover_domain(), None);
    let s2_b64 = MtProtoSecret::parse(&s2.to_base64url()).expect("dd b64url");
    assert_eq!(s2, s2_b64);

    // Fake-TLS ee constructed from parts.
    let ee = MtProtoSecret::from_ee_parts(key, "cdn.example.com").expect("ee parts");
    assert_eq!(ee.mode(), MtProtoSecretMode::FakeTlsEe);
    assert_eq!(ee.key(), &key);
    assert_eq!(ee.cover_domain(), Some("cdn.example.com"));
    let ee_from_hex = MtProtoSecret::parse(&ee.to_hex()).expect("ee hex");
    let ee_from_b64 = MtProtoSecret::parse(&ee.to_base64url()).expect("ee b64url");
    assert_eq!(ee, ee_from_hex);
    assert_eq!(ee, ee_from_b64);

    // Redaction in Debug.
    let dbg = format!("{ee:?}");
    assert!(!dbg.contains("0123456789abcdef"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("cdn.example.com"));

    // Invalid secrets rejected.
    assert!(MtProtoSecret::parse("").is_err());
    assert!(MtProtoSecret::parse("deadbeef").is_err());
    assert!(MtProtoSecret::parse("ff0123456789abcdeffedcba9876543210").is_err());
    assert!(MtProtoSecret::from_ee_parts(key, "").is_err());
    assert!(MtProtoSecret::from_ee_parts(key, "nodot").is_err());
    assert!(MtProtoSecret::from_ee_parts(key, "-bad.example.com").is_err());

    // tg://proxy link generation.
    let loopback_listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1090);
    let lan = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
    let local_only = tg_proxy_links(loopback_listen, &ee, Some(lan), false);
    assert_eq!(local_only.len(), 1);
    assert_eq!(
        local_only[0],
        format!(
            "tg://proxy?server=127.0.0.1&port=1090&secret={}",
            ee.to_hex().as_str()
        )
    );

    let with_lan = tg_proxy_links(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1090),
        &ee,
        Some(lan),
        true,
    );
    assert_eq!(with_lan.len(), 2);
    assert!(with_lan[0].starts_with("tg://proxy?server=127.0.0.1&port=1090&secret="));
    assert!(with_lan[1].starts_with("tg://proxy?server=192.0.2.42&port=1090&secret="));
}

#[test]
fn import_surge_converts_bauta_external_and_resolves_underlying_proxy() {
    let surge_conf = "\
# User Surge profile
[General]
http-listen = 127.0.0.1:6152
socks5-listen = 127.0.0.1:1080, 127.0.0.1:1089

[Proxy]
# Chain relay
RelayHK = ss, 203.0.113.10, 8388, encrypt-method=2022-blake3-aes-256-gcm, password=relay-psk, udp-relay=true
BautaMain = external, exec = \"/usr/local/bin/bauta\", args = \"--config\", args = \"/etc/velum/bauta-main.toml\", local-port = 19323, udp-relay = true # main bauta
BautaMissing = external, exec = \"/usr/local/bin/bauta\", args = \"--config /etc/velum/missing.toml\", local-port = 19324

[Proxy Group]
Proxy = select, BautaMain, RelayHK, DIRECT

[Rule]
IN-PORT,1089,RelayHK
FINAL,Proxy

[MITM]
enable = true
";

    let bauta_toml = "\
# Standalone bauta config
[server]
address = \"edge.example.com:443\"
socks5_proxy = \"127.0.0.1:1089\"
sni = \"volto.example.net\"
ml_dsa_certificate_sha256 = \"AA:BB:CC:DD\"
ml_dsa_algorithm = \"ml-dsa-44\"
ech_config = \"AEX+DEMO\"
obfuscation_key = \"obfs-key-secret\"
fec = true
fec_burst_mb = 4
fec_rate_mbps = 8
initial_rtt_ms = 300

[auth]
username = \"alice\"
password = \"bauta-auth-secret\"

[socks5]
listen = \"127.0.0.1:19323\"
";

    let mut toml_map = BTreeMap::new();
    toml_map.insert(
        "/etc/velum/bauta-main.toml".to_owned(),
        bauta_toml.to_owned(),
    );

    let (doc, report) =
        import_surge_profile_with_raw_toml(surge_conf, &toml_map).expect("import succeeds");

    assert!(report.added_udp_reject_default);
    assert_eq!(
        doc.get_general_raw("udp-policy-not-supported-behaviour"),
        Some("REJECT")
    );
    assert_eq!(report.skipped_sections, vec!["MITM"]);
    assert_eq!(report.converted_proxies.len(), 1);
    assert_eq!(report.converted_proxies[0].name, "BautaMain");
    assert_eq!(
        report.converted_proxies[0].underlying_proxy.as_deref(),
        Some("RelayHK")
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == WarningCode::MissingBautaToml && w.message.contains("BautaMissing"))
    );

    // Untouched user comments and inline comment on BautaMain survive migration.
    let rendered = doc.to_string();
    assert!(rendered.contains("# User Surge profile\n"));
    assert!(rendered.contains("# Chain relay\n"));
    assert!(rendered.contains("# main bauta\n"));

    // Migrated document compiles cleanly into a typed BautaProxyConfig.
    let compiled = doc.compile().expect("migrated profile compiles");
    let ProxyConfig::Bauta(bauta) = &compiled.proxy("BautaMain").expect("BautaMain").config else {
        panic!("BautaMain should be native Bauta");
    };
    assert_eq!(bauta.host, TargetHost::from_domain("edge.example.com"));
    assert_eq!(bauta.port, 443);
    assert_eq!(bauta.underlying_proxy.as_deref(), Some("RelayHK"));
    assert_eq!(bauta.ml_dsa_algorithm, Some(MlDsaAlgorithm::MlDsa44));
    assert!(bauta.fec);

    // BautaTomlSummary Debug also redacts secrets.
    let summary = BautaTomlSummary::from_toml_str(bauta_toml).expect("parse toml");
    let summary_dbg = format!("{summary:?}");
    assert!(!summary_dbg.contains("bauta-auth-secret"));
    assert!(!summary_dbg.contains("obfs-key-secret"));

    // Re-importing a profile that already has udp-policy-not-supported-behaviour does not overwrite it.
    let (_doc2, report2) =
        import_surge_profile(&rendered, &BTreeMap::new()).expect("second import succeeds");
    assert!(!report2.added_udp_reject_default);
}

#[test]
fn validation_rejects_conflicting_pins_and_bad_rules() {
    // Both classical and ML-DSA cert pins on one proxy.
    let both_pins = "\
[Proxy]
Bad = bauta, example.com, 443, server-cert-fingerprint-sha256=AA, ml-dsa-cert-fingerprint-sha256=BB
";
    let err = ProfileDocument::parse(both_pins)
        .expect("parse")
        .compile()
        .expect_err("must reject conflicting pins");
    assert_eq!(err.line, Some(2));
    assert_eq!(err.section.as_deref(), Some("Proxy"));

    // ml-dsa-algorithm without ml-dsa-cert-fingerprint-sha256.
    let missing_mldsa_pin = "\
[Proxy]
Bad = masque, example.com, 443, ml-dsa-algorithm=ml-dsa-65
";
    assert!(
        ProfileDocument::parse(missing_mldsa_pin)
            .expect("parse")
            .compile()
            .is_err()
    );

    // Invalid udp-policy-not-supported-behaviour.
    let bad_udp = "[General]\nudp-policy-not-supported-behaviour = MAYBE\n";
    assert!(
        ProfileDocument::parse(bad_udp)
            .expect("parse")
            .compile()
            .is_err()
    );

    // Unbalanced logical rule parentheses.
    let bad_rule = "[Rule]\nAND,((DOMAIN,example.com),PROXY\n";
    let rule_err = ProfileDocument::parse(bad_rule)
        .expect("parse")
        .compile()
        .expect_err("must reject unbalanced parens");
    assert_eq!(rule_err.line, Some(2));

    // NOT with 2 children is invalid.
    let bad_not = "[Rule]\nNOT,((DOMAIN,a.example.com),(DOMAIN,b.example.com)),PROXY\n";
    assert!(
        ProfileDocument::parse(bad_not)
            .expect("parse")
            .compile()
            .is_err()
    );
}

#[test]
fn all_six_shadowsocks_ciphers_compile() {
    let conf = "\
[Proxy]
S1 = ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=pw1
S2 = ss, 192.0.2.2, 8388, encrypt-method=aes-256-gcm, password=pw2
S3 = ss, 192.0.2.3, 8388, encrypt-method=chacha20-ietf-poly1305, password=pw3
S4 = ss, 192.0.2.4, 8388, encrypt-method=2022-blake3-aes-128-gcm, password=pw4
S5 = ss, 192.0.2.5, 8388, encrypt-method=2022-blake3-aes-256-gcm, password=pw5
S6 = ss, 192.0.2.6, 8388, encrypt-method=2022-blake3-chacha20-poly1305, password=pw6
";
    let profile = ProfileDocument::parse(conf)
        .expect("parse")
        .compile()
        .expect("compile");
    let expected = [
        ("S1", ShadowsocksCipher::Aes128Gcm),
        ("S2", ShadowsocksCipher::Aes256Gcm),
        ("S3", ShadowsocksCipher::ChaCha20IetfPoly1305),
        ("S4", ShadowsocksCipher::Blake3_2022Aes128Gcm),
        ("S5", ShadowsocksCipher::Blake3_2022Aes256Gcm),
        ("S6", ShadowsocksCipher::Blake3_2022ChaCha20Poly1305),
    ];
    for (name, cipher) in expected {
        let ProxyConfig::Shadowsocks(ss) = &profile.proxy(name).expect(name).config else {
            panic!("expected Shadowsocks for {name}");
        };
        assert_eq!(ss.cipher, cipher);
    }
}

#[test]
fn edge_cases_block_quic_udp_direct_empty_doc_mutations_and_nesting_bound() {
    // Serde trait bounds compile check for VelumProfile.
    fn assert_serde<T: serde::Serialize + serde::de::DeserializeOwned>() {}
    assert_serde::<crate::VelumProfile>();

    // Creating sections from an empty CST document works cleanly.
    let mut empty = ProfileDocument::default();
    empty.set_general_key("block-quic", "all");
    empty.set_general_key("udp-policy-not-supported-behaviour", "DIRECT");
    empty.set_general_key("mtproto-listen", "127.0.0.1:1090");
    empty.upsert_proxy_group_line("Sub", "smart, policy-path=https://example.com/s.txt");
    empty
        .set_proxy_group_members("Sub", &[])
        .expect("empty members allowed");
    empty.insert_rule_line(0, "FINAL,Sub");
    let compiled = empty.compile().expect("compiles");
    assert_eq!(compiled.general.block_quic, BlockQuicMode::All);
    assert_eq!(
        compiled.general.udp_policy_not_supported_behaviour,
        UdpUnsupportedBehaviour::Direct
    );
    assert!(
        compiled
            .warnings
            .iter()
            .any(|w| w.code == WarningCode::IncompleteMtProtoConfig)
    );
    assert!(empty.remove_proxy_group("Sub"));
    assert!(!empty.remove_proxy_group("Sub"));

    // Indented disabled rule keeps inline comment on update_rule_line.
    let indented = "[Rule]\n  #!velum-disabled DOMAIN,a.example.com,DIRECT # keep me\n";
    let mut doc = ProfileDocument::parse(indented).expect("parse");
    doc.update_rule_line(0, "  DOMAIN,b.example.com,REJECT")
        .expect("update");
    assert_eq!(
        doc.to_string(),
        "[Rule]\n  DOMAIN,b.example.com,REJECT # keep me\n"
    );

    // Excessive logical rule nesting depth fails cleanly without stack overflow.
    let mut deep = String::from("DOMAIN,example.com");
    for _ in 0..35 {
        deep = format!("NOT,(({deep}))");
    }
    let deep_conf = format!("[Rule]\n{deep},DIRECT\n");
    assert!(
        ProfileDocument::parse(&deep_conf)
            .expect("parse")
            .compile()
            .is_err()
    );
}

#[test]
fn import_surge_ipv6_address_and_unresolved_socks5_warning() {
    let surge_conf = "\
[General]
udp-policy-not-supported-behaviour = REJECT

[Proxy]
BautaV6 = external, exec = \"/opt/bin/bauta\", args = \"-c=/etc/velum/v6.toml\"
OtherExt = external, exec = \"/opt/bin/other-tool\", args = \"--foo\"
";
    let v6_toml = "\
[server]
address = \"[2001:db8::44]:443\"
socks5_proxy = \"127.0.0.1:19999\"
sni = \"v6.example.com\"
certificate_sha256 = \"AA:BB\"

[auth]
username = \"u\"
password = \"p\"
";
    let mut map = BTreeMap::new();
    map.insert("/etc/velum/v6.toml".to_owned(), v6_toml.to_owned());

    let (doc, report) = import_surge_profile_with_raw_toml(surge_conf, &map).expect("import");
    assert!(!report.added_udp_reject_default);
    assert_eq!(report.converted_proxies.len(), 1);
    assert_eq!(report.converted_proxies[0].underlying_proxy, None);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == WarningCode::UnresolvedUnderlyingProxy)
    );
    assert!(
        report
            .sanitize
            .removed_proxies
            .iter()
            .any(|name| name == "OtherExt")
    );
    assert!(!doc.to_string().contains("OtherExt"));

    let compiled = doc.compile().expect("compiles");
    assert!(compiled.warnings.is_empty());
    let ProxyConfig::Bauta(bauta) = &compiled.proxy("BautaV6").expect("BautaV6").config else {
        panic!("expected Bauta");
    };
    assert_eq!(
        bauta.host,
        TargetHost::Ip(IpAddr::V6("2001:db8::44".parse().expect("valid v6")))
    );
    assert_eq!(bauta.port, 443);
}

#[test]
fn audit_p1_4a_bauta_and_masque_strict_validation() {
    // Bauta without any cert fingerprint pin must fail.
    let no_pin = "[Proxy]\nB = bauta, edge.example.com, 443, username=u, password=p\n";
    assert!(
        ProfileDocument::parse(no_pin)
            .expect("parse")
            .compile()
            .is_err()
    );

    // Bauta with fec=true and no obfuscation-key must fail.
    let fec_no_obfs = "\
[Proxy]
B = bauta, edge.example.com, 443, server-cert-fingerprint-sha256=AA, fec=true
";
    assert!(
        ProfileDocument::parse(fec_no_obfs)
            .expect("parse")
            .compile()
            .is_err()
    );

    // Bauta with fec=false and fec-burst-mb or fec-rate-mbps set must fail.
    let burst_without_fec = "\
[Proxy]
B = bauta, edge.example.com, 443, server-cert-fingerprint-sha256=AA, fec=false, fec-burst-mb=4
";
    assert!(
        ProfileDocument::parse(burst_without_fec)
            .expect("parse")
            .compile()
            .is_err()
    );
    let rate_without_fec = "\
[Proxy]
B = bauta, edge.example.com, 443, server-cert-fingerprint-sha256=AA, fec-rate-mbps=8
";
    assert!(
        ProfileDocument::parse(rate_without_fec)
            .expect("parse")
            .compile()
            .is_err()
    );

    // IP literal host without SNI must fail for both bauta and masque.
    let bauta_ip_no_sni = "\
[Proxy]
B = bauta, 203.0.113.10, 443, server-cert-fingerprint-sha256=AA
";
    assert!(
        ProfileDocument::parse(bauta_ip_no_sni)
            .expect("parse")
            .compile()
            .is_err()
    );
    let masque_ip_no_sni = "[Proxy]\nM = masque, 203.0.113.10, 443\n";
    assert!(
        ProfileDocument::parse(masque_ip_no_sni)
            .expect("parse")
            .compile()
            .is_err()
    );

    // Username/password pairing and RFC 7617 colon prohibition.
    let user_only = "\
[Proxy]
B = bauta, edge.example.com, 443, server-cert-fingerprint-sha256=AA, username=alice
";
    assert!(
        ProfileDocument::parse(user_only)
            .expect("parse")
            .compile()
            .is_err()
    );
    let pass_only = "[Proxy]\nM = masque, edge.example.com, 443, password=secret\n";
    assert!(
        ProfileDocument::parse(pass_only)
            .expect("parse")
            .compile()
            .is_err()
    );
    let colon_user = "\
[Proxy]
M = masque, edge.example.com, 443, username=bad:user, password=secret
";
    assert!(
        ProfileDocument::parse(colon_user)
            .expect("parse")
            .compile()
            .is_err()
    );
    let empty_pass = "\
[Proxy]
B = bauta, edge.example.com, 443, server-cert-fingerprint-sha256=AA, username=alice, password=\"\"
";
    assert!(
        ProfileDocument::parse(empty_pass)
            .expect("parse")
            .compile()
            .is_err()
    );
}

#[test]
fn audit_p1_4b_strip_outer_parens_rejects_unwrapped_sibling_groups() {
    // Direct check: `(A),(B)` must NOT strip to `A),(B`.
    assert_eq!(crate::compile::strip_outer_parens("(A),(B)"), None);
    assert_eq!(
        crate::compile::strip_outer_parens("((A),(B))"),
        Some("(A),(B)")
    );
    assert_eq!(crate::compile::strip_outer_parens("(A)"), Some("A"));

    // Missing outer wrapping parens around sibling clauses: `(A),(B)` must fail compilation.
    let bad = "[Rule]\nAND,(DOMAIN,a.example.com),(DEST-PORT,443),DIRECT\n";
    assert!(
        ProfileDocument::parse(bad)
            .expect("parse")
            .compile()
            .is_err()
    );

    // Adjacent parenthesized groups inside a single token must also be rejected.
    let bad_nested = "[Rule]\nNOT,((DOMAIN,a.example.com)(DEST-PORT,443)),DIRECT\n";
    assert!(
        ProfileDocument::parse(bad_nested)
            .expect("parse")
            .compile()
            .is_err()
    );
}

#[test]
fn audit_p1_4c_member_quoting_and_toml_inline_comments() {
    // Proxy group member names with `=`, `,`, `(`, `)`, `#`, `;`, and spaces round-trip cleanly.
    let src =
        "[Proxy Group]\nG = select, A, policy-path=https://example.com/sub.txt, hidden=true\n";
    let mut doc = ProfileDocument::parse(src).expect("parse");
    let tricky_members = vec![
        "HK = 1 (Fast)".to_owned(),
        "SG, #2; alt".to_owned(),
        "PlainNode".to_owned(),
    ];
    doc.set_proxy_group_members("G", &tricky_members)
        .expect("set tricky members");
    let compiled = doc.compile().expect("compiles after quoting");
    let group = compiled.proxy_group("G").expect("group G");
    assert_eq!(group.members, tricky_members);
    assert_eq!(group.policy_paths, vec!["https://example.com/sub.txt"]);
    assert!(group.hidden);

    // Calling set_proxy_group_members a second time replaces tricky members cleanly without
    // treating the `=` inside `"HK = 1 (Fast)"` as a key=value option.
    doc.set_proxy_group_members("G", &["PlainNode".to_owned()])
        .expect("replace tricky members");
    let compiled2 = doc.compile().expect("compiles again");
    assert_eq!(
        compiled2.proxy_group("G").expect("G").members,
        vec!["PlainNode"]
    );

    // TOML inline `#` comments without preceding whitespace must be stripped cleanly.
    let toml_src = "\
[server]#server table comment
address = \"edge.example.com:443\"#addr comment
sni = \"sni.example.com\"
certificate_sha256 = \"AA:BB\"
obfuscation_key = \"obfs#inside-quotes\"#real comment
fec = true#no space before hash
fec_burst_mb = 4#burst comment
";
    let summary = BautaTomlSummary::from_toml_str(toml_src).expect("parse toml with tight #");
    assert_eq!(summary.server_address, "edge.example.com:443");
    assert_eq!(
        summary.obfuscation_key.as_ref().map(|k| k.as_str()),
        Some("obfs#inside-quotes")
    );
    assert!(summary.fec);
    assert_eq!(summary.fec_burst_mb, Some(4));
}

#[test]
fn audit_p1_4d_single_line_mutators_prevent_newline_injection() {
    let mut doc = ProfileDocument::parse(
        "[General]\nipv6 = false\n[Proxy Group]\nG = select, A\n[Rule]\nFINAL,DIRECT\n",
    )
    .expect("parse");

    // Infallible setters sanitize CR/LF so no RawLine can serialize into multiple lines.
    doc.set_general_key("proxy-test-url", "http://example.com\n[Rule]\nFINAL,DIRECT");
    doc.upsert_proxy_line("P1", "direct\r\nInjected = reject");
    doc.upsert_proxy_group_line("G2", "select, A\nInjected = smart, A");
    doc.insert_rule_line(
        0,
        "DOMAIN,a.example.com,DIRECT\nDOMAIN,evil.example.com,DIRECT",
    );
    doc.upsert_host_line("example.com", "192.0.2.1\r\n192.0.2.2");

    for section in &doc.sections {
        assert!(!section.header.text.contains(['\r', '\n']));
        for line in &section.lines {
            assert!(
                !line.text.contains(['\r', '\n']),
                "RawLine must not contain CR/LF"
            );
        }
    }

    // Fallible mutators reject CR/LF with ConfigError.
    assert!(
        doc.set_proxy_group_members("G", &["A\nB".to_owned()])
            .is_err()
    );
    assert!(
        doc.update_rule_line(0, "DOMAIN,a.example.com,DIRECT\nFINAL,DIRECT")
            .is_err()
    );
}

#[test]
fn audit_p2_2_redacted_cst_and_policy_path_debug_and_no_raw_line_errors() {
    let secret_conf = "\
[General]
mtproto-secret = ee00112233445566778899aabbccddeeff6578616d706c652e636f6d

[Proxy]
B = bauta, edge.example.com, 443, username=alice, password=top-secret-pw, server-cert-fingerprint-sha256=AA

[Proxy Group]
G = select, B, policy-path=https://example.com/sub?token=ultra-secret-sub-token
";
    let doc = ProfileDocument::parse(secret_conf).expect("parse");
    let doc_dbg = format!("{doc:?}");
    assert!(!doc_dbg.contains("top-secret-pw"));
    assert!(!doc_dbg.contains("00112233445566778899aabbccddeeff"));
    assert!(!doc_dbg.contains("ultra-secret-sub-token"));

    let sec_dbg = format!("{:?}", doc.sections[1]);
    assert!(!sec_dbg.contains("top-secret-pw"));
    let line_dbg = format!("{:?}", doc.sections[1].lines[0]);
    assert!(!line_dbg.contains("top-secret-pw"));
    assert!(line_dbg.contains("[REDACTED]"));

    let profile = doc.compile().expect("compile");
    let group_dbg = format!("{:?}", profile.proxy_group("G").expect("G"));
    assert!(!group_dbg.contains("ultra-secret-sub-token"));
    assert!(group_dbg.contains("REDACTED_URL"));

    // Syntax errors must not echo raw line text containing secrets.
    let bad_general = "[General]\nsecret-token-without-equals\n";
    let err = ProfileDocument::parse(bad_general)
        .expect("parse")
        .compile()
        .expect_err("must fail");
    assert!(!err.message.contains("secret-token-without-equals"));

    let bad_proxy = "[Proxy]\nsecret-proxy-line-no-equals\n";
    let err = ProfileDocument::parse(bad_proxy)
        .expect("parse")
        .compile()
        .expect_err("must fail");
    assert!(!err.message.contains("secret-proxy-line-no-equals"));

    let bad_group = "[Proxy Group]\nsecret-group-line-no-equals\n";
    let err = ProfileDocument::parse(bad_group)
        .expect("parse")
        .compile()
        .expect_err("must fail");
    assert!(!err.message.contains("secret-group-line-no-equals"));

    let bad_toml = "[auth]\nsecret-toml-line-no-equals\n";
    let err = BautaTomlSummary::from_toml_str(bad_toml).expect_err("must fail");
    assert!(!err.message.contains("secret-toml-line-no-equals"));
}

#[test]
fn cst_index_tracks_inert_unsupported_rules_across_mutations() {
    let conf = "\
[Rule]
DOMAIN,first.example.com,DIRECT
URL-REGEX,^https://ads\\.example\\.com,REJECT
DOMAIN,second.example.com,DIRECT
USER-AGENT,LegacyClient*,REJECT
FINAL,DIRECT
";
    let mut doc = ProfileDocument::parse(conf).expect("parse");
    let compiled = doc.compile().expect("compile");
    assert_eq!(compiled.total_cst_rules, 5);
    assert_eq!(compiled.rules.len(), 3);
    assert_eq!(compiled.rules[0].cst_index, 0);
    assert_eq!(compiled.rules[1].cst_index, 2);
    assert_eq!(compiled.rules[2].cst_index, 4);

    // Toggling compiled.rules[1] via its cst_index (2) disables second.example.com without
    // touching the inert URL-REGEX line at CST slot 1.
    doc.set_rule_enabled(compiled.rules[1].cst_index, false)
        .expect("disable slot 2");
    let recompiled = doc.compile().expect("recompile");
    assert!(recompiled.rules[0].enabled);
    assert!(!recompiled.rules[1].enabled);
    assert!(doc.to_string().contains("URL-REGEX,^https://ads"));

    // Swapping compiled.rules[0] (slot 0) and compiled.rules[1] (slot 2) using a full 5-slot
    // permutation keeps inert rules at slots 1 and 3 anchored in place.
    doc.reorder_rules(&[2, 1, 0, 3, 4])
        .expect("reorder 5 CST slots");
    let after_swap = doc.compile().expect("compile after swap");
    assert_eq!(after_swap.total_cst_rules, 5);
    assert!(!after_swap.rules[0].enabled);
    assert_eq!(after_swap.rules[0].cst_index, 0);
    assert!(after_swap.rules[1].enabled);
    assert_eq!(after_swap.rules[1].cst_index, 2);
}

proptest! {
    #[test]
    fn prop_cst_round_trips_any_surge_like_document(
        lines in prop::collection::vec(
            prop_oneof![
                Just(String::new()),
                Just("# a comment".to_owned()),
                Just("; semicolon comment".to_owned()),
                Just("[General]".to_owned()),
                Just("[Proxy]".to_owned()),
                Just("[Proxy Group]".to_owned()),
                Just("[Rule]".to_owned()),
                Just("[MITM]".to_owned()),
                "[a-z0-9-]{1,12} = [a-zA-Z0-9.,:/_ -]{0,24}",
                "DOMAIN,[a-z]{1,8}\\.example\\.com,DIRECT",
                "#!velum-disabled DOMAIN,[a-z]{1,8}\\.example\\.org,REJECT",
            ],
            0..40,
        ),
        endings in prop::collection::vec(prop_oneof![Just("\n"), Just("\r\n")], 0..40),
        trailing_newline in any::<bool>(),
    ) {
        let mut src = String::new();
        for (idx, line) in lines.iter().enumerate() {
            src.push_str(line);
            let is_last = idx + 1 == lines.len();
            if !is_last || trailing_newline {
                let ending = endings.get(idx).copied().unwrap_or("\n");
                src.push_str(ending);
            }
        }
        let doc = ProfileDocument::parse(&src).expect("CST parse is lossless");
        prop_assert_eq!(doc.to_string(), src);
    }

    #[test]
    fn prop_mtproto_ee_round_trip_and_redaction(
        key in any::<[u8; 16]>(),
        label in "[a-z][a-z0-9]{0,12}",
    ) {
        let domain = format!("{label}.example.com");
        let secret = MtProtoSecret::from_ee_parts(key, &domain).expect("valid ee secret");
        let hex = secret.to_hex();
        let b64 = secret.to_base64url();

        prop_assert_eq!(MtProtoSecret::parse(&hex).expect("hex decode"), secret.clone());
        prop_assert_eq!(MtProtoSecret::parse(&b64).expect("b64 decode"), secret.clone());
        prop_assert_eq!(secret.cover_domain(), Some(domain.as_str()));

        let dbg = format!("{secret:?}");
        prop_assert!(!dbg.contains(&hex.as_str()[2..34]));
    }

    #[test]
    fn prop_rule_disable_then_enable_restores_exact_bytes(
        domains in prop::collection::vec("[a-z]{1,10}", 1..12),
        toggle_idx_seed in any::<usize>(),
    ) {
        let mut src = String::from("[Rule]\n# leading comment\n");
        for d in &domains {
            src.push_str(&format!("DOMAIN,{d}.example.com,DIRECT\n"));
        }
        src.push_str("FINAL,DIRECT\n");

        let mut doc = ProfileDocument::parse(&src).expect("parse");
        let idx = toggle_idx_seed % doc.rule_count();
        doc.set_rule_enabled(idx, false).expect("disable");
        prop_assert_ne!(doc.to_string(), src.clone());
        doc.set_rule_enabled(idx, true).expect("re-enable");
        prop_assert_eq!(doc.to_string(), src);
    }
}

#[test]
fn sgmodule_runtime_overlay_preserves_cst_indices_and_applies_directives() {
    let base_conf = "\
[General]
skip-proxy = 127.0.0.1, localhost
always-real-ip = *.apple.com

[Proxy]
DIRECT = direct

[Host]
base.example.com = 192.0.2.1

[Rule]
DOMAIN,allow.example.com,DIRECT
FINAL,DIRECT
";
    let mac_module = "\
#!name=Custom Overlay
#!desc=Applies general, host, and rule directives
#!system=mac,ios
#!arguments=blocked_host:ads.example.com, extra_skip:*.corp.local

[General]
skip-proxy = %APPEND% {{{extra_skip}}}, localhost
always-real-ip = %INSERT% portal.example.net, *.APPLE.COM
always-raw-tcp-hosts = *.raw.example.com
force-http-engine-hosts = *.http.example.com
read-etc-hosts = true

[Host]
base.example.com = 198.51.100.99
mod.example.com = 198.51.100.10

[Rule]
DOMAIN,{{{blocked_host}}},REJECT
DOMAIN-WILDCARD,track-*.example.net,REJECT
URL-REGEX,^https://ignored,REJECT

[MITM]
enable = true

[Script]
demo = type=http-request
";
    let ios_only_module = "\
#!name=iOS Only
#!system=ios

[General]
ipv6 = true

[Rule]
DOMAIN,ios-only.example.com,REJECT
";

    let doc = ProfileDocument::parse(base_conf).expect("parse base");
    let mut args = BTreeMap::new();
    args.insert(
        "blocked_host".to_owned(),
        "override-ads.example.com".to_owned(),
    );
    let empty_args = BTreeMap::new();
    let inputs = vec![
        crate::SgModuleInput {
            id: "custom-overlay",
            content: mac_module,
            arguments: &args,
        },
        crate::SgModuleInput {
            id: "ios-only",
            content: ios_only_module,
            arguments: &empty_args,
        },
    ];

    let (profile, reports) = doc
        .compile_with_modules(&inputs)
        .expect("compile_with_modules");

    // Base ProfileDocument remains untouched byte-for-byte.
    assert_eq!(doc.to_string(), base_conf);
    assert_eq!(profile.total_cst_rules, 2);

    // No unsolicited DNS defaults were injected.
    assert!(profile.general.rule_dns_server.is_empty());
    assert!(profile.general.dns_server.is_empty());
    assert!(profile.general.encrypted_dns_server.is_empty());

    // %APPEND% and %INSERT% merged and deduplicated case-insensitively while preserving order.
    assert_eq!(
        profile.general.skip_proxy,
        vec!["127.0.0.1", "localhost", "*.corp.local"]
    );
    assert_eq!(
        profile.general.always_real_ip,
        vec!["portal.example.net", "*.APPLE.COM"]
    );
    assert!(profile.general.read_etc_hosts);
    if cfg!(target_os = "macos") {
        assert!(!profile.general.ipv6);
        assert!(!reports[1].applied);
        assert!(reports[1].skipped_reason.is_some());
    }

    // [Host] preserves existing base mapping and appends new non-duplicate entries.
    assert_eq!(profile.hosts.len(), 2);
    assert_eq!(profile.hosts[0].host, "base.example.com");
    assert_eq!(profile.hosts[1].host, "mod.example.com");

    // V003 CST slot-sync invariant: base rules keep exact 0..doc.rule_count() cst_index, and
    // module rules are spliced right BEFORE FINAL with MODULE_OVERLAY_CST_INDEX + source_module!
    assert_eq!(profile.rules.len(), 4);
    assert_eq!(profile.rules[0].cst_index, 0);
    assert_eq!(profile.rules[0].source_module, None);
    assert_eq!(profile.rules[1].cst_index, crate::MODULE_OVERLAY_CST_INDEX);
    assert_eq!(
        profile.rules[1].source_module.as_deref(),
        Some("custom-overlay")
    );
    assert_eq!(profile.rules[2].cst_index, crate::MODULE_OVERLAY_CST_INDEX);
    assert_eq!(
        profile.rules[2].source_module.as_deref(),
        Some("custom-overlay")
    );
    assert_eq!(profile.rules[3].cst_index, 1);
    assert_eq!(profile.rules[3].source_module, None);
    assert!(matches!(
        profile.rules[3].expr,
        RuleExpr::Leaf {
            kind: RuleKind::Final,
            ..
        }
    ));
    assert!(matches!(
        &profile.rules[1].expr,
        RuleExpr::Leaf {
            kind: RuleKind::Domain,
            pattern: Some(p),
            ..
        } if p == "override-ads.example.com"
    ));
    assert!(matches!(
        &profile.rules[2].expr,
        RuleExpr::Leaf {
            kind: RuleKind::DomainWildcard,
            pattern: Some(p),
            ..
        } if p == "track-*.example.net"
    ));

    assert_eq!(reports[0].ignored_sections, vec!["MITM", "Script"]);
    assert_eq!(reports[0].rules_added, 2);
    assert_eq!(reports[0].hosts_added, 1);
    assert!(
        reports[0]
            .notes
            .iter()
            .any(|n| n.contains("always-raw-tcp-hosts"))
    );
    assert!(reports[0].notes.iter().any(|n| n.contains("URL-REGEX")));
}

#[test]
fn import_surge_profile_with_options_bakes_sgmodule_and_migrates_mtproto_and_datapath() {
    let surge_conf = "\
[General]
skip-proxy = 127.0.0.1

[Proxy]
EdgeBauta = external, exec=\"/usr/local/bin/bauta\", args=\"--config /etc/bauta/edge.toml\"

[MTProto]
enabled = true
interface = ::1
port = 1099
ipv6 = true
user = ee00112233445566778899aabbccddeeff6578616d706c652e636f6d

[Rule]
DOMAIN,pre.example.com,REJECT,pre-matching#!macos-only
DOMAIN,ios.example.com,REJECT #!ios-only
DOMAIN-WILDCARD,cdn-*.example.com,DIRECT
FINAL,DIRECT
";
    let bauta_toml = "\
[server]
address = \"edge.example.com:443\"
sni = \"edge.example.com\"
certificate_sha256 = \"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"
datapath = \"socket\"
";
    let module_src = "\
#!name=Extra
[General]
skip-proxy = %APPEND% 10.0.0.0/8
[Rule]
DOMAIN,from-mod.example.com,REJECT
[URL Rewrite]
^https://a https://b 302
";

    let mut tomls = BTreeMap::new();
    tomls.insert("/etc/bauta/edge.toml".to_owned(), bauta_toml.to_owned());
    let options = crate::SurgeImportOptions {
        module_sources: vec![("extra".to_owned(), module_src.to_owned())],
    };

    let (doc, report) =
        crate::import_surge_profile_with_raw_toml_and_options(surge_conf, &tomls, &options)
            .expect("import succeeds");
    let compiled = doc.compile().expect("compile succeeds");

    assert_eq!(
        compiled.general.mtproto_listen,
        Some("[::1]:1099".parse().expect("v6 socket"))
    );
    assert_eq!(compiled.general.mtproto_ipv6, Some(true));
    assert_eq!(compiled.general.skip_proxy, vec!["127.0.0.1", "10.0.0.0/8"]);
    assert!(report.notes.iter().any(|n| n.contains("URL Rewrite")));

    let ProxyConfig::Bauta(b) = &compiled.proxy("EdgeBauta").expect("EdgeBauta").config else {
        panic!("expected bauta");
    };
    assert_eq!(b.datapath, crate::BautaDatapath::Socket);

    // Attached `#!macos-only` preserves `pre-matching`, `#!ios-only` is skipped on macOS,
    // and baked module rule sits before FINAL.
    assert!(doc.to_string().contains("pre-matching#!macos-only"));
    assert!(doc.to_string().contains("#!ios-only"));
    let pre_rule = compiled
        .rules
        .iter()
        .find(|r| {
            matches!(
                &r.expr,
                RuleExpr::Leaf {
                    kind: RuleKind::Domain,
                    pattern: Some(p),
                    ..
                } if p == "pre.example.com"
            )
        })
        .expect("macos rule compiled");
    assert!(pre_rule.options.pre_matching);
    if cfg!(target_os = "macos") {
        assert!(!compiled.rules.iter().any(|r| {
            matches!(
                &r.expr,
                RuleExpr::Leaf {
                    kind: RuleKind::Domain,
                    pattern: Some(p),
                    ..
                } if p == "ios.example.com"
            )
        }));
    }
    let mod_pos = compiled
        .rules
        .iter()
        .position(|r| {
            matches!(
                &r.expr,
                RuleExpr::Leaf {
                    kind: RuleKind::Domain,
                    pattern: Some(p),
                    ..
                } if p == "from-mod.example.com"
            )
        })
        .expect("module rule baked");
    let final_pos = compiled
        .rules
        .iter()
        .position(|r| {
            matches!(
                r.expr,
                RuleExpr::Leaf {
                    kind: RuleKind::Final,
                    ..
                }
            )
        })
        .expect("FINAL present");
    assert!(mod_pos < final_pos);
}

#[test]
fn ss_skips_obfs_and_shadow_tls_and_accepts_harmless_options_and_update_interval() {
    let conf = "\
[Proxy]
PlainSS = ss, 198.51.100.10, 443, encrypt-method=aes-256-gcm, password=secret, udp-relay=true, tfo=true, fast-open=true, mptcp=false, tos=16, test-url=http://example.com, test-timeout=3, interface=en0
ObfsSS = ss, 198.51.100.11, 443, encrypt-method=aes-256-gcm, password=secret, obfs=http, obfs-host=bing.com
ShadowTlsSS = ss, 198.51.100.12, 443, encrypt-method=aes-256-gcm, password=secret, shadow-tls-password=stls, shadow-tls-version=3

[Proxy Group]
SubGroup = smart, PlainSS, policy-path=https://example.com/sub, update-interval=3600
";
    let profile = ProfileDocument::parse(conf)
        .expect("parse")
        .compile()
        .expect("compile");
    assert_eq!(profile.proxies.len(), 1);
    assert_eq!(profile.proxies[0].name, "PlainSS");
    assert!(
        profile
            .warnings
            .iter()
            .filter(|w| w.code == WarningCode::UnsupportedProxyType)
            .count()
            >= 2
    );
    assert!(
        !profile
            .warnings
            .iter()
            .any(|w| w.code == WarningCode::UnknownProxyOption)
    );
    assert_eq!(
        profile
            .proxy_group("SubGroup")
            .expect("SubGroup")
            .update_interval_secs,
        Some(3600)
    );
}

#[test]
fn audit_wave1_includes_platform_comment_and_malformed_host_regressions() {
    // [M2] Reject malformed IPv6 brackets or raw colons in proxy domain hostnames.
    let bad_host_conf = "\
[Proxy]
BadV6 = ss, [::1, 443, encrypt-method=aes-256-gcm, password=secret
";
    assert!(
        ProfileDocument::parse(bad_host_conf)
            .expect("parse")
            .compile()
            .is_err()
    );

    // [M6] Platform tag appearing inside an inline comment must NOT filter out the rule.
    let comment_tag_conf = "\
[Rule]
DOMAIN,kept.example.com,DIRECT # note mentioning #!ios-only
DOMAIN,filtered.example.com,DIRECT #!ios-only
FINAL,DIRECT
";
    let compiled = ProfileDocument::parse(comment_tag_conf)
        .expect("parse")
        .compile()
        .expect("compile");
    assert!(compiled.rules.iter().any(|r| {
        matches!(
            &r.expr,
            RuleExpr::Leaf {
                kind: RuleKind::Domain,
                pattern: Some(p),
                ..
            } if p == "kept.example.com"
        )
    }));
    if cfg!(target_os = "macos") {
        assert!(!compiled.rules.iter().any(|r| {
            matches!(
                &r.expr,
                RuleExpr::Leaf {
                    kind: RuleKind::Domain,
                    pattern: Some(p),
                    ..
                } if p == "filtered.example.com"
            )
        }));
    }

    // [H1] Inline comment on `#!include` works; symlink escaping base_dir is rejected.
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = std::env::temp_dir().join(format!("velum-inc-audit-{unique}"));
    let outside = std::env::temp_dir().join(format!("velum-inc-outside-{unique}.dconf"));
    std::fs::create_dir_all(&root).expect("mkdir root");
    std::fs::write(root.join("child.dconf"), "DIRECT2 = direct\n").expect("write child");
    std::fs::write(&outside, "LEAK = direct\n").expect("write outside");

    let expanded = crate::expand_surge_includes(
        "[Proxy]\n#!include child.dconf # detached proxy file\n",
        &root,
    )
    .expect("inline comment on #!include");
    assert!(expanded.contains("DIRECT2 = direct"));

    #[cfg(unix)]
    {
        let escape_link = root.join("escape.dconf");
        std::os::unix::fs::symlink(&outside, &escape_link).expect("symlink");
        let err = crate::expand_surge_includes("#!include escape.dconf\n", &root)
            .expect_err("symlink escaping base_dir must be rejected");
        assert!(err.to_string().contains("escapes profile directory"));
        let _ = std::fs::remove_file(&escape_link);
    }

    let _ = std::fs::remove_file(&outside);
    let _ = std::fs::remove_file(root.join("child.dconf"));
    let _ = std::fs::remove_dir(&root);
}

#[test]
fn policy_priority_parses_multipliers_and_rejects_invalid_entries() {
    let conf = "\
[Proxy]
HK-03 = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret
JP-01 = ss, 198.51.100.2, 443, encrypt-method=aes-256-gcm, password=secret

[Proxy Group]
SMART = smart, HK-03, JP-01, policy-priority=\"HK:0.8;03:0.9;JP:1.5\"
";
    let profile = ProfileDocument::parse(conf)
        .expect("parse")
        .compile()
        .expect("compile");
    let grp = profile.proxy_group("SMART").expect("SMART");
    assert_eq!(grp.policy_priorities.len(), 3);
    let hk_mult = crate::compute_policy_priority_multiplier("HK-03", &grp.policy_priorities);
    assert!((hk_mult - 0.72).abs() < 1e-9, "got {hk_mult}");
    let jp_mult = crate::compute_policy_priority_multiplier("JP-01", &grp.policy_priorities);
    assert!((jp_mult - 1.5).abs() < 1e-9, "got {jp_mult}");

    for bad in [
        "policy-priority=\"HK:0.01\"",
        "policy-priority=\"HK:25.0\"",
        "policy-priority=\"HK\"",
        "policy-priority=\":1.0\"",
    ] {
        let bad_conf = format!("[Proxy]\nHK = direct\n[Proxy Group]\nG = smart, HK, {bad}\n");
        assert!(
            ProfileDocument::parse(&bad_conf)
                .expect("parse")
                .compile()
                .is_err(),
            "expected error for {bad}"
        );
    }
}

#[test]
fn surge_6_13_block_quic_and_ipv6_vif_auto_parity() {
    // 1. `[General] block-quic = auto` must be rejected (valid `[General]` values are per-policy,
    //    adaptive, all-proxy/on, always-allow/off, all).
    let auto_general = "[General]\nblock-quic = auto\n";
    assert!(
        ProfileDocument::parse(auto_general)
            .expect("parse")
            .compile()
            .is_err()
    );

    for (raw, expected) in [
        ("per-policy", BlockQuicMode::PerPolicy),
        ("adaptive", BlockQuicMode::Adaptive),
        ("all-proxy", BlockQuicMode::On),
        ("on", BlockQuicMode::On),
        ("always-allow", BlockQuicMode::Off),
        ("off", BlockQuicMode::Off),
        ("all", BlockQuicMode::All),
    ] {
        let conf = format!("[General]\nblock-quic = {raw}\n");
        let compiled = ProfileDocument::parse(&conf)
            .expect("parse")
            .compile()
            .expect("compile");
        assert_eq!(compiled.general.block_quic, expected, "raw={raw}");
    }

    // 2. Per-proxy `[Proxy] ..., block-quic=...` accepts `auto`, `adaptive`, `on`, `off`.
    let proxy_conf = "\
[General]
block-quic = per-policy

[Proxy]
PAuto = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret, block-quic=auto
POn = masque, edge.example.com, 443, block-quic=on
POff = bauta, 198.51.100.2, 443, sni=edge.example.com, server-cert-fingerprint-sha256=AA:BB, block-quic=always-allow
";
    let p_compiled = ProfileDocument::parse(proxy_conf)
        .expect("parse")
        .compile()
        .expect("compile");
    let ProxyConfig::Shadowsocks(ss) = &p_compiled.proxy("PAuto").expect("PAuto").config else {
        panic!("expected ss");
    };
    assert_eq!(ss.block_quic, crate::ProxyBlockQuic::Adaptive);
    let ProxyConfig::Masque(mq) = &p_compiled.proxy("POn").expect("POn").config else {
        panic!("expected masque");
    };
    assert_eq!(mq.block_quic, crate::ProxyBlockQuic::On);
    let ProxyConfig::Bauta(bt) = &p_compiled.proxy("POff").expect("POff").config else {
        panic!("expected bauta");
    };
    assert_eq!(bt.block_quic, crate::ProxyBlockQuic::Off);

    // 3. `ipv6-vif = auto` enables IPv6 VIF strictly when `ipv6 = true` (independent of key order).
    let vif_auto_off = "[General]\nipv6-vif = auto\nipv6 = false\n";
    assert!(
        !ProfileDocument::parse(vif_auto_off)
            .expect("parse")
            .compile()
            .expect("compile")
            .general
            .ipv6_vif
    );
    let vif_auto_on = "[General]\nipv6-vif = auto\nipv6 = true\n";
    assert!(
        ProfileDocument::parse(vif_auto_on)
            .expect("parse")
            .compile()
            .expect("compile")
            .general
            .ipv6_vif
    );
    let vif_always = "[General]\nipv6 = false\nipv6-vif = always\n";
    assert!(
        ProfileDocument::parse(vif_always)
            .expect("parse")
            .compile()
            .expect("compile")
            .general
            .ipv6_vif
    );
}

#[test]
fn masque_datapath_proxy_interface_and_default_profile_compile_cleanly() {
    let conf = "\
[General]
loglevel = debug
geoip-maxmind-url = https://example.com/Country.mmdb

[Proxy]
B1 = bauta, 198.51.100.1, 443, sni=b1.example.com, server-cert-fingerprint-sha256=AA:BB, datapath=socket, interface=en0
M1 = masque, edge.example.com, 443, datapath=network-framework, interface=en1
S1 = ss, 198.51.100.2, 443, encrypt-method=aes-256-gcm, password=secret, interface=en2
";
    let mut doc = ProfileDocument::parse(conf).expect("parse");
    let compiled = doc.compile().expect("compile");
    assert!(
        compiled.warnings.is_empty(),
        "unexpected warnings: {:?}",
        compiled.warnings
    );
    assert_eq!(compiled.general.loglevel.as_deref(), Some("debug"));
    assert_eq!(
        compiled.general.geoip_maxmind_url.as_deref(),
        Some("https://example.com/Country.mmdb")
    );

    let ProxyConfig::Bauta(b1) = &compiled.proxy("B1").expect("B1").config else {
        panic!("expected bauta");
    };
    assert_eq!(b1.datapath, crate::BautaDatapath::Socket);
    assert_eq!(b1.interface.as_deref(), Some("en0"));

    let ProxyConfig::Masque(m1) = &compiled.proxy("M1").expect("M1").config else {
        panic!("expected masque");
    };
    assert_eq!(m1.datapath, crate::BautaDatapath::NetworkFramework);
    assert_eq!(m1.interface.as_deref(), Some("en1"));

    let ProxyConfig::Shadowsocks(s1) = &compiled.proxy("S1").expect("S1").config else {
        panic!("expected ss");
    };
    assert_eq!(s1.interface.as_deref(), Some("en2"));

    // CST round-trip preserves geoip-maxmind-url verbatim.
    doc.set_general_key("geoip-maxmind-url", "https://cdn.example.com/Geo.mmdb");
    let reparsed = ProfileDocument::parse(&doc.to_string())
        .expect("reparse")
        .compile()
        .expect("recompile");
    assert_eq!(
        reparsed.general.geoip_maxmind_url.as_deref(),
        Some("https://cdn.example.com/Geo.mmdb")
    );

    // Tracked docs/Default.conf compiles with zero warnings and never injects rule-dns-server.
    let default_conf = include_str!("../../../docs/Default.conf");
    let def_compiled = ProfileDocument::parse(default_conf)
        .expect("parse Default.conf")
        .compile()
        .expect("compile Default.conf");
    assert!(
        def_compiled.warnings.is_empty(),
        "Default.conf must compile cleanly: {:?}",
        def_compiled.warnings
    );
    assert!(def_compiled.general.rule_dns_server.is_empty());
    assert_eq!(def_compiled.general.loglevel.as_deref(), Some("info"));
    assert_eq!(def_compiled.general.dns_server, vec!["system"]);
    assert!(!def_compiled.general.vif_lockdown);
    assert_eq!(
        def_compiled.general.udp_policy_not_supported_behaviour,
        crate::UdpUnsupportedBehaviour::Reject
    );
}

#[test]
fn upsert_proxy_group_preserving_policy_paths_keeps_tokens_and_inline_comments() {
    let src = "\
[Proxy]
HK01 = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret
JP01 = ss, 198.51.100.2, 443, encrypt-method=aes-256-gcm, password=secret

[Proxy Group]
SMART = select, HK01, policy-path=https://sub.example.com/list?token=secretA, policy-path=\"https://sub2.example.com/feed?key=secretB,v=2\", hidden=0 # keep this comment
";
    let mut doc = ProfileDocument::parse(src).expect("parse");

    // Visual editor submits redacted/omitted policy-path alongside updated strategy, members,
    // hidden, tolerance, and policy-priority.
    doc.upsert_proxy_group_line_preserving_policy_paths(
        "SMART",
        "smart, HK01, JP01, policy-path=https://sub.example.com/[REDACTED], hidden=true, tolerance=80, policy-priority=\"HK:0.8;JP:1.2\"",
    );

    let rendered = doc.to_string();
    assert!(
        rendered.contains("# keep this comment"),
        "inline comment lost: {rendered}"
    );
    assert!(
        rendered.contains("policy-path=https://sub.example.com/list?token=secretA"),
        "unquoted policy-path lost: {rendered}"
    );
    assert!(
        rendered.contains("policy-path=\"https://sub2.example.com/feed?key=secretB,v=2\""),
        "quoted policy-path lost: {rendered}"
    );
    assert!(
        !rendered.contains("[REDACTED]"),
        "redacted placeholder should be replaced by preserved policy-path: {rendered}"
    );

    let compiled = doc.compile().expect("recompile preserved group");
    let grp = compiled.proxy_group("SMART").expect("SMART group");
    assert_eq!(grp.kind, crate::ProxyGroupKind::Smart);
    assert_eq!(grp.members, vec!["HK01".to_owned(), "JP01".to_owned()]);
    assert!(grp.hidden);
    assert_eq!(grp.tolerance_ms, Some(80));
    assert_eq!(grp.policy_priorities.len(), 2);
    assert_eq!(
        grp.policy_paths,
        vec![
            "https://sub.example.com/list?token=secretA".to_owned(),
            "https://sub2.example.com/feed?key=secretB,v=2".to_owned(),
        ]
    );

    // Non-existent group delegates to standard upsert and creates the line cleanly.
    doc.upsert_proxy_group_line_preserving_policy_paths("Manual", "select, HK01, DIRECT");
    let compiled2 = doc.compile().expect("recompile with new group");
    assert!(compiled2.proxy_group("Manual").is_some());
}

#[test]
fn sanitize_strips_incompatible_surge_directives_to_zero_warnings() {
    let dirty_surge = "\
#!MANAGED-CONFIG https://example.com/sub.conf interval=86400 strict=false
# Keep top comment
[General]
http-listen = 127.0.0.1:6152
wifi-assist = true
http-api = secret@127.0.0.1:6171
unknown-surge-flag = yes
loglevel = info

[Proxy]
# Keep proxy comment
LiveSS = ss, 198.51.100.1, 443, encrypt-method=aes-256-gcm, password=secret, udp-relay=true, tfo=true, bogus-opt=1 # ss inline
OldSnell = snell, 198.51.100.2, 443, psk=abc, version=4
OldObfs = ss, 198.51.100.3, 443, encrypt-method=aes-256-gcm, password=secret, obfs=http

[Proxy Group]
Auto = url-test, LiveSS, OldSnell, OldObfs, no-alert=1, interval=600, tolerance=50
Fallback = fallback, OldSnell, interval=300
WifiOnly = ssid, default=LiveSS, cellular=DIRECT
Main = select, Auto, WifiOnly, OldSnell, include-other-group=\"Auto, WifiOnly\"

[Rule]
DOMAIN,ads.example.com,REJECT,extended-matching,pre-matching
USER-AGENT,MicroMessenger*,DIRECT
SCRIPT,custom-js,DIRECT
URL-REGEX,^https://example\\.com/ad,REJECT
DOMAIN,only-dead.example.com,WifiOnly
DOMAIN,keep.example.com,Main,unknown-rule-opt
#!velum-disabled DOMAIN,disabled-keep.example.com,Main
#!velum-disabled USER-AGENT,BadAgent*,DIRECT
FINAL,WifiOnly,dns-failed

[MITM]
enable = true
hostname = *.example.com

[Script]
foo = type=http-response,pattern=^https://example.com
";

    let (doc, report) = import_surge_profile(dirty_surge, &BTreeMap::new()).expect("import");
    let rendered = doc.to_string();

    assert!(!rendered.contains("#!MANAGED-CONFIG"));
    assert!(rendered.contains("# Keep top comment"));
    assert!(rendered.contains("# Keep proxy comment"));
    assert!(rendered.contains("# ss inline"));
    assert!(!rendered.contains("[MITM]"));
    assert!(!rendered.contains("[Script]"));
    assert!(!rendered.contains("wifi-assist"));
    assert!(!rendered.contains("http-api"));
    assert!(!rendered.contains("OldSnell"));
    assert!(!rendered.contains("OldObfs"));
    assert!(!rendered.contains("WifiOnly"));
    assert!(!rendered.contains("USER-AGENT"));
    assert!(!rendered.contains("URL-REGEX"));
    assert!(!rendered.contains("SCRIPT"));
    assert!(rendered.contains("Auto = smart, LiveSS, interval=600, tolerance=50"));
    assert!(rendered.contains("Fallback = smart, REJECT, interval=300"));
    assert!(rendered.contains("FINAL,DIRECT,dns-failed"));
    assert!(rendered.contains("#!velum-disabled DOMAIN,disabled-keep.example.com,Main"));

    assert_eq!(
        report.sanitize.removed_sections,
        vec!["MITM".to_owned(), "Script".to_owned()]
    );
    assert_eq!(
        report.sanitize.removed_general_keys,
        vec![
            "wifi-assist".to_owned(),
            "http-api".to_owned(),
            "unknown-surge-flag".to_owned()
        ]
    );
    assert_eq!(
        report.sanitize.removed_proxies,
        vec!["OldSnell".to_owned(), "OldObfs".to_owned()]
    );
    assert_eq!(report.sanitize.removed_groups, vec!["WifiOnly".to_owned()]);
    assert_eq!(report.sanitize.pruned_group_members, 5);
    assert_eq!(report.sanitize.removed_rules, 5);
    assert!(
        report.warnings.is_empty(),
        "sanitized profile must emit zero warnings: {:?}",
        report.warnings
    );

    let compiled = doc.compile().expect("recompile sanitized");
    assert!(
        compiled.warnings.is_empty(),
        "recompiled profile must emit zero warnings: {:?}",
        compiled.warnings
    );
}

#[test]
fn import_surge_detached_bundle_keeps_includes_and_cleans_fragments() {
    let master = "\
#!MANAGED-CONFIG https://example.com/master.conf
[General]
http-listen = 127.0.0.1:6152
wifi-assist = true

[Proxy]
#!include nodes.dconf

[Proxy Group]
Main = url-test, LiveNode, DeadSnell, interval=300

[Rule]
#!include rules.dconf
FINAL,Main

[MITM]
enable = true
";
    let mut detached = BTreeMap::new();
    detached.insert(
        "nodes.dconf".to_owned(),
        "\
LiveNode = ss, 198.51.100.10, 443, encrypt-method=aes-256-gcm, password=secret, udp-relay=true
DeadSnell = snell, 198.51.100.11, 443, psk=abc, version=4
"
        .to_owned(),
    );
    detached.insert(
        "rules.dconf".to_owned(),
        "\
DOMAIN,good.example.com,Main
USER-AGENT,Surge*,DIRECT
DOMAIN,dead.example.com,DeadSnell
"
        .to_owned(),
    );

    let targets = crate::extract_include_targets(master);
    assert_eq!(
        targets,
        vec![
            (Some("Proxy".to_owned()), "nodes.dconf".to_owned()),
            (Some("Rule".to_owned()), "rules.dconf".to_owned()),
        ]
    );

    let (doc, cleaned_detached, report) =
        crate::import_surge_detached_bundle(master, &detached, &BTreeMap::new())
            .expect("detached bundle import");
    let master_out = doc.to_string();

    assert!(master_out.contains("#!include nodes.dconf"));
    assert!(master_out.contains("#!include rules.dconf"));
    assert!(!master_out.contains("[MITM]"));
    assert!(!master_out.contains("wifi-assist"));
    assert!(master_out.contains("Main = smart, LiveNode, interval=300"));
    assert!(!master_out.contains("DeadSnell"));

    let nodes_out = cleaned_detached.get("nodes.dconf").expect("nodes.dconf");
    assert!(!nodes_out.contains("[Proxy]"));
    assert!(nodes_out.contains("LiveNode = ss,"));
    assert!(!nodes_out.contains("DeadSnell"));

    let rules_out = cleaned_detached.get("rules.dconf").expect("rules.dconf");
    assert!(!rules_out.contains("[Rule]"));
    assert!(rules_out.contains("DOMAIN,good.example.com,Main"));
    assert!(!rules_out.contains("USER-AGENT"));
    assert!(!rules_out.contains("DeadSnell"));

    assert_eq!(
        report.sanitize.removed_proxies,
        vec!["DeadSnell".to_owned()]
    );
    assert_eq!(report.sanitize.pruned_group_members, 1);
    assert_eq!(report.sanitize.removed_rules, 2);
    assert!(report.warnings.is_empty());
}

#[test]
fn sgmodule_suppresses_surge_only_general_keys_without_warnings() {
    let base_conf = "\
[General]
ipv6 = false

[Proxy]
DIRECT = direct

[Rule]
FINAL,DIRECT
";
    let third_party_module = "\
#!name=Third Party Tweaks
#!desc=Sets Surge-only General toggles

[General]
compatibility-mode = 1
wifi-assist = true
udp-priority = true
show-error-page-for-reject = true
include-apns = true
dns-follow-outbound-mode = true
read-etc-hosts = true
";

    let doc = ProfileDocument::parse(base_conf).expect("parse base");
    let empty_args = BTreeMap::new();
    let inputs = vec![crate::SgModuleInput {
        id: "third-party-tweaks",
        content: third_party_module,
        arguments: &empty_args,
    }];

    let (profile, reports) = doc
        .compile_with_modules(&inputs)
        .expect("compile_with_modules");
    assert!(
        profile.warnings.is_empty(),
        "Surge-only [General] keys in .sgmodule must not emit profile warnings: {:?}",
        profile.warnings
    );
    assert!(profile.general.read_etc_hosts);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].general_keys_applied, 1);
    assert_eq!(reports[0].notes.len(), 6);
}

#[test]
fn expand_includes_restores_enclosing_section_after_child_switches_section() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let root = std::env::temp_dir().join(format!("velum-include-sec-{unique}"));
    std::fs::create_dir_all(&root).expect("mkdir");

    let child_text = "\
[Host]
child.example.com = 192.0.2.55
";
    std::fs::write(root.join("child.dconf"), child_text).expect("write child");

    let master_text = "\
[General]
ipv6 = false

[Proxy]
DIRECT = direct

[Rule]
DOMAIN,before-include.example.com,DIRECT
#!include child.dconf
DOMAIN,after-include.example.com,DIRECT
FINAL,DIRECT
";
    let expanded = crate::expand_surge_includes(master_text, &root).expect("expand includes");
    let doc = ProfileDocument::parse(&expanded).expect("parse expanded");
    let profile = doc.compile().expect("compile expanded");

    assert!(
        profile.hosts.iter().any(|h| h.host == "child.example.com"),
        "child [Host] entry must be preserved"
    );
    assert_eq!(
        profile.rules.len(),
        3,
        "rules before and after #!include must remain in [Rule]: {:?}",
        profile.rules
    );
    assert!(matches!(
        &profile.rules[0].expr,
        RuleExpr::Leaf {
            kind: RuleKind::Domain,
            pattern: Some(v),
            ..
        } if v == "before-include.example.com"
    ));
    assert!(matches!(
        &profile.rules[1].expr,
        RuleExpr::Leaf {
            kind: RuleKind::Domain,
            pattern: Some(v),
            ..
        } if v == "after-include.example.com"
    ));
    assert!(matches!(
        &profile.rules[2].expr,
        RuleExpr::Leaf {
            kind: RuleKind::Final,
            ..
        }
    ));
}
