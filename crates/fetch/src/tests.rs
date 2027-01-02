use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rcgen::generate_simple_self_signed;
use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;
use velum_core_types::{
    BoxFuture, DialError, OutboundDialer, ProxyDatagram, ProxyStream, TargetAddr, TargetHost,
};

use crate::{
    CachedResourceMeta, FetchError, FetchOutcome, ParsedUrl, RefreshOutcome, ResourceCache,
    ResourceFetcher, Scheme,
};

struct LoopbackDialer {
    name: &'static str,
    override_target: Option<SocketAddr>,
    dial_count: AtomicUsize,
}

impl LoopbackDialer {
    fn direct() -> Self {
        Self {
            name: "test-direct",
            override_target: None,
            dial_count: AtomicUsize::new(0),
        }
    }

    fn routed_to(addr: SocketAddr) -> Self {
        Self {
            name: "test-proxy",
            override_target: Some(addr),
            dial_count: AtomicUsize::new(0),
        }
    }

    fn count(&self) -> usize {
        self.dial_count.load(Ordering::SeqCst)
    }
}

impl OutboundDialer for LoopbackDialer {
    fn name(&self) -> &str {
        self.name
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a TargetAddr,
        early: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn ProxyStream>, DialError>> {
        self.dial_count.fetch_add(1, Ordering::SeqCst);
        let connect_addr = match self.override_target {
            Some(addr) => Ok(addr),
            None => match &target.host {
                TargetHost::Ip(ip) => Ok(SocketAddr::new(*ip, target.port)),
                TargetHost::Domain(host) if host.eq_ignore_ascii_case("localhost") => Ok(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target.port),
                ),
                TargetHost::Domain(host) => Err(DialError::PreConnect(format!(
                    "unexpected remote domain {host}"
                ))),
            },
        };
        let early_owned = early.to_vec();
        Box::pin(async move {
            let addr = connect_addr?;
            let mut stream = TcpStream::connect(addr)
                .await
                .map_err(|err| DialError::PreConnect(err.to_string()))?;
            if !early_owned.is_empty() {
                stream
                    .write_all(&early_owned)
                    .await
                    .map_err(DialError::PostConnect)?;
            }
            let boxed: Box<dyn ProxyStream> = Box::new(stream);
            Ok(boxed)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ProxyDatagram>, DialError>> {
        Box::pin(async {
            Err(DialError::PreConnect(
                "UDP not supported in fetch test".into(),
            ))
        })
    }
}

fn generate_test_tls(san: &[&str]) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let subject_alt_names: Vec<String> = san.iter().map(|s| (*s).to_owned()).collect();
    let cert_key = generate_simple_self_signed(subject_alt_names).expect("generate rcgen cert");
    let cert_der: CertificateDer<'static> = cert_key.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        cert_key.signing_key.serialize_der(),
    ));

    let provider = Arc::new(aws_lc_rs::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("server cert");

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).expect("add root cert");
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

    (Arc::new(server_cfg), Arc::new(client_cfg))
}

#[derive(Debug, Clone)]
struct CapturedRequest {
    path: String,
    headers: HashMap<String, String>,
}

async fn read_http_request<S: AsyncReadExt + Unpin>(stream: &mut S) -> io::Result<CapturedRequest> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_owned();
    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok(CapturedRequest { path, headers })
}

async fn spawn_https_server<F>(
    server_cfg: Arc<ServerConfig>,
    handler: F,
) -> (SocketAddr, oneshot::Sender<()>)
where
    F: Fn(CapturedRequest) -> Vec<u8> + Send + Sync + 'static,
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind loopback TLS listener");
    let addr = listener.local_addr().expect("listener addr");
    let acceptor = TlsAcceptor::from(server_cfg);
    let handler = Arc::new(handler);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break };
                    let acceptor = acceptor.clone();
                    let handler = handler.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                        let Ok(req) = read_http_request(&mut tls).await else { return };
                        let resp = handler(req);
                        let _ = tls.write_all(&resp).await;
                        let _ = tls.shutdown().await;
                    });
                }
            }
        }
    });

    (addr, shutdown_tx)
}

async fn spawn_http_server<F>(handler: F) -> (SocketAddr, oneshot::Sender<()>)
where
    F: Fn(CapturedRequest) -> Vec<u8> + Send + Sync + 'static,
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind loopback HTTP listener");
    let addr = listener.local_addr().expect("listener addr");
    let handler = Arc::new(handler);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut tcp, _)) = accepted else { break };
                    let handler = handler.clone();
                    tokio::spawn(async move {
                        let Ok(req) = read_http_request(&mut tcp).await else { return };
                        let resp = handler(req);
                        let _ = tcp.write_all(&resp).await;
                        let _ = tcp.shutdown().await;
                    });
                }
            }
        }
    });

    (addr, shutdown_tx)
}

#[test]
fn url_parser_handles_ipv4_ipv6_defaults_and_rejects_downgrade() {
    let u1 = ParsedUrl::parse("https://rules.example.com/list.txt?v=2#frag").expect("parse");
    assert_eq!(u1.scheme, Scheme::Https);
    assert_eq!(u1.host, "rules.example.com");
    assert_eq!(u1.port, 443);
    assert_eq!(u1.path_and_query, "/list.txt?v=2");
    assert_eq!(u1.host_header(), "rules.example.com");

    let u2 = ParsedUrl::parse("https://[2001:db8::1]:8443/mmdb").expect("parse ipv6");
    assert_eq!(u2.host, "2001:db8::1");
    assert_eq!(u2.port, 8443);
    assert_eq!(u2.host_header(), "[2001:db8::1]:8443");

    let rel = u1
        .resolve_redirect("/v2/list.txt")
        .expect("relative redirect");
    assert_eq!(rel.as_url_string(), "https://rules.example.com/v2/list.txt");

    let err = u1
        .resolve_redirect("http://rules.example.com/list.txt")
        .expect_err("must reject HTTPS -> HTTP downgrade");
    assert!(matches!(err, FetchError::SchemeDowngrade { .. }));

    assert!(ParsedUrl::parse("https://user:pass@example.com/").is_err());
    assert!(ParsedUrl::parse("https://example.com:0/").is_err());
    assert!(ParsedUrl::parse("ftp://example.com/file").is_err());
    assert!(ParsedUrl::parse("https://example.com/\r\nX-Bad: 1").is_err());
}

#[tokio::test]
async fn https_fetch_etag_304_and_chunked_encoding_over_dialer() {
    let (server_cfg, client_cfg) = generate_test_tls(&["rules.example.com"]);
    let (addr, shutdown) = spawn_https_server(server_cfg, |req| {
        if req.path == "/chunked" {
            let body = "5;ext=1\r\nhello\r\n7\r\n world!\r\n0\r\nX-Trailer: ok\r\n\r\n";
            return format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nETag: \"v1\"\r\nLast-Modified: Wed, 01 Jan 2025 00:00:00 GMT\r\n\r\n{body}"
            )
            .into_bytes();
        }
        if req.headers.get("if-none-match").map(String::as_str) == Some("\"v1\"") {
            return b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n".to_vec();
        }
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nETag: \"v1\"\r\n\r\nDOMAIN,a.b".to_vec()
    })
    .await;

    let dialer = LoopbackDialer::routed_to(addr);
    let fetcher = ResourceFetcher::with_tls_config(client_cfg);

    // Chunked transfer decoding over TLS + OutboundDialer.
    let chunked = fetcher
        .fetch("https://rules.example.com/chunked", None, &dialer)
        .await
        .expect("chunked HTTPS fetch");
    match chunked {
        FetchOutcome::Ok(res) => {
            assert_eq!(&res.body[..], b"hello world!");
            assert_eq!(res.etag.as_deref(), Some("\"v1\""));
            assert_eq!(
                res.last_modified.as_deref(),
                Some("Wed, 01 Jan 2025 00:00:00 GMT")
            );
        }
        other => panic!("expected Ok, got {other:?}"),
    }

    // Conditional fetch sends If-None-Match and receives 304 Not Modified.
    let meta = CachedResourceMeta {
        url: "https://rules.example.com/list".into(),
        etag: Some("\"v1\"".into()),
        last_modified: None,
        fetched_unix_secs: 100,
        byte_len: 10,
        subscription_userinfo: None,
    };
    let reval = fetcher
        .fetch("https://rules.example.com/list", Some(&meta), &dialer)
        .await
        .expect("304 revalidation");
    assert!(matches!(
        reval,
        FetchOutcome::NotModified {
            etag: Some(ref tag),
            ..
        } if tag == "\"v1\""
    ));
    assert_eq!(dialer.count(), 2);
    let _ = shutdown.send(());
}

#[tokio::test]
async fn https_redirects_and_scheme_downgrade_rejection() {
    let (server_cfg, client_cfg) = generate_test_tls(&["cdn.example.net"]);
    let (addr, shutdown) = spawn_https_server(server_cfg, |req| match req.path.as_str() {
        "/start" => b"HTTP/1.1 302 Found\r\nLocation: /step2\r\n\r\n".to_vec(),
        "/step2" => {
            b"HTTP/1.1 308 Permanent Redirect\r\nLocation: https://cdn.example.net/final\r\n\r\n"
                .to_vec()
        }
        "/final" => b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone".to_vec(),
        "/downgrade" => {
            b"HTTP/1.1 301 Moved Permanently\r\nLocation: http://cdn.example.net/plain\r\n\r\n"
                .to_vec()
        }
        "/loop" => b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /loop\r\n\r\n".to_vec(),
        _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
    })
    .await;

    let dialer = LoopbackDialer::routed_to(addr);
    let fetcher = ResourceFetcher::with_tls_config(client_cfg).with_max_redirects(3);

    let ok = fetcher
        .fetch("https://cdn.example.net/start", None, &dialer)
        .await
        .expect("follow 2 redirects");
    match ok {
        FetchOutcome::Ok(res) => {
            assert_eq!(&res.body[..], b"done");
            assert_eq!(res.final_url, "https://cdn.example.net/final");
        }
        other => panic!("expected Ok, got {other:?}"),
    }

    let downgrade = fetcher
        .fetch("https://cdn.example.net/downgrade", None, &dialer)
        .await
        .expect_err("HTTPS -> HTTP downgrade must fail");
    assert!(matches!(downgrade, FetchError::SchemeDowngrade { .. }));

    let too_many = fetcher
        .fetch("https://cdn.example.net/loop", None, &dialer)
        .await
        .expect_err("redirect loop must hit limit");
    assert!(matches!(
        too_many,
        FetchError::TooManyRedirects { limit: 3 }
    ));
    let _ = shutdown.send(());
}

#[tokio::test]
async fn max_body_bytes_http_policy_and_timeout_guards() {
    let (addr, shutdown) = spawn_http_server(|req| match req.path.as_str() {
        "/small" => b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n12345".to_vec(),
        "/large-cl" => b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n01234567890123456789".to_vec(),
        "/large-chunked" => {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n12345678\r\n8\r\n12345678\r\n0\r\n\r\n"
                .to_vec()
        }
        "/bad-chunk" => {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\nabcd\r\n0\r\n\r\n".to_vec()
        }
        _ => b"HTTP/1.1 404 Not Found\r\n\r\n".to_vec(),
    })
    .await;

    let dialer = LoopbackDialer::direct();
    let default_fetcher = ResourceFetcher::new().expect("platform verifier fetcher");
    let url = format!("http://127.0.0.1:{}/small", addr.port());

    // Cleartext HTTP is blocked unless explicitly enabled for loopback fixtures.
    let blocked = default_fetcher
        .fetch(&url, None, &dialer)
        .await
        .unwrap_err();
    assert!(matches!(blocked, FetchError::HttpNotAllowed(_)));

    let loopback_fetcher = default_fetcher
        .with_allow_loopback_http(true)
        .with_max_body_bytes(10);

    // Non-loopback HTTP remains blocked even when loopback HTTP is allowed.
    let remote_blocked = loopback_fetcher
        .fetch("http://192.0.2.1/rules.txt", None, &dialer)
        .await
        .unwrap_err();
    assert!(matches!(remote_blocked, FetchError::HttpNotAllowed(_)));

    let small = loopback_fetcher
        .fetch(&url, None, &dialer)
        .await
        .expect("small loopback");
    assert!(matches!(small, FetchOutcome::Ok(ref r) if &r.body[..] == b"12345"));

    let cl_err = loopback_fetcher
        .fetch(
            &format!("http://127.0.0.1:{}/large-cl", addr.port()),
            None,
            &dialer,
        )
        .await
        .unwrap_err();
    assert!(matches!(cl_err, FetchError::BodyTooLarge { limit: 10 }));

    let chunk_err = loopback_fetcher
        .fetch(
            &format!("http://127.0.0.1:{}/large-chunked", addr.port()),
            None,
            &dialer,
        )
        .await
        .unwrap_err();
    assert!(matches!(chunk_err, FetchError::BodyTooLarge { limit: 10 }));

    let bad_chunk_err = loopback_fetcher
        .fetch(
            &format!("http://127.0.0.1:{}/bad-chunk", addr.port()),
            None,
            &dialer,
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_chunk_err, FetchError::InvalidResponse(_)));

    // Timeout enforcement against a silent listener.
    let stall_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind stall listener");
    let stall_addr = stall_listener.local_addr().expect("stall addr");
    let _stall_task = tokio::spawn(async move {
        let (_socket, _) = stall_listener.accept().await.expect("accept");
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let fast_timeout = loopback_fetcher.with_timeout(Duration::from_millis(80));
    let timeout_err = fast_timeout
        .fetch(
            &format!("http://127.0.0.1:{}/slow", stall_addr.port()),
            None,
            &dialer,
        )
        .await
        .unwrap_err();
    assert!(matches!(timeout_err, FetchError::Timeout));
    let _ = shutdown.send(());
}

#[tokio::test]
async fn atomic_etag_disk_cache_load_first_and_refresh() {
    let (server_cfg, client_cfg) = generate_test_tls(&["mmdb.example.org"]);
    let version = Arc::new(AtomicUsize::new(1));
    let version_srv = version.clone();
    let (addr, shutdown) = spawn_https_server(server_cfg, move |req| {
        let v = version_srv.load(Ordering::SeqCst);
        let expected_tag = format!("\"ver-{v}\"");
        if req.headers.get("if-none-match").map(String::as_str) == Some(expected_tag.as_str()) {
            return format!("HTTP/1.1 304 Not Modified\r\nETag: {expected_tag}\r\n\r\n")
                .into_bytes();
        }
        let body = format!("payload-v{v}");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {expected_tag}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    })
    .await;

    let temp = TempDir::new().expect("tempdir");
    let cache_dir = temp.path().join("private-cache");
    let cache = ResourceCache::new(&cache_dir);
    let dialer = LoopbackDialer::routed_to(addr);
    let fetcher = ResourceFetcher::with_tls_config(client_cfg);
    let url = "https://mmdb.example.org/Country.mmdb";

    // Path traversal keys must be rejected before touching the filesystem.
    assert!(matches!(
        cache.read_cached("../escape").await,
        Err(FetchError::InvalidCacheKey(_))
    ));

    // Cache miss performs one live fetch and persists .bin + .meta.json atomically.
    let first = cache
        .load_cache_first("country_mmdb", url, &fetcher, &dialer)
        .await
        .expect("initial load");
    assert!(!first.from_cache);
    assert_eq!(&first.resource.body[..], b"payload-v1");
    assert_eq!(first.resource.meta.etag.as_deref(), Some("\"ver-1\""));
    assert_eq!(dialer.count(), 1);

    // Cache directory must be 0o700 and cached payload/metadata files must be 0o600 on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let dir_mode = std::fs::metadata(&cache_dir)
            .expect("cache dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "cache directory must be owner-only 0o700");

        for name in ["country_mmdb.bin", "country_mmdb.meta.json"] {
            let file_mode = std::fs::metadata(cache_dir.join(name))
                .expect("cache file metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                file_mode, 0o600,
                "cached file {name} must be owner-only 0o600"
            );
        }
    }

    // Second startup serves immediately from disk with zero network dials.
    let second = cache
        .load_cache_first("country_mmdb", url, &fetcher, &dialer)
        .await
        .expect("cache-first startup load");
    assert!(second.from_cache);
    assert_eq!(&second.resource.body[..], b"payload-v1");
    assert_eq!(dialer.count(), 1);

    // Refresh while server is still at ver-1 yields 304 NotModified.
    let refresh_same = cache
        .refresh("country_mmdb", url, &fetcher, &dialer)
        .await
        .expect("304 refresh");
    assert!(
        matches!(refresh_same, RefreshOutcome::NotModified(ref m) if m.etag.as_deref() == Some("\"ver-1\""))
    );
    assert_eq!(dialer.count(), 2);

    // Bump server version; refresh fetches 200 OK and atomically replaces on-disk payload.
    version.store(2, Ordering::SeqCst);
    let refresh_new = cache
        .refresh("country_mmdb", url, &fetcher, &dialer)
        .await
        .expect("200 refresh");
    match refresh_new {
        RefreshOutcome::Updated(res) => {
            assert_eq!(&res.body[..], b"payload-v2");
            assert_eq!(res.meta.etag.as_deref(), Some("\"ver-2\""));
        }
        other => panic!("expected Updated, got {other:?}"),
    }

    // Corrupting the payload length triggers graceful fallback to live fetch on load_cache_first.
    tokio::fs::write(cache_dir.join("country_mmdb.bin"), b"short")
        .await
        .expect("corrupt bin");
    assert!(matches!(
        cache.read_cached("country_mmdb").await,
        Err(FetchError::CacheCorrupt(_))
    ));
    let recovered = cache
        .load_cache_first("country_mmdb", url, &fetcher, &dialer)
        .await
        .expect("recover from corrupt cache");
    assert!(!recovered.from_cache);
    assert_eq!(&recovered.resource.body[..], b"payload-v2");

    let _ = shutdown.send(());
}

#[tokio::test]
async fn eof_delimited_body_conflicting_content_length_and_if_modified_since() {
    let (addr, shutdown) = spawn_http_server(|req| match req.path.as_str() {
        "/eof-ok" => b"HTTP/1.1 200 OK\r\n\r\nstreamed".to_vec(),
        "/eof-big" => b"HTTP/1.1 200 OK\r\n\r\n0123456789abcdef".to_vec(),
        "/conflict-cl" => {
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n12345".to_vec()
        }
        "/ims" => {
            if req.headers.get("if-modified-since").map(String::as_str)
                == Some("Thu, 02 Jan 2025 00:00:00 GMT")
            {
                b"HTTP/1.1 304 Not Modified\r\nLast-Modified: Thu, 02 Jan 2025 00:00:00 GMT\r\n\r\n"
                    .to_vec()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
            }
        }
        _ => b"HTTP/1.1 404 Not Found\r\n\r\n".to_vec(),
    })
    .await;

    let dialer = LoopbackDialer::direct();
    let fetcher = ResourceFetcher::new()
        .expect("default fetcher")
        .with_allow_loopback_http(true)
        .with_max_body_bytes(10);

    let eof_ok = fetcher
        .fetch(
            &format!("http://127.0.0.1:{}/eof-ok", addr.port()),
            None,
            &dialer,
        )
        .await
        .expect("eof-delimited ok");
    assert!(matches!(eof_ok, FetchOutcome::Ok(ref r) if &r.body[..] == b"streamed"));

    let eof_big = fetcher
        .fetch(
            &format!("http://127.0.0.1:{}/eof-big", addr.port()),
            None,
            &dialer,
        )
        .await
        .unwrap_err();
    assert!(matches!(eof_big, FetchError::BodyTooLarge { limit: 10 }));

    let conflict = fetcher
        .fetch(
            &format!("http://127.0.0.1:{}/conflict-cl", addr.port()),
            None,
            &dialer,
        )
        .await
        .unwrap_err();
    assert!(matches!(conflict, FetchError::InvalidResponse(_)));

    let ims_meta = CachedResourceMeta {
        url: format!("http://127.0.0.1:{}/ims", addr.port()),
        etag: None,
        last_modified: Some("Thu, 02 Jan 2025 00:00:00 GMT".into()),
        fetched_unix_secs: 50,
        byte_len: 2,
        subscription_userinfo: None,
    };
    let ims = fetcher
        .fetch(&ims_meta.url, Some(&ims_meta), &dialer)
        .await
        .expect("if-modified-since 304");
    assert!(matches!(
        ims,
        FetchOutcome::NotModified {
            last_modified: Some(ref lm),
            ..
        } if lm == "Thu, 02 Jan 2025 00:00:00 GMT"
    ));

    let _ = shutdown.send(());
}

#[tokio::test]
async fn http11_framing_hardening_rejects_smuggling_signed_cl_unknown_te_and_oversized_lines() {
    let (addr, shutdown) = spawn_http_server(|req| match req.path.as_str() {
        "/te-and-cl" => {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .to_vec()
        }
        "/signed-cl" => b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello".to_vec(),
        "/te-gzip" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nhello".to_vec(),
        "/te-stacked" => {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .to_vec()
        }
        "/te-dup" => {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                .to_vec()
        }
        "/long-chunk-line" => {
            let ext = "a".repeat(300);
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;{ext}\r\nx\r\n0\r\n\r\n"
            )
            .into_bytes()
        }
        "/huge-headers" => {
            let pad = "x".repeat(66 * 1024);
            format!("HTTP/1.1 200 OK\r\nX-Pad: {pad}\r\nContent-Length: 2\r\n\r\nok").into_bytes()
        }
        _ => b"HTTP/1.1 404 Not Found\r\n\r\n".to_vec(),
    })
    .await;

    let dialer = LoopbackDialer::direct();
    let fetcher = ResourceFetcher::new()
        .expect("default fetcher")
        .with_allow_loopback_http(true);

    for path in [
        "/te-and-cl",
        "/signed-cl",
        "/te-gzip",
        "/te-stacked",
        "/te-dup",
        "/long-chunk-line",
        "/huge-headers",
    ] {
        let err = fetcher
            .fetch(
                &format!("http://127.0.0.1:{}{path}", addr.port()),
                None,
                &dialer,
            )
            .await
            .expect_err(&format!("{path} must be rejected"));
        assert!(
            matches!(err, FetchError::InvalidResponse(_)),
            "{path} returned {err:?} instead of InvalidResponse"
        );
    }

    let _ = shutdown.send(());
}

#[tokio::test]
async fn resource_fetcher_sends_surge_user_agent_and_validates_override() {
    let seen_ua = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_ua_srv = Arc::clone(&seen_ua);
    let (addr, shutdown) = spawn_http_server(move |req| {
        if let Some(ua) = req.headers.get("user-agent") {
            seen_ua_srv.lock().expect("lock").push(ua.clone());
        }
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
    })
    .await;

    let dialer = LoopbackDialer::direct();
    let default_fetcher = ResourceFetcher::new()
        .expect("default fetcher")
        .with_allow_loopback_http(true);
    let url = format!("http://127.0.0.1:{}/sub", addr.port());
    let _ = default_fetcher
        .fetch(&url, None, &dialer)
        .await
        .expect("default fetch ok");

    let custom_fetcher = default_fetcher
        .clone()
        .with_user_agent("CustomAgent/2.0")
        .expect("valid ua");
    let _ = custom_fetcher
        .fetch(&url, None, &dialer)
        .await
        .expect("custom fetch ok");

    assert!(
        default_fetcher
            .clone()
            .with_user_agent("Bad\r\nInjected: 1")
            .is_err()
    );
    assert!(default_fetcher.with_user_agent("   ").is_err());

    let recorded = seen_ua.lock().expect("lock").clone();
    assert_eq!(
        recorded,
        vec![
            crate::DEFAULT_USER_AGENT.to_owned(),
            "CustomAgent/2.0".to_owned(),
        ]
    );
    let _ = shutdown.send(());

    // [H2] Error messages redact query/path tokens including slashless `?token=secret`.
    let bad_scheme = crate::ParsedUrl::parse("ftp://sub.example.com?token=topsecret123")
        .expect_err("ftp rejected")
        .to_string();
    assert!(!bad_scheme.contains("topsecret123"), "leaked: {bad_scheme}");
    assert!(bad_scheme.contains("ftp://sub.example.com/[REDACTED]"));

    let https_url =
        crate::ParsedUrl::parse("https://sub.example.com?token=topsecret123").expect("parse");
    let downgrade_err = https_url
        .resolve_redirect("http://sub.example.com?token=redirectsecret456")
        .expect_err("downgrade rejected")
        .to_string();
    assert!(
        !downgrade_err.contains("topsecret123") && !downgrade_err.contains("redirectsecret456"),
        "leaked: {downgrade_err}"
    );
    assert!(downgrade_err.contains("https://sub.example.com/[REDACTED]"));
    assert!(downgrade_err.contains("http://sub.example.com/[REDACTED]"));

    // [M4] `probe_http` sanitizes untrusted ANSI escape and control bytes in server status lines.
    let (ansi_addr, ansi_shutdown) = spawn_http_server(|_req| {
        b"HTTP/1.1 200 \x1b[31mOK\x07\x1b[0m\r\nContent-Length: 0\r\n\r\n".to_vec()
    })
    .await;
    let probe_fetcher = ResourceFetcher::new()
        .expect("probe fetcher")
        .with_allow_loopback_http(true);
    let probe_out = probe_fetcher
        .probe_http(
            &format!("http://127.0.0.1:{}/probe", ansi_addr.port()),
            "HEAD",
            &LoopbackDialer::direct(),
            Duration::from_secs(2),
        )
        .await;
    assert_eq!(probe_out.status_code, Some(200));
    let sl = probe_out.status_line.expect("status line");
    assert!(
        !sl.bytes().any(|b| b < 0x20 || b == 0x7f),
        "control/ESC bytes leaked in status_line: {sl:?}"
    );
    let _ = ansi_shutdown.send(());
}

#[test]
fn parse_subscription_userinfo_handles_case_whitespace_and_malformed_tokens() {
    assert_eq!(crate::parse_subscription_userinfo(""), None);
    assert_eq!(
        crate::parse_subscription_userinfo(
            "unknown=123; badtoken; upload=-5; total=+9; expire=abc"
        ),
        None
    );

    let full = crate::parse_subscription_userinfo(
        " Upload = 1024 ; DOWNLOAD=2048; unknown=ignored; Total=1073741824 ; ExPiRe=1800000000 ;",
    )
    .expect("valid header");
    assert_eq!(
        full,
        crate::SubscriptionUserInfo {
            upload_bytes: Some(1024),
            download_bytes: Some(2048),
            total_bytes: Some(1_073_741_824),
            expire_unix_secs: Some(1_800_000_000),
        }
    );

    let partial = crate::parse_subscription_userinfo("download=42; expire=notanumber")
        .expect("partial header");
    assert_eq!(
        partial,
        crate::SubscriptionUserInfo {
            upload_bytes: None,
            download_bytes: Some(42),
            total_bytes: None,
            expire_unix_secs: None,
        }
    );
}

#[tokio::test]
async fn subscription_userinfo_is_cached_on_200_and_preserved_or_updated_on_304() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let stage = Arc::new(AtomicUsize::new(0));
    let stage_srv = Arc::clone(&stage);
    let (addr, shutdown) = spawn_http_server(move |req| {
        let cur = stage_srv.fetch_add(1, Ordering::SeqCst);
        match cur {
            0 => b"HTTP/1.1 200 OK\r\nETag: \"sub-v1\"\r\nSubscription-Userinfo: upload=100; download=200; total=1000; expire=1900000000\r\nContent-Length: 4\r\n\r\nbody".to_vec(),
            1 => {
                assert_eq!(
                    req.headers.get("if-none-match").map(String::as_str),
                    Some("\"sub-v1\"")
                );
                // 304 without Subscription-Userinfo must preserve cached quota metadata.
                b"HTTP/1.1 304 Not Modified\r\nETag: \"sub-v1\"\r\n\r\n".to_vec()
            }
            _ => {
                // 304 carrying updated Subscription-Userinfo must overwrite cached quota metadata.
                b"HTTP/1.1 304 Not Modified\r\nETag: \"sub-v1\"\r\nsubscription-userinfo: upload=150; download=350; total=1000; expire=1900000000\r\n\r\n".to_vec()
            }
        }
    })
    .await;

    let tmp = tempfile::tempdir().expect("tempdir");
    let cache = ResourceCache::new(tmp.path());
    let fetcher = ResourceFetcher::new()
        .expect("fetcher")
        .with_allow_loopback_http(true);
    let dialer = LoopbackDialer::direct();
    let url = format!("http://127.0.0.1:{}/sub", addr.port());

    let loaded = cache
        .load_cache_first("sub-key", &url, &fetcher, &dialer)
        .await
        .expect("initial 200 load");
    assert!(!loaded.from_cache);
    let initial_info = crate::SubscriptionUserInfo {
        upload_bytes: Some(100),
        download_bytes: Some(200),
        total_bytes: Some(1000),
        expire_unix_secs: Some(1_900_000_000),
    };
    assert_eq!(
        loaded.resource.meta.subscription_userinfo,
        Some(initial_info)
    );

    let preserved = cache
        .refresh("sub-key", &url, &fetcher, &dialer)
        .await
        .expect("304 preserve refresh");
    match preserved {
        RefreshOutcome::NotModified(meta) => {
            assert_eq!(meta.subscription_userinfo, Some(initial_info));
        }
        other => panic!("expected NotModified, got {other:?}"),
    }

    let updated = cache
        .refresh("sub-key", &url, &fetcher, &dialer)
        .await
        .expect("304 update refresh");
    let expected_updated = crate::SubscriptionUserInfo {
        upload_bytes: Some(150),
        download_bytes: Some(350),
        total_bytes: Some(1000),
        expire_unix_secs: Some(1_900_000_000),
    };
    match updated {
        RefreshOutcome::NotModified(meta) => {
            assert_eq!(meta.subscription_userinfo, Some(expected_updated));
        }
        other => panic!("expected NotModified, got {other:?}"),
    }

    let reread = cache
        .read_cached("sub-key")
        .await
        .expect("read cached")
        .expect("entry exists");
    assert_eq!(reread.meta.subscription_userinfo, Some(expected_updated));

    let _ = shutdown.send(());
}
