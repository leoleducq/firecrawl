//! Plain HTTP fetch: one shared connection pool, guarded DNS, guarded
//! redirects, a body size cap and charset-aware decoding.

use std::{
  collections::HashMap,
  net::SocketAddr,
  sync::Arc,
  time::{Duration, Instant},
};

use bytes::BytesMut;
use futures::StreamExt;
use hyper_util::client::proxy::matcher::Matcher;
use reqwest::{
  dns::{Addrs, Name, Resolve, Resolving},
  header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, ACCEPT_LANGUAGE, CONTENT_TYPE},
  redirect, Client,
};
use url::Url;

use crate::guard::{self, Blocked, NetworkPolicy};

/// Looks like a browser to naive checks, and names itself so a site owner can
/// find and block it.
pub const USER_AGENT: &str = concat!(
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 ",
  "(KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 ",
  "FirecrawlLocal/",
  env!("CARGO_PKG_VERSION"),
  " (+https://firecrawl.dev/local)"
);

pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_REDIRECTS: usize = 10;

#[derive(Debug)]
pub enum FetchError {
  Blocked(String),
  Timeout,
  TooLarge,
  Network(String),
}

impl std::fmt::Display for FetchError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      FetchError::Blocked(m) => write!(f, "blocked: {m}"),
      FetchError::Timeout => write!(f, "the request timed out"),
      FetchError::TooLarge => write!(f, "the response is larger than {MAX_BODY_BYTES} bytes"),
      FetchError::Network(m) => write!(f, "network error: {m}"),
    }
  }
}

impl std::error::Error for FetchError {}

pub struct FetchResult {
  pub status: u16,
  pub final_url: Url,
  pub content_type: Option<String>,
  pub body: bytes::Bytes,
  pub headers: HeaderMap,
}

impl FetchResult {
  /// Media type without parameters, lowercased.
  pub fn mime(&self) -> Option<String> {
    self.content_type.as_deref().map(|ct| {
      ct.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
    })
  }

  /// Decode the body to text: charset from the header, then a `<meta>` sniff,
  /// then UTF-8.
  pub fn text(&self) -> String {
    decode_body(&self.body, self.content_type.as_deref())
  }
}

fn charset_from_content_type(ct: &str) -> Option<&str> {
  ct.split(';').skip(1).find_map(|part| {
    let (k, v) = part.split_once('=')?;
    if k.trim().eq_ignore_ascii_case("charset") {
      Some(v.trim().trim_matches('"').trim_matches('\''))
    } else {
      None
    }
  })
}

fn sniff_meta_charset(body: &[u8]) -> Option<String> {
  let head = &body[..body.len().min(4096)];
  let lower = String::from_utf8_lossy(head).to_ascii_lowercase();
  let idx = lower.find("charset=")?;
  let rest = &lower[idx + 8..];
  let rest = rest.trim_start_matches(['"', '\'', ' ']);
  let end = rest
    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    .unwrap_or(rest.len());
  if end == 0 {
    None
  } else {
    Some(rest[..end].to_string())
  }
}

pub fn decode_body(body: &[u8], content_type: Option<&str>) -> String {
  let label = content_type
    .and_then(charset_from_content_type)
    .map(str::to_string)
    .or_else(|| sniff_meta_charset(body));
  if let Some(label) = label {
    if let Some(enc) = encoding_rs::Encoding::for_label(label.as_bytes()) {
      if enc != encoding_rs::UTF_8 {
        let (text, _, _) = enc.decode(body);
        return text.into_owned();
      }
    }
  }
  match std::str::from_utf8(body) {
    Ok(s) => s.to_owned(),
    Err(_) => String::from_utf8_lossy(body).into_owned(),
  }
}

/// DNS resolver that drops every address the policy forbids. A hostname that
/// only resolves to forbidden addresses fails to connect.
struct GuardedResolver {
  policy: NetworkPolicy,
}

impl Resolve for GuardedResolver {
  fn resolve(&self, name: Name) -> Resolving {
    let policy = self.policy;
    Box::pin(async move {
      let host = name.as_str().to_string();
      let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
      let allowed: Vec<SocketAddr> = resolved
        .into_iter()
        .filter(|a| guard::check_ip(a.ip(), policy).is_ok())
        .collect();
      if allowed.is_empty() {
        let err: Box<dyn std::error::Error + Send + Sync> = Box::new(Blocked(format!(
          "{host} does not resolve to an address Firecrawl Local may reach"
        )));
        return Err(err);
      }
      let addrs: Addrs = Box::new(allowed.into_iter());
      Ok(addrs)
    })
  }
}

#[derive(Clone)]
pub struct Fetcher {
  client: Client,
  /// Unpooled client through the same proxy: opens a fresh TCP/CONNECT tunnel
  /// so a rotating proxy assigns a new exit IP instead of reusing a
  /// rate-limited keep-alive connection.
  fresh_proxy: Client,
  /// Direct client bypassing the proxy, under the same DNS and redirect guard.
  direct: Client,
  proxies: Arc<Matcher>,
  policy: NetworkPolicy,
}

#[derive(Default, Clone)]
pub struct FetchOptions {
  pub headers: HashMap<String, String>,
  pub timeout: Option<Duration>,
}

enum ProxyMode {
  Env,
  Direct,
  #[cfg(test)]
  Explicit(Box<reqwest::Proxy>),
}

fn default_headers() -> HeaderMap {
  let mut headers = HeaderMap::new();
  headers.insert(
    ACCEPT,
    HeaderValue::from_static(
      "text/html,application/xhtml+xml,application/xml;q=0.9,text/markdown;q=0.9,*/*;q=0.8",
    ),
  );
  headers.insert(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US,en;q=0.9"));
  headers
}

fn build_client(
  policy: NetworkPolicy,
  user_agent: Option<&str>,
  proxy_mode: ProxyMode,
  pooled: bool,
) -> Result<Client, String> {
  let redirect_policy = redirect::Policy::custom(move |attempt| {
    if attempt.previous().len() >= MAX_REDIRECTS {
      return attempt.error(Blocked(format!("more than {MAX_REDIRECTS} redirects")));
    }
    match guard::check_url(attempt.url(), policy) {
      Ok(()) => attempt.follow(),
      Err(e) => attempt.error(e),
    }
  });

  let mut builder = Client::builder()
    .user_agent(user_agent.unwrap_or(USER_AGENT))
    .default_headers(default_headers())
    .redirect(redirect_policy)
    .dns_resolver(Arc::new(GuardedResolver { policy }))
    .connect_timeout(Duration::from_secs(10))
    .tcp_nodelay(true);

  builder = if pooled {
    builder
      .pool_idle_timeout(Duration::from_secs(60))
      .pool_max_idle_per_host(64)
  } else {
    builder.pool_max_idle_per_host(0)
  };

  builder = match proxy_mode {
    ProxyMode::Env => builder,
    ProxyMode::Direct => builder.no_proxy(),
    #[cfg(test)]
    ProxyMode::Explicit(proxy) => builder.no_proxy().proxy(*proxy),
  };

  builder
    .build()
    .map_err(|e| format!("could not build HTTP client: {e}"))
}

/// Cloudflare interstitials occasionally come back with HTTP 200 over plain
/// HTTP. Declining them during a rate-limit recovery keeps the original 429
/// instead of returning a challenge page as content.
fn is_bot_challenge_html(res: &FetchResult) -> bool {
  let is_html = matches!(
    res.mime().as_deref(),
    Some("text/html") | Some("application/xhtml+xml") | None
  );
  if !is_html || res.body.len() > 64 * 1024 {
    return false;
  }
  let lower = res.text().to_ascii_lowercase();
  lower.contains("<title>just a moment...</title>")
    || lower.contains("_cf_chl_opt")
    || lower.contains("cf-browser-verification")
    || lower.contains("/cdn-cgi/challenge-platform/")
}

fn is_recovered(res: &FetchResult) -> bool {
  (200..400).contains(&res.status) && !is_bot_challenge_html(res)
}

impl Fetcher {
  pub fn new(policy: NetworkPolicy, user_agent: Option<&str>) -> Result<Self, String> {
    let client = build_client(policy, user_agent, ProxyMode::Env, true)?;
    let fresh_proxy = build_client(policy, user_agent, ProxyMode::Env, false)?;
    let direct = build_client(policy, user_agent, ProxyMode::Direct, true)?;
    Ok(Self {
      client,
      fresh_proxy,
      direct,
      proxies: Arc::new(Matcher::from_env()),
      policy,
    })
  }

  #[cfg(test)]
  fn with_explicit_proxy(
    policy: NetworkPolicy,
    user_agent: Option<&str>,
    proxy_url: Option<&str>,
  ) -> Result<Self, String> {
    let direct = build_client(policy, user_agent, ProxyMode::Direct, true)?;
    match proxy_url {
      Some(url) => {
        let proxy = reqwest::Proxy::all(url).map_err(|e| e.to_string())?;
        let client = build_client(
          policy,
          user_agent,
          ProxyMode::Explicit(Box::new(proxy.clone())),
          true,
        )?;
        let fresh_proxy = build_client(
          policy,
          user_agent,
          ProxyMode::Explicit(Box::new(proxy)),
          false,
        )?;
        let proxies = Matcher::builder().all(url.to_string()).build();
        Ok(Self {
          client,
          fresh_proxy,
          direct,
          proxies: Arc::new(proxies),
          policy,
        })
      }
      None => Ok(Self {
        client: direct.clone(),
        fresh_proxy: direct.clone(),
        direct,
        proxies: Arc::new(Matcher::builder().build()),
        policy,
      }),
    }
  }

  pub fn policy(&self) -> NetworkPolicy {
    self.policy
  }

  fn uses_proxy(&self, url: &Url) -> bool {
    url
      .as_str()
      .parse::<http::Uri>()
      .ok()
      .and_then(|uri| self.proxies.intercept(&uri))
      .is_some()
  }

  /// Fetch a URL, retrying once when the connection itself failed (a reset,
  /// a DNS hiccup, a dropped handshake). Those are usually gone a moment
  /// later; a refused certificate, a timeout or a guard refusal is not.
  ///
  /// When a proxied request receives HTTP 429, recover within the same timeout
  /// budget: first over a fresh unpooled proxy connection (rotating away from
  /// a rate-limited exit IP), then directly under the same network guard.
  pub async fn fetch(&self, url: &Url, opts: &FetchOptions) -> Result<FetchResult, FetchError> {
    let timeout = opts.timeout.unwrap_or(Duration::from_secs(30));
    let deadline = Instant::now() + timeout;
    let first = match self.fetch_once(&self.client, url, opts, timeout).await {
      Err(FetchError::Network(msg)) if is_transient(&msg) => {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
          return Err(FetchError::Timeout);
        }
        self.fetch_once(&self.client, url, opts, remaining).await
      }
      other => other,
    }?;

    if first.status == 429 && self.uses_proxy(url) {
      if let Some(recovered) = self.recover_proxy_rate_limit(url, opts, deadline).await {
        return Ok(recovered);
      }
    }
    Ok(first)
  }

  async fn recover_proxy_rate_limit(
    &self,
    url: &Url,
    opts: &FetchOptions,
    deadline: Instant,
  ) -> Option<FetchResult> {
    for client in [&self.fresh_proxy, &self.direct] {
      let remaining = deadline.saturating_duration_since(Instant::now());
      if remaining < Duration::from_millis(500) {
        return None;
      }
      if let Ok(res) = self.fetch_once(client, url, opts, remaining).await {
        if is_recovered(&res) {
          return Some(res);
        }
      }
    }
    None
  }

  async fn fetch_once(
    &self,
    client: &Client,
    url: &Url,
    opts: &FetchOptions,
    timeout: Duration,
  ) -> Result<FetchResult, FetchError> {
    guard::check_url(url, self.policy).map_err(|e| FetchError::Blocked(e.0))?;

    let mut req = client.get(url.clone()).timeout(timeout);
    for (k, v) in &opts.headers {
      if let (Ok(name), Ok(value)) = (
        HeaderName::from_bytes(k.as_bytes()),
        HeaderValue::from_str(v),
      ) {
        req = req.header(name, value);
      }
    }

    let resp = req.send().await.map_err(classify)?;
    let status = resp.status().as_u16();
    let final_url = resp.url().clone();
    let headers = resp.headers().clone();
    let content_type = headers
      .get(CONTENT_TYPE)
      .and_then(|v| v.to_str().ok())
      .map(str::to_string);

    if let Some(len) = resp.content_length() {
      if len as usize > MAX_BODY_BYTES {
        return Err(FetchError::TooLarge);
      }
    }

    let mut buf = BytesMut::with_capacity(resp.content_length().unwrap_or(64 * 1024) as usize);
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
      let chunk = chunk.map_err(classify)?;
      if buf.len() + chunk.len() > MAX_BODY_BYTES {
        return Err(FetchError::TooLarge);
      }
      buf.extend_from_slice(&chunk);
    }

    Ok(FetchResult {
      status,
      final_url,
      content_type,
      body: buf.freeze(),
      headers,
    })
  }
}

/// A network failure worth one more try: anything but a certificate the
/// client refuses, which fails the same way every time.
fn is_transient(message: &str) -> bool {
  let lower = message.to_ascii_lowercase();
  !(lower.contains("certificate") || lower.contains("unsupported protocol"))
}

fn classify(e: reqwest::Error) -> FetchError {
  if e.is_timeout() {
    return FetchError::Timeout;
  }
  // The guard's refusals travel inside reqwest errors (redirect policy and
  // DNS resolver); surface them as Blocked instead of a generic failure.
  let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&e);
  while let Some(err) = source {
    if let Some(blocked) = err.downcast_ref::<Blocked>() {
      return FetchError::Blocked(blocked.0.clone());
    }
    source = err.source();
  }
  let mut msg = e.to_string();
  let mut source = std::error::Error::source(&e);
  while let Some(err) = source {
    msg.push_str(": ");
    msg.push_str(&err.to_string());
    source = err.source();
  }
  FetchError::Network(msg)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn charset_header_wins() {
    assert_eq!(
      charset_from_content_type("text/html; charset=ISO-8859-1"),
      Some("ISO-8859-1")
    );
    let body = [b'c', b'a', b'f', 0xe9];
    assert_eq!(
      decode_body(&body, Some("text/html; charset=iso-8859-1")),
      "café"
    );
  }

  #[test]
  fn meta_charset_sniffed() {
    let mut body = b"<html><head><meta charset=\"windows-1252\"></head><body>".to_vec();
    body.push(0x93);
    body.extend_from_slice(b"hi");
    body.push(0x94);
    let text = decode_body(&body, Some("text/html"));
    assert!(text.contains('\u{201c}') && text.contains('\u{201d}'));
  }

  #[test]
  fn utf8_default() {
    assert_eq!(decode_body("héllo".as_bytes(), None), "héllo");
  }

  use std::sync::atomic::{AtomicUsize, Ordering};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  /// Minimal HTTP/1.1 test server that counts TCP connections and requests.
  async fn spawn_http_server<F>(respond: F) -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>)
  where
    F: Fn(usize, &str) -> String + Send + Sync + 'static,
  {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let hits = Arc::new(AtomicUsize::new(0));
    let respond = Arc::new(respond);
    let (conns_c, hits_c) = (conns.clone(), hits.clone());

    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let conn_id = conns_c.fetch_add(1, Ordering::SeqCst) + 1;
        let hits = hits_c.clone();
        let respond = respond.clone();
        tokio::spawn(async move {
          let mut buf = [0u8; 4096];
          loop {
            let n = match stream.read(&mut buf).await {
              Ok(0) | Err(_) => break,
              Ok(n) => n,
            };
            hits.fetch_add(1, Ordering::SeqCst);
            let req = String::from_utf8_lossy(&buf[..n]);
            let resp = respond(conn_id, &req);
            if stream.write_all(resp.as_bytes()).await.is_err() {
              break;
            }
          }
        });
      }
    });

    (format!("http://{addr}"), conns, hits)
  }

  fn http_response(status: &str, content_type: &str, body: &str) -> String {
    format!(
      "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
      body.len()
    )
  }

  #[tokio::test]
  async fn rate_limited_proxy_rotates_to_a_fresh_connection() {
    let (proxy_url, proxy_conns, proxy_hits) = spawn_http_server(|conn_id, _req| {
      if conn_id == 1 {
        http_response("429 Too Many Requests", "text/plain", "rate limited")
      } else {
        http_response("200 OK", "text/html", "<html><body><h1>Fresh IP</h1></body></html>")
      }
    })
    .await;
    let (origin_url, _origin_conns, origin_hits) =
      spawn_http_server(|_, _| http_response("200 OK", "text/html", "direct")).await;

    let fetcher =
      Fetcher::with_explicit_proxy(NetworkPolicy::AllowPrivate, None, Some(&proxy_url)).unwrap();
    let url = Url::parse(&format!("{origin_url}/products/catbot")).unwrap();

    let res = fetcher.fetch(&url, &FetchOptions::default()).await.unwrap();

    assert_eq!(res.status, 200);
    assert!(res.text().contains("Fresh IP"));
    assert_eq!(proxy_conns.load(Ordering::SeqCst), 2);
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 2);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);
  }

  #[tokio::test]
  async fn rate_limited_proxy_falls_back_to_direct_preserving_headers() {
    let (proxy_url, proxy_conns, _proxy_hits) = spawn_http_server(|_, _| {
      http_response("429 Too Many Requests", "text/plain", "rate limited")
    })
    .await;
    let (origin_url, _origin_conns, origin_hits) = spawn_http_server(|_, req| {
      assert!(req.contains("ChatSEO/1.0 (+https://chatseo.app/bot)"), "{req}");
      assert!(req.to_ascii_lowercase().contains("signature: sig1=:abc:"), "{req}");
      http_response(
        "200 OK",
        "text/html; charset=utf-8",
        "<html><body><h1>CatBot K10i</h1></body></html>",
      )
    })
    .await;

    let fetcher =
      Fetcher::with_explicit_proxy(NetworkPolicy::AllowPrivate, None, Some(&proxy_url)).unwrap();
    let url = Url::parse(&format!("{origin_url}/products/catbot")).unwrap();
    let mut headers = HashMap::new();
    headers.insert("User-Agent".into(), "ChatSEO/1.0 (+https://chatseo.app/bot)".into());
    headers.insert("Signature".into(), "sig1=:abc:".into());

    let res = fetcher
      .fetch(
        &url,
        &FetchOptions {
          headers,
          timeout: Some(Duration::from_secs(5)),
        },
      )
      .await
      .unwrap();

    assert_eq!(res.status, 200);
    assert!(res.text().contains("CatBot K10i"));
    assert_eq!(proxy_conns.load(Ordering::SeqCst), 2);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
  }

  #[tokio::test]
  async fn proxy_403_does_not_bypass_proxy() {
    let (proxy_url, proxy_conns, _proxy_hits) =
      spawn_http_server(|_, _| http_response("403 Forbidden", "text/html", "blocked")).await;
    let (origin_url, _origin_conns, origin_hits) =
      spawn_http_server(|_, _| http_response("200 OK", "text/html", "secret")).await;

    let fetcher =
      Fetcher::with_explicit_proxy(NetworkPolicy::AllowPrivate, None, Some(&proxy_url)).unwrap();
    let url = Url::parse(&format!("{origin_url}/page")).unwrap();

    let res = fetcher.fetch(&url, &FetchOptions::default()).await.unwrap();

    assert_eq!(res.status, 403);
    assert_eq!(proxy_conns.load(Ordering::SeqCst), 1);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);
  }

  #[tokio::test]
  async fn direct_bot_challenge_200_keeps_original_429() {
    let (proxy_url, _proxy_conns, _proxy_hits) = spawn_http_server(|_, _| {
      http_response("429 Too Many Requests", "text/plain", "rate limited")
    })
    .await;
    let (origin_url, _origin_conns, origin_hits) = spawn_http_server(|_, _| {
      http_response(
        "200 OK",
        "text/html",
        "<html><head><title>Just a moment...</title></head><body>Checking browser</body></html>",
      )
    })
    .await;

    let fetcher =
      Fetcher::with_explicit_proxy(NetworkPolicy::AllowPrivate, None, Some(&proxy_url)).unwrap();
    let url = Url::parse(&format!("{origin_url}/products/catbot")).unwrap();

    let res = fetcher.fetch(&url, &FetchOptions::default()).await.unwrap();

    assert_eq!(res.status, 429);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
  }

  #[tokio::test]
  async fn unproxied_429_does_not_retry() {
    let (origin_url, _origin_conns, origin_hits) = spawn_http_server(|_, _| {
      http_response("429 Too Many Requests", "text/plain", "rate limited")
    })
    .await;

    let fetcher = Fetcher::with_explicit_proxy(NetworkPolicy::AllowPrivate, None, None).unwrap();
    let url = Url::parse(&format!("{origin_url}/products/catbot")).unwrap();

    let res = fetcher.fetch(&url, &FetchOptions::default()).await.unwrap();

    assert_eq!(res.status, 429);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
  }
}
