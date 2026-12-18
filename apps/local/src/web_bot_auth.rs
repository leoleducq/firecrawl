//! Cloudflare Web Bot Auth (RFC 9421, Ed25519) request signing.
//!
//! Signs each outbound HTTP request (and redirect hop) with `Signature-Agent`,
//! `Signature-Input`, and `Signature` covering `@authority` and
//! `signature-agent`.

use std::time::Duration;

use base64::Engine as _;
use indexmap::IndexMap;
use serde::Deserialize;
use url::Url;
use web_bot_auth::{
  components::{CoveredComponent, DerivedComponent, HTTPField, HTTPFieldParametersSet},
  keyring::{Algorithm, Thumbprintable},
  message_signatures::{MessageSigner, UnsignedMessage},
};

const SIGNATURE_TTL: Duration = Duration::from_secs(60);
const SIGNATURE_TAG: &str = "web-bot-auth";

#[derive(Deserialize)]
struct Ed25519PrivateJwk {
  kty: String,
  crv: String,
  x: String,
  d: String,
}

#[derive(Clone)]
pub struct WebBotAuth {
  agent: String,
  keyid: String,
  private_key: [u8; 32],
}

impl std::fmt::Debug for WebBotAuth {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("WebBotAuth")
      .field("agent", &self.agent)
      .field("keyid", &self.keyid)
      .finish_non_exhaustive()
  }
}

struct SignedHeaders {
  authority: String,
  agent: String,
  signature_input: String,
  signature: String,
}

impl UnsignedMessage for SignedHeaders {
  fn fetch_components_to_cover(&self) -> IndexMap<CoveredComponent, String> {
    IndexMap::from_iter([
      (
        CoveredComponent::Derived(DerivedComponent::Authority { req: false }),
        self.authority.clone(),
      ),
      (
        CoveredComponent::HTTP(HTTPField {
          name: "signature-agent".to_string(),
          parameters: HTTPFieldParametersSet(Vec::new()),
        }),
        self.agent.clone(),
      ),
    ])
  }

  fn register_header_contents(&mut self, signature_input: String, signature_header: String) {
    self.signature_input = format!("sig1={signature_input}");
    self.signature = format!("sig1={signature_header}");
  }
}

pub fn is_signature_header(name: &str) -> bool {
  name.eq_ignore_ascii_case("signature")
    || name.eq_ignore_ascii_case("signature-input")
    || name.eq_ignore_ascii_case("signature-agent")
}

fn authority_for(url: &Url) -> Result<String, String> {
  let host = url
    .host_str()
    .ok_or_else(|| format!("URL has no authority host: {url}"))?
    .to_ascii_lowercase();
  Ok(match url.port() {
    Some(port) => format!("{host}:{port}"),
    None => host,
  })
}

fn random_nonce() -> Result<String, String> {
  let mut bytes = [0u8; 64];
  getrandom::fill(&mut bytes).map_err(|e| format!("could not generate signature nonce: {e}"))?;
  Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

impl WebBotAuth {
  pub fn new(api_url: &str, raw_jwk: &str) -> Result<Self, String> {
    let parsed_api = Url::parse(api_url.trim())
      .map_err(|_| "Web Bot Auth requires a valid http(s) API_URL".to_string())?;
    if !matches!(parsed_api.scheme(), "http" | "https") || parsed_api.host_str().is_none() {
      return Err("Web Bot Auth requires a valid http(s) API_URL".to_string());
    }
    let origin = parsed_api.origin().ascii_serialization();
    let agent = format!("\"{origin}\"");

    // Never include JSON parser errors in diagnostics: they can echo private key material.
    let jwk: Ed25519PrivateJwk =
      serde_json::from_str(raw_jwk).map_err(|_| "Invalid Web Bot Auth signing key".to_string())?;
    if jwk.kty != "OKP" || jwk.crv != "Ed25519" {
      return Err("Invalid Web Bot Auth signing key".to_string());
    }

    let pub_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
      .decode(&jwk.x)
      .map_err(|_| "Invalid Web Bot Auth signing key".to_string())?;
    let priv_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
      .decode(&jwk.d)
      .map_err(|_| "Invalid Web Bot Auth signing key".to_string())?;
    if pub_bytes.len() != 32 || priv_bytes.len() != 32 {
      return Err("Invalid Web Bot Auth signing key".to_string());
    }
    let mut private_key = [0u8; 32];
    private_key.copy_from_slice(&priv_bytes);

    let keyid = Thumbprintable::OKP {
      crv: "Ed25519".to_string(),
      x: jwk.x,
    }
    .b64_thumbprint();

    let auth = Self {
      agent,
      keyid,
      private_key,
    };
    // Verify the key can sign before accepting traffic.
    let _ = auth.headers_for_url(&parsed_api)?;
    Ok(auth)
  }

  /// Reads `WEB_BOT_AUTH_PRIVATE_JWK` and `API_URL` from the process environment.
  ///
  /// Returns `Ok(None)` when unconfigured, or `Err` when a key is present but
  /// unusable so the process never silently sends unsigned requests.
  pub fn from_env() -> Result<Option<Self>, String> {
    let raw_key = match std::env::var("WEB_BOT_AUTH_PRIVATE_JWK") {
      Ok(v) if !v.trim().is_empty() => v,
      _ => return Ok(None),
    };
    let api_url = std::env::var("API_URL")
      .ok()
      .filter(|v| !v.trim().is_empty())
      .ok_or_else(|| "Web Bot Auth requires API_URL".to_string())?;
    Self::new(&api_url, &raw_key).map(Some)
  }

  pub fn headers_for_url(&self, url: &Url) -> Result<[(&'static str, String); 3], String> {
    let authority = authority_for(url)?;
    let signer = MessageSigner {
      keyid: self.keyid.clone(),
      nonce: random_nonce()?,
      tag: SIGNATURE_TAG.to_string(),
    };
    let mut headers = SignedHeaders {
      authority,
      agent: self.agent.clone(),
      signature_input: String::new(),
      signature: String::new(),
    };
    signer
      .generate_signature_headers_content(
        &mut headers,
        SIGNATURE_TTL,
        Algorithm::Ed25519,
        &self.private_key,
      )
      .map_err(|_| "Failed to sign Web Bot Auth request".to_string())?;
    Ok([
      ("signature-agent", headers.agent),
      ("signature-input", headers.signature_input),
      ("signature", headers.signature),
    ])
  }
}

#[cfg(test)]
pub(crate) mod tests {
  use super::*;
  use web_bot_auth::{
    components::HTTPFieldParameters,
    keyring::{JSONWebKeySet, KeyRing},
    message_signatures::{ParsedLabel, SignedMessage},
    WebBotAuthVerifier,
  };

  pub(crate) struct TestSignedRequest {
    pub authority: String,
    pub headers: Vec<(String, String)>,
  }

  impl SignedMessage for TestSignedRequest {
    fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
      match name {
        CoveredComponent::Derived(DerivedComponent::Authority { .. }) => {
          vec![self.authority.clone()]
        }
        CoveredComponent::HTTP(HTTPField { name, parameters }) => {
          assert!(
            parameters.0.is_empty()
              || matches!(parameters.0.as_slice(), [HTTPFieldParameters::Key(_)])
          );
          self
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .collect()
        }
        _ => Vec::new(),
      }
    }
  }

  // RFC 8037 Appendix A.1 Ed25519 test vector (never used in production).
  pub(crate) const TEST_PRIVATE_JWK: &str = r#"{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#;
  pub(crate) const TEST_PUBLIC_JWKS: &str =
    r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#;

  pub(crate) fn test_keyring() -> KeyRing {
    let jwks: JSONWebKeySet = serde_json::from_str(TEST_PUBLIC_JWKS).unwrap();
    let mut ring = KeyRing::default();
    ring.import_jwks(jwks);
    ring
  }

  pub(crate) fn verify_request_headers(url: &Url, headers: &[(String, String)]) -> String {
    let msg = TestSignedRequest {
      authority: authority_for(url).unwrap(),
      headers: headers.to_vec(),
    };
    let verifier = WebBotAuthVerifier::parse(&msg).expect("valid Web Bot Auth headers");
    let ParsedLabel { label, .. } = verifier.get_parsed_label();
    assert_eq!(label.as_str(), "sig1");
    let ring = test_keyring();
    verifier
      .verify(&ring, None)
      .expect("Ed25519 signature must verify");
    headers
      .iter()
      .find(|(k, _)| k.eq_ignore_ascii_case("signature"))
      .map(|(_, v)| v.clone())
      .unwrap()
  }

  #[test]
  fn signs_and_verifies_rfc9421_headers_for_target_authority() {
    let auth = WebBotAuth::new("https://api.chatseo.app", TEST_PRIVATE_JWK).unwrap();
    let url = Url::parse("https://www.example.com/pricing?plan=pro").unwrap();
    let headers: Vec<(String, String)> = auth
      .headers_for_url(&url)
      .unwrap()
      .into_iter()
      .map(|(k, v)| (k.to_string(), v))
      .collect();

    assert_eq!(
      headers
        .iter()
        .find(|(k, _)| k == "signature-agent")
        .map(|(_, v)| v.as_str()),
      Some("\"https://api.chatseo.app\"")
    );
    verify_request_headers(&url, &headers);

    // Verification must fail if replayed against a different authority.
    let other_url = Url::parse("https://other.example.com/pricing").unwrap();
    let replayed = TestSignedRequest {
      authority: authority_for(&other_url).unwrap(),
      headers,
    };
    let verifier = WebBotAuthVerifier::parse(&replayed).unwrap();
    assert!(verifier.verify(&test_keyring(), None).is_err());
  }

  #[test]
  fn rejects_invalid_key_without_echoing_secret_material() {
    let err = WebBotAuth::new("https://api.chatseo.app", "not-a-valid-secret-jwk").unwrap_err();
    assert_eq!(err, "Invalid Web Bot Auth signing key");
    assert!(!err.contains("not-a-valid-secret-jwk"));
  }
}
