//! HTTP Message Signatures (RFC 9421) with Ed25519, so sites can verify
//! that a request really comes from this crawler, following the IETF Web
//! Bot Auth working-group draft (draft-ietf-webbotauth-httpsig-protocol-01).
//!
//! Every signed request carries `Signature-Input` and `Signature`, covering
//! `@method`, `@authority` and `@path` by default, with `created`, `expires`
//! (5 minutes later by default, never more than 24 hours), `keyid` (the
//! key's JWK SHA-256 thumbprint, RFC 8037 §A.3) and `alg="ed25519"`.
//!
//! With a Signature-Agent ([`HttpSigner::with_signature_agent`]) the request
//! is a Web Bot Auth request (draft §5.2):
//!
//! - `Signature-Agent` is sent in the required Dictionary form,
//!   `sig1="https://..."` (not the legacy bare string), and the member is
//!   covered as `"signature-agent";key="sig1"`;
//! - `tag="web-bot-auth"` is always set, and any other tag is refused;
//! - the agent URL must be `https`.
//!
//! [`check_web_bot_auth`] applies the draft's rules to a `Signature-Input`
//! value, the way a verifier would.
//!
//! Generate a key with `openssl genpkey -algorithm ed25519 -out bot.pem` and
//! publish [`HttpSigner::public_jwk`] in the key directory the agent URL
//! points to.
//!
//! Tested against the Ed25519 example of RFC 9421 §B.2.6 and the thumbprint
//! example of RFC 8037 §A.3.

use std::fmt;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use sha2::{Digest, Sha256};
use url::Url;

/// The `tag` value Web Bot Auth requires.
pub const WEB_BOT_AUTH_TAG: &str = "web-bot-auth";
/// Default signature lifetime: short, to keep the replay window small.
pub const DEFAULT_VALIDITY_SECS: u64 = 300;
/// Longest lifetime accepted; the draft recommends `expires` be no more
/// than 24 hours after `created`.
pub const MAX_VALIDITY_SECS: u64 = 24 * 3600;

/// DER prefix of a PKCS#8 v1 Ed25519 private key (RFC 8410), before the
/// 32-byte seed.
const PKCS8_ED25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignError(pub String);

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SignError {}

fn err<T>(msg: impl Into<String>) -> Result<T, SignError> {
    Err(SignError(msg.into()))
}

/// Read an unencrypted PKCS#8 PEM Ed25519 private key (`openssl genpkey
/// -algorithm ed25519` output).
pub fn signing_key_from_pem(pem: &str) -> Result<SigningKey, SignError> {
    let b64: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    let der = STANDARD
        .decode(b64)
        .map_err(|e| SignError(format!("key is not valid PEM base64: {e}")))?;
    if der.len() != 48 || der[..16] != PKCS8_ED25519_PREFIX {
        return err("not an unencrypted PKCS#8 Ed25519 private key");
    }
    let seed: [u8; 32] = der[16..].try_into().expect("length checked");
    Ok(SigningKey::from_bytes(&seed))
}

/// RFC 7638 JWK thumbprint of an Ed25519 public key (base64url SHA-256).
pub fn jwk_thumbprint(key: &VerifyingKey) -> String {
    let x = URL_SAFE_NO_PAD.encode(key.as_bytes());
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// A serialized component identifier for a plain name: `"@method"`.
fn ident(name: &str) -> String {
    format!("\"{name}\"")
}

/// Signature parameters, serialised in this order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigParams {
    pub created: u64,
    pub expires: Option<u64>,
    pub keyid: String,
    pub alg: Option<String>,
    pub tag: Option<String>,
}

/// The `("c1" "c2";key="x");created=..;...` value shared by
/// `Signature-Input` and the signature base's last line. `components` are
/// serialized component identifiers.
pub fn signature_params(components: &[String], p: &SigParams) -> String {
    let mut s = format!("({})", components.join(" "));
    s.push_str(&format!(";created={}", p.created));
    if let Some(e) = p.expires {
        s.push_str(&format!(";expires={e}"));
    }
    s.push_str(&format!(";keyid=\"{}\"", p.keyid));
    if let Some(a) = &p.alg {
        s.push_str(&format!(";alg=\"{a}\""));
    }
    if let Some(t) = &p.tag {
        s.push_str(&format!(";tag=\"{t}\""));
    }
    s
}

/// Split a serialized component identifier into its name and its `key`
/// parameter (RFC 9421 §2.1.2), e.g. `"signature-agent";key="sig1"`.
fn parse_ident(id: &str) -> Result<(&str, Option<&str>), SignError> {
    let rest = id
        .strip_prefix('"')
        .ok_or_else(|| SignError(format!("bad component identifier {id}")))?;
    let close = rest
        .find('"')
        .ok_or_else(|| SignError(format!("bad component identifier {id}")))?;
    let (name, params) = (&rest[..close], &rest[close + 1..]);
    if params.is_empty() {
        return Ok((name, None));
    }
    let key = params
        .strip_prefix(";key=\"")
        .and_then(|k| k.strip_suffix('"'))
        .ok_or_else(|| SignError(format!("unsupported component parameters in {id}")))?;
    Ok((name, Some(key)))
}

/// The serialized value of member `key` of a Dictionary structured field
/// (RFC 8941 §3.2), with its parameters if any. Handles quoted strings
/// containing commas, semicolons and escapes.
pub fn dictionary_member(field: &str, key: &str) -> Option<String> {
    let b = field.as_bytes();
    let mut i = 0;
    let skip_ws = |i: &mut usize| {
        while *i < b.len() && (b[*i] == b' ' || b[*i] == b'\t') {
            *i += 1;
        }
    };
    // Index just past the end of an Item (bare value plus parameters).
    let item_end = |mut j: usize| -> Option<usize> {
        let mut quoted = false;
        while j < b.len() {
            match b[j] {
                b'\\' if quoted => j += 1,
                b'"' => quoted = !quoted,
                b',' if !quoted => return Some(j),
                _ => {}
            }
            j += 1;
        }
        (!quoted).then_some(j)
    };
    loop {
        skip_ws(&mut i);
        let start = i;
        while i < b.len()
            && (b[i].is_ascii_lowercase() || b[i].is_ascii_digit() || b"_-.*".contains(&b[i]))
        {
            i += 1;
        }
        if i == start {
            return None;
        }
        let k = &field[start..i];
        let value = if b.get(i) == Some(&b'=') {
            let v_start = i + 1;
            i = item_end(v_start)?;
            field[v_start..i].trim_end().to_owned()
        } else {
            // Bare key: Boolean true, possibly with parameters.
            let p_start = i;
            i = item_end(p_start)?;
            format!("?1{}", field[p_start..i].trim_end())
        };
        if k == key {
            return Some(value);
        }
        skip_ws(&mut i);
        match b.get(i) {
            None => return None,
            Some(b',') => i += 1,
            Some(_) => return None,
        }
    }
}

/// The value of one covered component of a request.
fn component_value(
    id: &str,
    method: &str,
    url: &Url,
    headers: &[(String, String)],
) -> Result<String, SignError> {
    let (name, key) = parse_ident(id)?;
    if key.is_some() && name.starts_with('@') {
        return err(format!("`key` is not valid on derived component {name}"));
    }
    Ok(match name {
        "@method" => method.to_ascii_uppercase(),
        "@authority" => {
            let host = url
                .host_str()
                .ok_or_else(|| SignError("URL has no host".into()))?;
            match url.port() {
                Some(p) => format!("{}:{p}", host.to_ascii_lowercase()),
                None => host.to_ascii_lowercase(),
            }
        }
        "@scheme" => url.scheme().to_owned(),
        "@path" => {
            let p = url.path();
            if p.is_empty() {
                "/".into()
            } else {
                p.to_owned()
            }
        }
        "@query" => format!("?{}", url.query().unwrap_or("")),
        "@request-target" => match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_owned(),
        },
        "@target-uri" => {
            let mut u = url.clone();
            u.set_fragment(None);
            u.to_string()
        }
        derived if derived.starts_with('@') => {
            return err(format!("unsupported component {derived}"))
        }
        field => {
            // RFC 9421 §2.1: trim each value, join repeated fields with ", ".
            let values: Vec<&str> = headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(field))
                .map(|(_, v)| v.trim())
                .collect();
            if values.is_empty() {
                return err(format!("covered header `{field}` is not in the request"));
            }
            let joined = values.join(", ");
            match key {
                None => joined,
                Some(k) => dictionary_member(&joined, k)
                    .ok_or_else(|| SignError(format!("`{field}` has no member `{k}`")))?,
            }
        }
    })
}

/// RFC 9421 §2.5 signature base for a request. `components` are
/// serialized component identifiers.
pub fn signature_base(
    components: &[String],
    params: &str,
    method: &str,
    url: &Url,
    headers: &[(String, String)],
) -> Result<String, SignError> {
    let mut base = String::new();
    for c in components {
        base.push_str(c);
        base.push_str(": ");
        base.push_str(&component_value(c, method, url, headers)?);
        base.push('\n');
    }
    base.push_str("\"@signature-params\": ");
    base.push_str(params);
    Ok(base)
}

/// Signs outgoing requests.
#[derive(Clone)]
pub struct HttpSigner {
    key: SigningKey,
    keyid: String,
    label: String,
    /// Serialized identifiers, not counting the Signature-Agent member.
    components: Vec<String>,
    tag: Option<String>,
    validity_secs: u64,
    signature_agent: Option<String>,
}

impl fmt::Debug for HttpSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSigner")
            .field("keyid", &self.keyid)
            .field("label", &self.label)
            .field("components", &self.covered())
            .field("signature_agent", &self.signature_agent)
            .finish_non_exhaustive()
    }
}

impl HttpSigner {
    /// A signer with the defaults described in the module docs.
    pub fn new(key: SigningKey) -> HttpSigner {
        let keyid = jwk_thumbprint(&key.verifying_key());
        HttpSigner {
            key,
            keyid,
            label: "sig1".into(),
            components: ["@method", "@authority", "@path"].map(ident).to_vec(),
            tag: None,
            validity_secs: DEFAULT_VALIDITY_SECS,
            signature_agent: None,
        }
    }

    pub fn from_pem(pem: &str) -> Result<HttpSigner, SignError> {
        signing_key_from_pem(pem).map(HttpSigner::new)
    }

    /// Make requests Web Bot Auth requests: send `Signature-Agent:
    /// <label>="<url>"` (the key directory, which must be https), cover
    /// that member, tag `web-bot-auth`, and make sure `@authority` is
    /// covered.
    pub fn with_signature_agent(mut self, url: &str) -> Result<Self, SignError> {
        let parsed =
            Url::parse(url).map_err(|e| SignError(format!("Signature-Agent {url:?}: {e}")))?;
        if parsed.scheme() != "https" {
            return err(format!("Signature-Agent must be an https URL, got {url:?}"));
        }
        if url.contains(['"', '\\']) || !url.is_ascii() {
            return err(format!(
                "Signature-Agent {url:?} cannot be sent as a structured string"
            ));
        }
        if !self
            .components
            .iter()
            .any(|c| c == "\"@authority\"" || c == "\"@target-uri\"")
        {
            self.components.push(ident("@authority"));
        }
        self.signature_agent = Some(url.to_owned());
        self.tag = Some(WEB_BOT_AUTH_TAG.into());
        Ok(self)
    }

    /// Set a `tag` parameter. With a Signature-Agent only `web-bot-auth` is
    /// allowed.
    pub fn with_tag(mut self, tag: &str) -> Result<Self, SignError> {
        if self.signature_agent.is_some() && tag != WEB_BOT_AUTH_TAG {
            return err(format!(
                "Web Bot Auth requires tag=\"{WEB_BOT_AUTH_TAG}\", not {tag:?}"
            ));
        }
        self.tag = Some(tag.to_owned());
        Ok(self)
    }

    /// Signature lifetime: `expires = created + secs`, 1 s to 24 h.
    pub fn with_validity(mut self, secs: u64) -> Result<Self, SignError> {
        if !(1..=MAX_VALIDITY_SECS).contains(&secs) {
            return err(format!(
                "signature validity must be 1..={MAX_VALIDITY_SECS} seconds, got {secs}"
            ));
        }
        self.validity_secs = secs;
        Ok(self)
    }

    pub fn with_label(mut self, label: &str) -> Self {
        self.label = label.to_owned();
        self
    }

    pub fn with_keyid(mut self, keyid: impl Into<String>) -> Self {
        self.keyid = keyid.into();
        self
    }

    /// Cover these plain components (names, not serialized identifiers).
    pub fn with_components(mut self, components: &[&str]) -> Self {
        self.components = components.iter().map(|c| ident(c)).collect();
        self
    }

    pub fn keyid(&self) -> &str {
        &self.keyid
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// Everything covered, including the Signature-Agent member.
    fn covered(&self) -> Vec<String> {
        let mut c = self.components.clone();
        if self.signature_agent.is_some() {
            c.push(format!("\"signature-agent\";key=\"{}\"", self.label));
        }
        c
    }

    /// Our public key as a JWK, for publishing in a key directory.
    pub fn public_jwk(&self) -> String {
        format!(
            r#"{{"kty":"OKP","crv":"Ed25519","kid":"{}","x":"{}"}}"#,
            self.keyid,
            URL_SAFE_NO_PAD.encode(self.key.verifying_key().as_bytes())
        )
    }

    /// Headers to add to a request (`Signature-Agent` if configured, then
    /// `Signature-Input` and `Signature`). `headers` are the request's other
    /// headers, lower-case names; `now` is Unix seconds.
    pub fn sign(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        now: u64,
    ) -> Result<Vec<(String, String)>, SignError> {
        let mut all = headers.to_vec();
        let mut out = Vec::new();
        if let Some(agent) = &self.signature_agent {
            if self.tag.as_deref() != Some(WEB_BOT_AUTH_TAG) {
                return err("Web Bot Auth requires tag=\"web-bot-auth\"");
            }
            let v = format!("{}=\"{agent}\"", self.label);
            all.push(("signature-agent".into(), v.clone()));
            out.push(("signature-agent".into(), v));
        }
        let params = SigParams {
            created: now,
            expires: Some(now + self.validity_secs),
            keyid: self.keyid.clone(),
            alg: Some("ed25519".into()),
            tag: self.tag.clone(),
        };
        let (input, sig) = self.sign_with(&params, method, url, &all)?;
        out.push(("signature-input".into(), input));
        out.push(("signature".into(), sig));
        Ok(out)
    }

    /// Sign with explicit parameters. Returns (`Signature-Input`, `Signature`).
    pub fn sign_with(
        &self,
        params: &SigParams,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
    ) -> Result<(String, String), SignError> {
        let covered = self.covered();
        let p = signature_params(&covered, params);
        let base = signature_base(&covered, &p, method, url, headers)?;
        let sig = self.key.sign(base.as_bytes());
        Ok((
            format!("{}={p}", self.label),
            format!("{}=:{}:", self.label, STANDARD.encode(sig.to_bytes())),
        ))
    }
}

/// A parsed single-member `Signature-Input` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInput<'a> {
    pub label: &'a str,
    /// Serialized component identifiers.
    pub components: Vec<&'a str>,
    /// Everything after the label's `=`: the `@signature-params` value.
    pub params: &'a str,
}

impl<'a> SignatureInput<'a> {
    pub fn parse(value: &'a str) -> Result<SignatureInput<'a>, SignError> {
        let (label, params) = value
            .trim()
            .split_once('=')
            .ok_or_else(|| SignError("bad Signature-Input".into()))?;
        let inner = params
            .strip_prefix('(')
            .and_then(|p| p.find(')').map(|close| &p[..close]))
            .ok_or_else(|| SignError("bad component list".into()))?;
        Ok(SignatureInput {
            label,
            components: inner.split_whitespace().collect(),
            params,
        })
    }

    /// A signature parameter's raw value (quotes removed for strings).
    pub fn param(&self, name: &str) -> Option<&'a str> {
        let after = &self.params[self.params.find(')')? + 1..];
        after.split(';').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            (k.trim() == name).then(|| v.trim().trim_matches('"'))
        })
    }
}

/// Check a `Signature-Input` against draft-ietf-webbotauth-httpsig-protocol
/// §5.2 at time `now`: `@authority` or `@target-uri` covered, the
/// Signature-Agent member for this label covered, `created` and `expires`
/// present with `expires` no more than 24 h after `created` and not yet
/// passed, `keyid` present, `tag="web-bot-auth"`.
pub fn check_web_bot_auth(signature_input: &str, now: u64) -> Result<(), SignError> {
    let si = SignatureInput::parse(signature_input)?;
    if !si
        .components
        .iter()
        .any(|c| *c == "\"@authority\"" || *c == "\"@target-uri\"")
    {
        return err("neither @authority nor @target-uri is covered");
    }
    let agent = format!("\"signature-agent\";key=\"{}\"", si.label);
    if !si.components.contains(&agent.as_str()) {
        return err(format!("Signature-Agent member is not covered as {agent}"));
    }
    let num = |n: &str| -> Result<u64, SignError> {
        si.param(n)
            .ok_or_else(|| SignError(format!("missing {n}")))?
            .parse()
            .map_err(|_| SignError(format!("bad {n}")))
    };
    let (created, expires) = (num("created")?, num("expires")?);
    if expires <= created || expires - created > MAX_VALIDITY_SECS {
        return err(format!(
            "expires is {}s after created; must be within 24 h",
            expires as i64 - created as i64
        ));
    }
    if now > expires {
        return err("signature has expired");
    }
    if si.param("keyid").is_none_or(str::is_empty) {
        return err("missing keyid");
    }
    if si.param("tag") != Some(WEB_BOT_AUTH_TAG) {
        return err("tag is not web-bot-auth");
    }
    Ok(())
}

/// Verify a signed request (what a site would do). Supports the single
/// label this module emits. `headers` must include `signature-input` and
/// `signature`.
pub fn verify_request(
    key: &VerifyingKey,
    method: &str,
    url: &Url,
    headers: &[(String, String)],
) -> Result<(), SignError> {
    let find = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_owned())
            .ok_or_else(|| SignError(format!("missing {name}")))
    };
    let input = find("signature-input")?;
    let signature = find("signature")?;
    let si = SignatureInput::parse(&input)?;
    let components: Vec<String> = si.components.iter().map(|c| c.to_string()).collect();
    let sig_b64 = signature
        .strip_prefix(si.label)
        .and_then(|s| s.strip_prefix("=:"))
        .and_then(|s| s.strip_suffix(':'))
        .ok_or_else(|| SignError("Signature label does not match Signature-Input".into()))?;
    let bytes: [u8; 64] = STANDARD
        .decode(sig_b64)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| SignError("signature is not 64 bytes of base64".into()))?;
    let base = signature_base(&components, si.params, method, url, headers)?;
    key.verify(base.as_bytes(), &Signature::from_bytes(&bytes))
        .map_err(|_| SignError("signature does not verify".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9421 §B.1.4 test-key-ed25519.
    const RFC9421_KEY: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF
-----END PRIVATE KEY-----";

    const AGENT: &str = "https://signer.example.com";

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn wba_signer() -> HttpSigner {
        HttpSigner::from_pem(RFC9421_KEY)
            .unwrap()
            .with_signature_agent(AGENT)
            .unwrap()
    }

    #[test]
    fn rfc9421_b26_ed25519_example() {
        let signer = HttpSigner::from_pem(RFC9421_KEY)
            .unwrap()
            .with_components(&[
                "date",
                "@method",
                "@path",
                "@authority",
                "content-type",
                "content-length",
            ])
            .with_label("sig-b26");
        // RFC 9421 §B.1.4 public key, as JWK "x".
        assert_eq!(
            URL_SAFE_NO_PAD.encode(signer.verifying_key().as_bytes()),
            "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"
        );
        let url = Url::parse("https://example.com/foo?param=Value&Pet=dog").unwrap();
        let headers = h(&[
            ("host", "example.com"),
            ("date", "Tue, 20 Apr 2021 02:07:55 GMT"),
            ("content-type", "application/json"),
            ("content-digest", "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:"),
            ("content-length", "18"),
        ]);
        let params = SigParams {
            created: 1618884473,
            expires: None,
            keyid: "test-key-ed25519".into(),
            alg: None,
            tag: None,
        };
        let covered = signer.covered();
        let p = signature_params(&covered, &params);
        assert_eq!(
            signature_base(&covered, &p, "POST", &url, &headers).unwrap(),
            "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n\"@method\": POST\n\"@path\": /foo\n\
             \"@authority\": example.com\n\"content-type\": application/json\n\
             \"content-length\": 18\n\"@signature-params\": (\"date\" \"@method\" \"@path\" \
             \"@authority\" \"content-type\" \"content-length\");created=1618884473\
             ;keyid=\"test-key-ed25519\""
        );
        let (input, sig) = signer.sign_with(&params, "POST", &url, &headers).unwrap();
        assert_eq!(
            input,
            "sig-b26=(\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \
             \"content-length\");created=1618884473;keyid=\"test-key-ed25519\""
        );
        assert_eq!(
            sig,
            "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:"
        );
    }

    #[test]
    fn rfc8037_a3_jwk_thumbprint() {
        // RFC 8037 §A.1 private key seed.
        let seed: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        let key = SigningKey::from_bytes(&seed);
        assert_eq!(
            URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes()),
            "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        );
        assert_eq!(
            jwk_thumbprint(&key.verifying_key()),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
        assert_eq!(
            HttpSigner::new(key).keyid(),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
    }

    // ---- Web Bot Auth (draft-ietf-webbotauth-httpsig-protocol-01 §5.2) ----

    #[test]
    fn web_bot_auth_request_meets_section_5_2() {
        let signer = wba_signer();
        let url = Url::parse("https://origin.example.com/path/to/resource").unwrap();
        let mut headers = h(&[("user-agent", "drum-frontier/0.1")]);
        let added = signer.sign("GET", &url, &headers, 1_700_000_000).unwrap();
        let names: Vec<&str> = added.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, ["signature-agent", "signature-input", "signature"]);

        // §5.2.1: Dictionary form keyed by the signature label.
        assert_eq!(added[0].1, "sig1=\"https://signer.example.com\"");
        // §5.2: @authority covered, the agent member covered by key,
        // created/expires/keyid present, tag web-bot-auth.
        assert_eq!(
            added[1].1,
            format!(
                "sig1=(\"@method\" \"@authority\" \"@path\" \"signature-agent\";key=\"sig1\")\
                 ;created=1700000000;expires=1700000300;keyid=\"{}\";alg=\"ed25519\";tag=\"web-bot-auth\"",
                signer.keyid()
            )
        );
        check_web_bot_auth(&added[1].1, 1_700_000_100).unwrap();

        // The base line for the member carries its serialized value.
        let covered = signer.covered();
        let si = SignatureInput::parse(&added[1].1).unwrap();
        let mut all = headers.clone();
        all.push(added[0].clone());
        let base = signature_base(&covered, si.params, "GET", &url, &all).unwrap();
        assert!(
            base.contains("\n\"signature-agent\";key=\"sig1\": \"https://signer.example.com\"\n")
        );

        headers.extend(added);
        verify_request(&signer.verifying_key(), "GET", &url, &headers).unwrap();
    }

    #[test]
    fn draft_example_shape_with_authority_only() {
        // The §5.2.5 example: label "sig", ("@authority" "signature-agent";key="sig").
        let signer = HttpSigner::from_pem(RFC9421_KEY)
            .unwrap()
            .with_components(&["@authority"])
            .with_label("sig")
            .with_signature_agent(AGENT)
            .unwrap()
            .with_validity(11_111)
            .unwrap();
        let url = Url::parse("https://origin.example.com/path/to/resource").unwrap();
        let added = signer.sign("GET", &url, &[], 1_700_000_000).unwrap();
        assert_eq!(added[0].1, "sig=\"https://signer.example.com\"");
        assert!(added[1].1.starts_with(
            "sig=(\"@authority\" \"signature-agent\";key=\"sig\");created=1700000000;expires=1700011111;keyid=\""
        ));
        assert!(added[1].1.ends_with(";tag=\"web-bot-auth\""));
        check_web_bot_auth(&added[1].1, 1_700_000_000).unwrap();
    }

    #[test]
    fn signature_agent_adds_authority_if_missing() {
        let signer = HttpSigner::from_pem(RFC9421_KEY)
            .unwrap()
            .with_components(&["@method", "@path"])
            .with_signature_agent(AGENT)
            .unwrap();
        let url = Url::parse("https://a.example/x").unwrap();
        let input = &signer.sign("GET", &url, &[], 1).unwrap()[1].1;
        assert!(input.contains("\"@authority\""), "{input}");
        check_web_bot_auth(input, 1).unwrap();
    }

    #[test]
    fn expires_window_is_bounded_to_24_hours() {
        let s = HttpSigner::from_pem(RFC9421_KEY).unwrap();
        assert_eq!(s.validity_secs, DEFAULT_VALIDITY_SECS);
        assert!(s.clone().with_validity(MAX_VALIDITY_SECS).is_ok());
        assert!(s.clone().with_validity(MAX_VALIDITY_SECS + 1).is_err());
        assert!(s.clone().with_validity(0).is_err());
        // Every signature carries expires, even without an agent.
        let url = Url::parse("https://a.example/").unwrap();
        let input = &s.sign("GET", &url, &[], 10).unwrap()[0].1;
        assert!(input.contains(";expires=310;"), "{input}");
    }

    #[test]
    fn signature_agent_must_be_https_and_tag_must_be_web_bot_auth() {
        let s = || HttpSigner::from_pem(RFC9421_KEY).unwrap();
        assert!(s()
            .with_signature_agent("http://signer.example.com")
            .is_err());
        assert!(s().with_signature_agent("not a url").is_err());
        assert!(wba_signer().with_tag("my-bot").is_err());
        assert!(wba_signer().with_tag(WEB_BOT_AUTH_TAG).is_ok());
        // A tag set first is replaced by web-bot-auth when an agent is added.
        let s2 = s()
            .with_tag("other")
            .unwrap()
            .with_signature_agent(AGENT)
            .unwrap();
        assert_eq!(s2.tag.as_deref(), Some(WEB_BOT_AUTH_TAG));
    }

    #[test]
    fn checker_rejects_non_conforming_inputs() {
        let ok = "sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");created=100;expires=400;keyid=\"k\";tag=\"web-bot-auth\"";
        check_web_bot_auth(ok, 200).unwrap();
        let bad = |s: &str, now: u64| check_web_bot_auth(s, now).unwrap_err().0;
        assert!(bad(&ok.replace("expires=400", "expires=86501"), 200).contains("24 h"));
        assert!(bad(&ok.replace(";expires=400", ""), 200).contains("missing expires"));
        assert!(bad(ok, 401).contains("expired"));
        assert!(bad(&ok.replace("web-bot-auth", "other"), 200).contains("tag"));
        assert!(bad(&ok.replace("\"@authority\" ", ""), 200).contains("@authority"));
        // Legacy whole-field coverage is not the member coverage the draft requires.
        assert!(bad(&ok.replace(";key=\"sig1\"", ""), 200).contains("member"));
    }

    #[test]
    fn tampering_is_detected() {
        let signer = wba_signer();
        let url = Url::parse("https://Shop.Example.com:8443/items?id=3").unwrap();
        let mut headers = h(&[("user-agent", "drum-frontier/0.1")]);
        headers.extend(signer.sign("GET", &url, &headers, 1_800_000_000).unwrap());
        let key = signer.verifying_key();
        verify_request(&key, "GET", &url, &headers).unwrap();

        let other = Url::parse("https://shop.example.com:8443/admin").unwrap();
        assert!(verify_request(&key, "GET", &other, &headers).is_err());
        assert!(verify_request(&key, "POST", &url, &headers).is_err());
        let moved = Url::parse("https://evil.example/items?id=3").unwrap();
        assert!(verify_request(&key, "GET", &moved, &headers).is_err());
        let mut swapped = headers.clone();
        swapped[1].1 = "sig1=\"https://impostor.example\"".into();
        assert!(verify_request(&key, "GET", &url, &swapped).is_err());
        // Adding other members does not disturb ours.
        let mut extra = headers.clone();
        extra[1].1 = format!("other=\"https://x.example\", {}", headers[1].1);
        verify_request(&key, "GET", &url, &extra).unwrap();
        // The legacy bare-string form does not satisfy a member component.
        let mut legacy = headers.clone();
        legacy[1].1 = "\"https://signer.example.com\"".into();
        assert!(verify_request(&key, "GET", &url, &legacy).is_err());
        // The query is not covered by default: changing it still verifies.
        let q = Url::parse("https://shop.example.com:8443/items?id=4").unwrap();
        verify_request(&key, "GET", &q, &headers).unwrap();
    }

    #[test]
    fn dictionary_members() {
        let f = "a=\"x, y; z\", sig1=\"https://a.example/k\";p=1,b=?0 , flag;q=2, tok=abc";
        assert_eq!(dictionary_member(f, "a").as_deref(), Some("\"x, y; z\""));
        assert_eq!(
            dictionary_member(f, "sig1").as_deref(),
            Some("\"https://a.example/k\";p=1")
        );
        assert_eq!(dictionary_member(f, "b").as_deref(), Some("?0"));
        assert_eq!(dictionary_member(f, "flag").as_deref(), Some("?1;q=2"));
        assert_eq!(dictionary_member(f, "tok").as_deref(), Some("abc"));
        assert_eq!(dictionary_member(f, "missing"), None);
        assert_eq!(dictionary_member("\"bare string\"", "sig1"), None);
        assert_eq!(dictionary_member("a=\"unterminated", "a"), None);
        let esc = "k=\"say \\\"hi\\\", ok\"";
        assert_eq!(
            dictionary_member(esc, "k").as_deref(),
            Some("\"say \\\"hi\\\", ok\"")
        );
    }

    #[test]
    fn authority_drops_default_ports_and_lowercases() {
        let v = |u: &str| {
            component_value("\"@authority\"", "GET", &Url::parse(u).unwrap(), &[]).unwrap()
        };
        assert_eq!(v("https://EXAMPLE.com:443/"), "example.com");
        assert_eq!(v("http://example.com:8080/"), "example.com:8080");
    }

    #[test]
    fn missing_covered_header_is_an_error() {
        let signer = HttpSigner::from_pem(RFC9421_KEY)
            .unwrap()
            .with_components(&["@method", "date"]);
        let url = Url::parse("https://example.com/").unwrap();
        assert!(signer.sign("GET", &url, &[], 1).is_err());
    }

    #[test]
    fn rejects_non_ed25519_or_garbage_pem() {
        assert!(signing_key_from_pem(
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"
        )
        .is_err());
        assert!(signing_key_from_pem("not pem at all !!!").is_err());
    }
}
