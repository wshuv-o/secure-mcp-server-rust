//! Access-token verification for an OAuth 2.1 resource server (RFC 9068 JWT access tokens).
//!
//! The rules are deliberately narrower than a general JWT library:
//! - only `EdDSA` and `RS256`, chosen per issuer; `none` and HMAC algorithms do not exist here
//! - the key is picked by `kid` from that issuer's JWKS, and the key's own algorithm must match the
//!   header, so an RSA public key can never be used as an HMAC secret (algorithm confusion)
//! - headers that let the token choose its own key (`jwk`, `jku`, `x5u`, `x5c`) or demand
//!   unknown processing (`crit`) are refused outright
//! - `typ` must be `at+jwt`, so an ID token can't be replayed as an access token
//! - `aud` must contain this server's URL exactly: a token minted for another server is refused
//!   (no token passthrough / confused deputy)
//! - `exp` and `iat` are required, and a token may not live longer than the issuer's maximum

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsa::signature::Verifier as _;
use serde_json::{Map, Value};
use std::collections::HashMap;

const MAX_TOKEN_BYTES: usize = 8 * 1024;
const MIN_RSA_BITS: usize = 2048;
const FORBIDDEN_HEADERS: [&str; 5] = ["jwk", "jku", "x5u", "x5c", "crit"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    EdDSA,
    RS256,
}

impl Alg {
    pub fn parse(s: &str) -> Option<Alg> {
        match s {
            "EdDSA" => Some(Alg::EdDSA),
            "RS256" => Some(Alg::RS256),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    Malformed,
    ForbiddenHeader,
    BadType,
    AlgNotAllowed,
    UnknownIssuer,
    UnknownKey,
    BadSignature,
    Expired,
    NotYetValid,
    IssuedInFuture,
    LifetimeTooLong,
    WrongAudience,
    MissingClaim(&'static str),
}

impl TokenError {
    /// Stable machine-readable code; the Python layer and the audit log use it.
    pub fn code(&self) -> &'static str {
        match self {
            TokenError::Malformed => "malformed",
            TokenError::ForbiddenHeader => "forbidden_header",
            TokenError::BadType => "bad_type",
            TokenError::AlgNotAllowed => "alg_not_allowed",
            TokenError::UnknownIssuer => "unknown_issuer",
            TokenError::UnknownKey => "unknown_key",
            TokenError::BadSignature => "bad_signature",
            TokenError::Expired => "expired",
            TokenError::NotYetValid => "not_yet_valid",
            TokenError::IssuedInFuture => "issued_in_future",
            TokenError::LifetimeTooLong => "lifetime_too_long",
            TokenError::WrongAudience => "wrong_audience",
            TokenError::MissingClaim(_) => "missing_claim",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError(pub String);

enum PublicKey {
    Ed25519(ed25519_dalek::VerifyingKey),
    Rsa(rsa::pkcs1v15::VerifyingKey<sha2::Sha256>),
}

struct Jwk {
    alg: Alg,
    key: PublicKey,
}

pub struct Issuer {
    algorithms: Vec<Alg>,
    leeway: i64,
    max_lifetime: i64,
    keys: HashMap<String, Jwk>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub exp: i64,
    pub iat: i64,
    pub jti: Option<String>,
}

pub struct Verifier {
    audience: String,
    issuers: HashMap<String, Issuer>,
}

fn b64(part: &str) -> Result<Vec<u8>, TokenError> {
    URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| TokenError::Malformed)
}

fn json_object(bytes: &[u8]) -> Result<Map<String, Value>, TokenError> {
    match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(TokenError::Malformed),
    }
}

/// Parse a JWKS document. Keys of other types are skipped (an IdP may publish encryption keys);
/// malformed keys of a supported type, weak RSA keys and duplicate `kid`s are errors.
fn parse_jwks(jwks_json: &str) -> Result<HashMap<String, Jwk>, KeyError> {
    let doc: Value =
        serde_json::from_str(jwks_json).map_err(|e| KeyError(format!("JWKS is not JSON: {e}")))?;
    let keys = doc
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| KeyError("JWKS has no `keys` array".into()))?;
    let mut out = HashMap::new();
    for k in keys {
        let s = |name: &str| k.get(name).and_then(Value::as_str);
        if let Some(u) = s("use")
            && u != "sig"
        {
            continue;
        }
        let kid = s("kid")
            .ok_or_else(|| KeyError("a key has no `kid`".into()))?
            .to_string();
        let (alg, key) = match (s("kty"), s("crv")) {
            (Some("OKP"), Some("Ed25519")) => {
                let x = URL_SAFE_NO_PAD
                    .decode(s("x").ok_or_else(|| KeyError(format!("{kid}: no `x`")))?)
                    .map_err(|_| KeyError(format!("{kid}: bad `x`")))?;
                let bytes: [u8; 32] = x
                    .try_into()
                    .map_err(|_| KeyError(format!("{kid}: Ed25519 key must be 32 bytes")))?;
                let vk = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
                    .map_err(|_| KeyError(format!("{kid}: invalid Ed25519 point")))?;
                (Alg::EdDSA, PublicKey::Ed25519(vk))
            }
            (Some("RSA"), _) => {
                let n = URL_SAFE_NO_PAD
                    .decode(s("n").ok_or_else(|| KeyError(format!("{kid}: no `n`")))?)
                    .map_err(|_| KeyError(format!("{kid}: bad `n`")))?;
                let e = URL_SAFE_NO_PAD
                    .decode(s("e").ok_or_else(|| KeyError(format!("{kid}: no `e`")))?)
                    .map_err(|_| KeyError(format!("{kid}: bad `e`")))?;
                let pk = rsa::RsaPublicKey::new(
                    rsa::BigUint::from_bytes_be(&n),
                    rsa::BigUint::from_bytes_be(&e),
                )
                .map_err(|err| KeyError(format!("{kid}: invalid RSA key: {err}")))?;
                if rsa::traits::PublicKeyParts::size(&pk) * 8 < MIN_RSA_BITS {
                    return Err(KeyError(format!(
                        "{kid}: RSA key shorter than {MIN_RSA_BITS} bits"
                    )));
                }
                (
                    Alg::RS256,
                    PublicKey::Rsa(rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(pk)),
                )
            }
            _ => continue,
        };
        if let Some(declared) = s("alg")
            && Alg::parse(declared) != Some(alg)
        {
            return Err(KeyError(format!(
                "{kid}: key declares alg {declared}, which doesn't fit its type"
            )));
        }
        if out.insert(kid.clone(), Jwk { alg, key }).is_some() {
            return Err(KeyError(format!("duplicate kid {kid}")));
        }
    }
    Ok(out)
}

fn int_claim(payload: &Map<String, Value>, name: &'static str) -> Result<Option<i64>, TokenError> {
    match payload.get(name) {
        None => Ok(None),
        Some(v) => v.as_i64().map(Some).ok_or(TokenError::Malformed),
    }
}

fn str_claim(payload: &Map<String, Value>, name: &'static str) -> Result<String, TokenError> {
    match payload.get(name) {
        None => Err(TokenError::MissingClaim(name)),
        Some(Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        Some(_) => Err(TokenError::Malformed),
    }
}

impl Verifier {
    /// `audience` is this resource server's canonical URL (RFC 8707 / RFC 9728 `resource`).
    pub fn new(audience: impl Into<String>) -> Self {
        Verifier {
            audience: audience.into(),
            issuers: HashMap::new(),
        }
    }

    pub fn add_issuer(
        &mut self,
        issuer: impl Into<String>,
        jwks_json: &str,
        algorithms: &[&str],
        leeway: i64,
        max_lifetime: i64,
    ) -> Result<usize, KeyError> {
        let algs = algorithms
            .iter()
            .map(|a| Alg::parse(a).ok_or_else(|| KeyError(format!("unsupported algorithm {a}"))))
            .collect::<Result<Vec<_>, _>>()?;
        if algs.is_empty() {
            return Err(KeyError("an issuer needs at least one algorithm".into()));
        }
        if !(0..=300).contains(&leeway) || max_lifetime <= 0 {
            return Err(KeyError(
                "leeway must be 0-300 s and max_lifetime positive".into(),
            ));
        }
        let keys = parse_jwks(jwks_json)?;
        let n = keys.len();
        self.issuers.insert(
            issuer.into(),
            Issuer {
                algorithms: algs,
                leeway,
                max_lifetime,
                keys,
            },
        );
        Ok(n)
    }

    /// Replace an issuer's keys (key rotation). The algorithm list and time rules stay.
    pub fn set_keys(&mut self, issuer: &str, jwks_json: &str) -> Result<usize, KeyError> {
        let keys = parse_jwks(jwks_json)?;
        let n = keys.len();
        let entry = self
            .issuers
            .get_mut(issuer)
            .ok_or_else(|| KeyError(format!("unknown issuer {issuer}")))?;
        entry.keys = keys;
        Ok(n)
    }

    pub fn has_key(&self, issuer: &str, kid: &str) -> bool {
        self.issuers
            .get(issuer)
            .is_some_and(|i| i.keys.contains_key(kid))
    }

    pub fn verify(&self, token: &str, now: i64) -> Result<Claims, TokenError> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(TokenError::Malformed);
        }
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(TokenError::Malformed);
        }
        let header = json_object(&b64(parts[0])?)?;
        let payload = json_object(&b64(parts[1])?)?;
        let signature = b64(parts[2])?;

        if FORBIDDEN_HEADERS.iter().any(|h| header.contains_key(*h)) {
            return Err(TokenError::ForbiddenHeader);
        }
        match header
            .get("typ")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("at+jwt") | Some("application/at+jwt") => {}
            _ => return Err(TokenError::BadType),
        }
        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .and_then(Alg::parse)
            .ok_or(TokenError::AlgNotAllowed)?;
        let kid = header
            .get("kid")
            .and_then(Value::as_str)
            .ok_or(TokenError::Malformed)?;

        // `iss` is read before the signature is checked, but only to choose which keys to trust.
        let iss = str_claim(&payload, "iss")?;
        let issuer = self.issuers.get(&iss).ok_or(TokenError::UnknownIssuer)?;
        if !issuer.algorithms.contains(&alg) {
            return Err(TokenError::AlgNotAllowed);
        }
        let jwk = issuer.keys.get(kid).ok_or(TokenError::UnknownKey)?;
        if jwk.alg != alg {
            return Err(TokenError::AlgNotAllowed);
        }
        let signing_input = &token.as_bytes()[..parts[0].len() + 1 + parts[1].len()];
        let ok = match &jwk.key {
            PublicKey::Ed25519(vk) => ed25519_dalek::Signature::from_slice(&signature)
                .map(|sig| vk.verify_strict(signing_input, &sig).is_ok())
                .unwrap_or(false),
            PublicKey::Rsa(vk) => rsa::pkcs1v15::Signature::try_from(signature.as_slice())
                .map(|sig| vk.verify(signing_input, &sig).is_ok())
                .unwrap_or(false),
        };
        if !ok {
            return Err(TokenError::BadSignature);
        }

        // From here on the claims are authentic; check that they apply to this server, now.
        let exp = int_claim(&payload, "exp")?.ok_or(TokenError::MissingClaim("exp"))?;
        let iat = int_claim(&payload, "iat")?.ok_or(TokenError::MissingClaim("iat"))?;
        if now > exp + issuer.leeway {
            return Err(TokenError::Expired);
        }
        if let Some(nbf) = int_claim(&payload, "nbf")?
            && nbf > now + issuer.leeway
        {
            return Err(TokenError::NotYetValid);
        }
        if iat > now + issuer.leeway {
            return Err(TokenError::IssuedInFuture);
        }
        if exp - iat > issuer.max_lifetime {
            return Err(TokenError::LifetimeTooLong);
        }
        let aud_ok = match payload.get("aud") {
            None => return Err(TokenError::MissingClaim("aud")),
            Some(Value::String(a)) => *a == self.audience,
            Some(Value::Array(list)) => list
                .iter()
                .any(|a| a.as_str() == Some(self.audience.as_str())),
            Some(_) => return Err(TokenError::Malformed),
        };
        if !aud_ok {
            return Err(TokenError::WrongAudience);
        }
        let scopes = match payload.get("scope") {
            None => Vec::new(),
            Some(Value::String(s)) => s.split_whitespace().map(String::from).collect(),
            Some(_) => return Err(TokenError::Malformed),
        };
        let jti = match payload.get("jti") {
            None => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return Err(TokenError::Malformed),
        };
        Ok(Claims {
            iss,
            sub: str_claim(&payload, "sub")?,
            client_id: str_claim(&payload, "client_id")?,
            scopes,
            exp,
            iat,
            jti,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;
    use rsa::signature::SignatureEncoding;
    use serde_json::json;
    use std::sync::OnceLock;

    const ISS: &str = "https://auth.example";
    const AUD: &str = "https://mcp.example/mcp";
    const NOW: i64 = 1_800_000_000;

    fn ed_key(seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }

    fn rsa_key() -> &'static rsa::RsaPrivateKey {
        static KEY: OnceLock<rsa::RsaPrivateKey> = OnceLock::new();
        KEY.get_or_init(|| rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap())
    }

    fn ed_jwks(kid: &str, key: &ed25519_dalek::SigningKey) -> String {
        json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": kid, "use": "sig",
                         "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())}]})
        .to_string()
    }

    fn rsa_jwk(kid: &str) -> Value {
        use rsa::traits::PublicKeyParts;
        let pk = rsa_key().to_public_key();
        json!({"kty": "RSA", "kid": kid, "alg": "RS256",
               "n": URL_SAFE_NO_PAD.encode(pk.n().to_bytes_be()), "e": URL_SAFE_NO_PAD.encode(pk.e().to_bytes_be())})
    }

    fn claims() -> Value {
        json!({"iss": ISS, "aud": AUD, "sub": "alice", "client_id": "cli", "scope": "a b",
               "iat": NOW - 10, "exp": NOW + 290, "jti": "j1"})
    }

    fn encode(header: &Value, payload: &Value) -> String {
        format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(payload.to_string())
        )
    }

    fn sign_ed(header: Value, payload: Value, key: &ed25519_dalek::SigningKey) -> String {
        let input = encode(&header, &payload);
        let sig = key.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    fn sign_rsa(header: Value, payload: Value) -> String {
        // ed25519-dalek 3 uses signature 3; rsa 0.9 still implements signature 2's Signer.
        use rsa::signature::Signer as _;
        let input = encode(&header, &payload);
        let sk = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(rsa_key().clone());
        format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(sk.sign(input.as_bytes()).to_bytes())
        )
    }

    fn hdr() -> Value {
        json!({"alg": "EdDSA", "typ": "at+jwt", "kid": "k1"})
    }

    fn verifier() -> Verifier {
        let mut v = Verifier::new(AUD);
        v.add_issuer(ISS, &ed_jwks("k1", &ed_key(1)), &["EdDSA"], 30, 900)
            .unwrap();
        v
    }

    fn err(token: &str) -> &'static str {
        verifier().verify(token, NOW).unwrap_err().code()
    }

    fn with(mut base: Value, key: &str, val: Value) -> Value {
        base[key] = val;
        base
    }

    fn without(mut base: Value, key: &str) -> Value {
        base.as_object_mut().unwrap().remove(key);
        base
    }

    #[test]
    fn valid_token_yields_claims() {
        let c = verifier()
            .verify(&sign_ed(hdr(), claims(), &ed_key(1)), NOW)
            .unwrap();
        assert_eq!(c.sub, "alice");
        assert_eq!(c.scopes, vec!["a", "b"]);
        assert_eq!(c.jti.as_deref(), Some("j1"));
    }

    #[test]
    fn audience_list_containing_this_server_is_accepted() {
        let t = sign_ed(
            hdr(),
            with(claims(), "aud", json!(["https://other", AUD])),
            &ed_key(1),
        );
        assert!(verifier().verify(&t, NOW).is_ok());
    }

    #[test]
    fn each_rule_has_its_own_rejection() {
        let k = ed_key(1);
        let cases: Vec<(String, &str)> = vec![
            ("abc".into(), "malformed"),
            (
                sign_ed(with(hdr(), "alg", json!("none")), claims(), &k),
                "alg_not_allowed",
            ),
            (
                sign_ed(with(hdr(), "alg", json!("HS256")), claims(), &k),
                "alg_not_allowed",
            ),
            (
                sign_ed(with(hdr(), "typ", json!("JWT")), claims(), &k),
                "bad_type",
            ),
            (sign_ed(without(hdr(), "typ"), claims(), &k), "bad_type"),
            (
                sign_ed(with(hdr(), "jwk", json!({"kty": "OKP"})), claims(), &k),
                "forbidden_header",
            ),
            (
                sign_ed(with(hdr(), "jku", json!("https://evil/jwks")), claims(), &k),
                "forbidden_header",
            ),
            (
                sign_ed(with(hdr(), "crit", json!(["exp"])), claims(), &k),
                "forbidden_header",
            ),
            (
                sign_ed(with(hdr(), "kid", json!("nope")), claims(), &k),
                "unknown_key",
            ),
            (
                sign_ed(hdr(), with(claims(), "iss", json!("https://evil")), &k),
                "unknown_issuer",
            ),
            (sign_ed(hdr(), claims(), &ed_key(2)), "bad_signature"),
            (
                sign_ed(hdr(), with(claims(), "exp", json!(NOW - 31)), &k),
                "expired",
            ),
            (
                sign_ed(hdr(), with(claims(), "nbf", json!(NOW + 31)), &k),
                "not_yet_valid",
            ),
            (
                sign_ed(hdr(), with(claims(), "iat", json!(NOW + 31)), &k),
                "issued_in_future",
            ),
            (
                sign_ed(hdr(), with(claims(), "exp", json!(NOW + 86_400)), &k),
                "lifetime_too_long",
            ),
            (
                sign_ed(hdr(), with(claims(), "aud", json!("https://other/mcp")), &k),
                "wrong_audience",
            ),
            (
                sign_ed(hdr(), without(claims(), "aud"), &k),
                "missing_claim",
            ),
            (
                sign_ed(hdr(), without(claims(), "sub"), &k),
                "missing_claim",
            ),
            (
                sign_ed(hdr(), without(claims(), "client_id"), &k),
                "missing_claim",
            ),
            (
                sign_ed(hdr(), without(claims(), "exp"), &k),
                "missing_claim",
            ),
            (
                sign_ed(hdr(), with(claims(), "exp", json!(1.8e9)), &k),
                "malformed",
            ),
        ];
        for (token, code) in cases {
            assert_eq!(err(&token), code, "token {token}");
        }
    }

    #[test]
    fn tampered_payload_fails_signature() {
        let t = sign_ed(hdr(), claims(), &ed_key(1));
        let parts: Vec<&str> = t.split('.').collect();
        let forged = URL_SAFE_NO_PAD.encode(with(claims(), "scope", json!("admin")).to_string());
        assert_eq!(
            err(&format!("{}.{}.{}", parts[0], forged, parts[2])),
            "bad_signature"
        );
    }

    #[test]
    fn leeway_is_honoured_at_the_boundary() {
        let t = sign_ed(hdr(), with(claims(), "exp", json!(NOW - 30)), &ed_key(1));
        assert!(verifier().verify(&t, NOW).is_ok());
    }

    #[test]
    fn rs256_works_and_cannot_be_confused_with_eddsa() {
        let mut v = Verifier::new(AUD);
        let jwks = json!({"keys": [rsa_jwk("r1")]}).to_string();
        v.add_issuer(ISS, &jwks, &["RS256", "EdDSA"], 30, 900)
            .unwrap();
        let good = sign_rsa(
            json!({"alg": "RS256", "typ": "at+jwt", "kid": "r1"}),
            claims(),
        );
        assert!(v.verify(&good, NOW).is_ok());
        // EdDSA header pointing at the RSA key: the key's own algorithm wins.
        let confused = sign_ed(
            json!({"alg": "EdDSA", "typ": "at+jwt", "kid": "r1"}),
            claims(),
            &ed_key(1),
        );
        assert_eq!(
            v.verify(&confused, NOW).unwrap_err().code(),
            "alg_not_allowed"
        );
    }

    #[test]
    fn issuer_algorithm_list_is_enforced() {
        let mut v = Verifier::new(AUD);
        v.add_issuer(
            ISS,
            &json!({"keys": [rsa_jwk("r1")]}).to_string(),
            &["EdDSA"],
            30,
            900,
        )
        .unwrap();
        let t = sign_rsa(
            json!({"alg": "RS256", "typ": "at+jwt", "kid": "r1"}),
            claims(),
        );
        assert_eq!(v.verify(&t, NOW).unwrap_err().code(), "alg_not_allowed");
    }

    #[test]
    fn jwks_rules() {
        use rsa::traits::PublicKeyParts;
        let small = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 1024)
            .unwrap()
            .to_public_key();
        let weak = json!({"keys": [{"kty": "RSA", "kid": "w", "n": URL_SAFE_NO_PAD.encode(small.n().to_bytes_be()),
                                     "e": URL_SAFE_NO_PAD.encode(small.e().to_bytes_be())}]});
        assert!(
            parse_jwks(&weak.to_string()).is_err(),
            "1024-bit RSA must be refused"
        );

        let mislabelled = json!({"keys": [with(rsa_jwk("r"), "alg", json!("EdDSA"))]});
        assert!(parse_jwks(&mislabelled.to_string()).is_err());

        let dup = format!("{{\"keys\": [{0}, {0}]}}", rsa_jwk("same"));
        assert!(parse_jwks(&dup).is_err());

        let mixed = json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "ec"},
                                    {"kty": "RSA", "kid": "enc", "use": "enc"}, rsa_jwk("r")]});
        assert_eq!(
            parse_jwks(&mixed.to_string()).unwrap().len(),
            1,
            "unsupported and encryption keys are skipped"
        );
    }

    #[test]
    fn key_rotation_replaces_keys() {
        let mut v = verifier();
        let t2 = sign_ed(with(hdr(), "kid", json!("k2")), claims(), &ed_key(2));
        assert_eq!(v.verify(&t2, NOW).unwrap_err().code(), "unknown_key");
        v.set_keys(ISS, &ed_jwks("k2", &ed_key(2))).unwrap();
        assert!(v.verify(&t2, NOW).is_ok());
        assert_eq!(
            v.verify(&sign_ed(hdr(), claims(), &ed_key(1)), NOW)
                .unwrap_err()
                .code(),
            "unknown_key"
        );
    }

    #[test]
    fn oversized_token_is_refused_before_parsing() {
        assert_eq!(err(&"a".repeat(MAX_TOKEN_BYTES + 1)), "malformed");
    }
}
