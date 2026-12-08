//! A fixed RSA keypair and its JWKS, for minting and verifying test tokens. Never use it outside
//! tests: the private key is public.

use std::sync::OnceLock;

use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, EncodingKey};

/// The `kid` of the test key.
pub const KID: &str = "test-key";

const PEM: &str = include_str!("../../tests/fixtures/test-key.pem");

/// The test key's private half, PEM (PKCS#1, `BEGIN RSA PRIVATE KEY`).
pub fn private_key_pem() -> &'static str {
    PEM
}

/// The signing key, parsed once.
pub(crate) fn encoding_key() -> &'static EncodingKey {
    static KEY: OnceLock<EncodingKey> = OnceLock::new();
    KEY.get_or_init(|| EncodingKey::from_rsa_pem(PEM.as_bytes()).expect("the test key is valid"))
}

/// The JWKS that `FakeWorkos` serves at `/sso/jwks/{client_id}`, built from the PEM at test time
/// (`jsonwebtoken::jwk::Jwk::from_encoding_key`), so no JWKS fixture can drift from the key.
pub fn jwks() -> serde_json::Value {
    static JWKS: OnceLock<serde_json::Value> = OnceLock::new();
    JWKS.get_or_init(|| {
        let mut jwk = Jwk::from_encoding_key(encoding_key(), Algorithm::RS256)
            .expect("the test key converts to a JWK");
        jwk.common.key_id = Some(KID.to_owned());
        serde_json::to_value(JwkSet { keys: vec![jwk] }).expect("a JWKS serializes")
    })
    .clone()
}
