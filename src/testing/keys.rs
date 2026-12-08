//! A fixed RSA keypair and its JWKS, for minting and verifying test tokens. Never use it outside
//! tests: the private key is public.

/// The `kid` of the test key.
pub const KID: &str = "test-key";

/// The test key's private half, PEM (PKCS#8).
pub fn private_key_pem() -> &'static str {
    todo!("U2: include_str!(\"../../tests/fixtures/test-key.pem\")")
}

/// The JWKS that `FakeWorkos` serves at `/sso/jwks/{client_id}`, built from the PEM at test time
/// (`jsonwebtoken::jwk::Jwk::from_encoding_key`), so no JWKS fixture can drift from the key.
pub fn jwks() -> serde_json::Value {
    todo!("U2")
}
