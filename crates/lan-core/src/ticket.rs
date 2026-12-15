//! Offline EdDSA (`gizlet-gw+jwt`) admission ticket verification.
//!
//! Ships with the production Gizlet Ed25519 public key built in and supports dynamic JWK refresh
//! from `GET /api/v1/lan/keys` whenever an unknown `kid` is encountered.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const BUILT_IN_KID: &str = "Qws6A0BSw_UuSe1oKN6OgxX5DnTKCmy7InBbReAl6Fs";
pub const BUILT_IN_X: &str = "QcMsfXrEyg2hc5eE5E4PpS4lCk1vR6n5A9SoqAti3pk";
pub const EXPECTED_ISS: &str = "gizlet.io";
pub const EXPECTED_TYP: &str = "gizlet-gw+jwt";

const CLOCK_SKEW_SECS: u64 = 30;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Jwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub kid: String,
    #[serde(default)]
    pub alg: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    kid: String,
    typ: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GatewayTicketClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub handle: String,
    pub client: String,
    pub rev: u32,
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TicketError {
    #[error("malformed JWT")]
    Malformed,
    #[error("unsupported alg or typ")]
    WrongHeader,
    #[error("unknown signing key id: {0}")]
    UnknownKid(String),
    #[error("invalid Ed25519 signature")]
    InvalidSignature,
    #[error("issuer mismatch")]
    WrongIssuer,
    #[error("audience mismatch")]
    WrongAudience,
    #[error("ticket expired")]
    Expired,
    #[error("ticket issued in the future")]
    NotYetValid,
    #[error("ticket revision {got} is older than gateway revision {min}")]
    StaleRevision { got: u32, min: u32 },
    #[error("user has been kicked from this gateway")]
    Kicked,
}

#[derive(Debug, Clone)]
pub struct KeyStore {
    keys: HashMap<String, VerifyingKey>,
}

impl Default for KeyStore {
    fn default() -> Self {
        Self::with_builtin()
    }
}

impl KeyStore {
    pub fn empty() -> Self {
        Self {
            keys: HashMap::new(),
        }
    }

    pub fn with_builtin() -> Self {
        let mut store = Self::empty();
        let _ = store.insert_jwk(&Jwk {
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            x: BUILT_IN_X.into(),
            kid: BUILT_IN_KID.into(),
            alg: Some("EdDSA".into()),
        });
        store
    }

    pub fn insert_jwk(&mut self, jwk: &Jwk) -> bool {
        if jwk.kty != "OKP" || jwk.crv != "Ed25519" || jwk.kid.is_empty() {
            return false;
        }
        let Ok(raw) = URL_SAFE_NO_PAD.decode(&jwk.x) else {
            return false;
        };
        let Ok(bytes): Result<[u8; 32], _> = raw.try_into() else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&bytes) else {
            return false;
        };
        self.keys.insert(jwk.kid.clone(), vk);
        true
    }

    pub fn merge_jwk_set(&mut self, set: &JwkSet) -> usize {
        let mut added = 0;
        for k in &set.keys {
            if self.insert_jwk(k) {
                added += 1;
            }
        }
        added
    }

    pub fn verify_gateway_ticket(
        &self,
        token: &str,
        expected_gateway_id: &str,
        min_rev: u32,
        kicked: &HashMap<String, u64>,
        now_unix: Option<u64>,
    ) -> Result<GatewayTicketClaims, TicketError> {
        let mut parts = token.split('.');
        let (Some(h_b64), Some(p_b64), Some(s_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(TicketError::Malformed);
        };

        let header_bytes = URL_SAFE_NO_PAD
            .decode(h_b64)
            .map_err(|_| TicketError::Malformed)?;
        let header: JwtHeader =
            serde_json::from_slice(&header_bytes).map_err(|_| TicketError::Malformed)?;

        if header.alg != "EdDSA" || header.typ.as_deref() != Some(EXPECTED_TYP) {
            return Err(TicketError::WrongHeader);
        }

        let Some(vk) = self.keys.get(&header.kid) else {
            return Err(TicketError::UnknownKid(header.kid));
        };

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(s_b64)
            .map_err(|_| TicketError::Malformed)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| TicketError::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_arr);

        let signing_input = format!("{h_b64}.{p_b64}");
        vk.verify(signing_input.as_bytes(), &sig)
            .map_err(|_| TicketError::InvalidSignature)?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(p_b64)
            .map_err(|_| TicketError::Malformed)?;
        let claims: GatewayTicketClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| TicketError::Malformed)?;

        if claims.iss != EXPECTED_ISS {
            return Err(TicketError::WrongIssuer);
        }
        let expected_aud = format!("gateway:{expected_gateway_id}");
        if claims.aud != expected_aud {
            return Err(TicketError::WrongAudience);
        }

        let now = now_unix.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
        if claims.exp.saturating_add(CLOCK_SKEW_SECS) < now {
            return Err(TicketError::Expired);
        }
        if claims.iat > now.saturating_add(CLOCK_SKEW_SECS * 2) {
            return Err(TicketError::NotYetValid);
        }
        if claims.rev < min_rev {
            return Err(TicketError::StaleRevision {
                got: claims.rev,
                min: min_rev,
            });
        }
        if let Some(&kicked_at) = kicked.get(&claims.sub)
            && claims.iat <= kicked_at.saturating_add(CLOCK_SKEW_SECS)
        {
            return Err(TicketError::Kicked);
        }
        if kicked.contains_key(&claims.sub) {
            return Err(TicketError::Kicked);
        }

        Ok(claims)
    }
}

/// Test helper: sign a gateway ticket with an Ed25519 SigningKey.
#[cfg(test)]
pub fn sign_test_ticket(
    sk: &ed25519_dalek::SigningKey,
    kid: &str,
    typ: &str,
    claims: &GatewayTicketClaims,
) -> String {
    use ed25519_dalek::Signer;
    let header = serde_json::json!({ "alg": "EdDSA", "kid": kid, "typ": typ });
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{h}.{p}");
    let sig = sk.sign(signing_input.as_bytes());
    let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    format!("{signing_input}.{s}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn make_key() -> (SigningKey, KeyStore, String) {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let x = URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes());
        let kid = "test-kid-1".to_string();
        let mut ks = KeyStore::empty();
        assert!(ks.insert_jwk(&Jwk {
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            x,
            kid: kid.clone(),
            alg: Some("EdDSA".into()),
        }));
        (sk, ks, kid)
    }

    fn base_claims() -> GatewayTicketClaims {
        GatewayTicketClaims {
            iss: "gizlet.io".into(),
            aud: "gateway:gw_test123".into(),
            sub: "u_alice".into(),
            handle: "alice".into(),
            client: "gizlet-os".into(),
            rev: 4,
            iat: 1_700_000_000,
            exp: 1_700_000_300,
            jti: "jti-1".into(),
        }
    }

    #[test]
    fn builtin_key_loads() {
        let ks = KeyStore::with_builtin();
        assert!(ks.keys.contains_key(BUILT_IN_KID));
    }

    #[test]
    fn verifies_valid_ticket_and_rejects_wrong_typ_rev_kicked_or_expired() {
        let (sk, ks, kid) = make_key();
        let claims = base_claims();
        let tok = sign_test_ticket(&sk, &kid, EXPECTED_TYP, &claims);

        let ok = ks
            .verify_gateway_ticket(&tok, "gw_test123", 4, &HashMap::new(), Some(1_700_000_100))
            .unwrap();
        assert_eq!(ok.sub, "u_alice");

        // Wrong typ (Wi-Fi Access JWT) must be rejected.
        let wifi_tok = sign_test_ticket(&sk, &kid, "JWT", &claims);
        assert_eq!(
            ks.verify_gateway_ticket(
                &wifi_tok,
                "gw_test123",
                4,
                &HashMap::new(),
                Some(1_700_000_100)
            )
            .unwrap_err(),
            TicketError::WrongHeader
        );

        // Wrong gateway audience rejected.
        assert_eq!(
            ks.verify_gateway_ticket(&tok, "gw_other", 4, &HashMap::new(), Some(1_700_000_100))
                .unwrap_err(),
            TicketError::WrongAudience
        );

        // Stale revision rejected.
        assert_eq!(
            ks.verify_gateway_ticket(&tok, "gw_test123", 5, &HashMap::new(), Some(1_700_000_100))
                .unwrap_err(),
            TicketError::StaleRevision { got: 4, min: 5 }
        );

        // Kicked user rejected.
        let mut kicked = HashMap::new();
        kicked.insert("u_alice".to_string(), 1_700_000_050);
        assert_eq!(
            ks.verify_gateway_ticket(&tok, "gw_test123", 4, &kicked, Some(1_700_000_100))
                .unwrap_err(),
            TicketError::Kicked
        );

        // Expired ticket rejected.
        assert_eq!(
            ks.verify_gateway_ticket(&tok, "gw_test123", 4, &HashMap::new(), Some(1_700_000_400))
                .unwrap_err(),
            TicketError::Expired
        );

        // Unknown kid signals caller to refresh /api/v1/lan/keys.
        let unknown = sign_test_ticket(&sk, "rotated-kid", EXPECTED_TYP, &claims);
        assert_eq!(
            ks.verify_gateway_ticket(
                &unknown,
                "gw_test123",
                4,
                &HashMap::new(),
                Some(1_700_000_100)
            )
            .unwrap_err(),
            TicketError::UnknownKid("rotated-kid".into())
        );
    }
}
