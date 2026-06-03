//! ML-KEM-768 (SPEC §5 PQ KEM row, FIPS 203).
//!
//! Used only as the PQ half of a hybrid handshake (§4.3). Never alone — the
//! public hybrid combiner in [`super::hybrid`] is the only consumer of
//! `MlKemSharedSecret` outside this module.
//!
//! # KAT coverage
//!
//! The `kat::nist_acvp_*` tests in this module consume NIST's official ACVP
//! vectors for FIPS 203, loaded at test time from
//! `crates/styx-proto/kat-vectors/ml-kem-768/` (see that directory's
//! `README.md` for provenance). Coverage is byte-exact against the published
//! expected results, for ML-KEM-768 only (vectors for 512 and 1024 are
//! present in the same files but skipped):
//!
//! - keyGen: `from_seed(d || z)` → `(ek, dk)`
//! - encapsulation: `encapsulate_deterministic(ek, m)` → `(c, K)` (hazmat)
//! - decapsulation: `decapsulate(dk, c)` → `K`
//!
//! A drift check runs as part of the suite: the SHA-256 of each KAT file
//! is recomputed and compared to the README, so any silent edit of the
//! vectors is caught.

use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::{Ciphertext as KemCiphertext, MlKem768};
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::CryptoError;

pub const ML_KEM_768_SHARED_SECRET_LEN: usize = 32;
/// Length in bytes of an ML-KEM-768 encapsulation (public) key.
pub const ML_KEM_768_ENCAPSULATION_KEY_LEN: usize = 1184;
/// Length in bytes of an ML-KEM-768 ciphertext.
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;

/// ML-KEM-768 encapsulation (public) key.
#[derive(Debug)]
pub struct MlKem768EncapsulationKey(<MlKem768 as Kem>::EncapsulationKey);

/// ML-KEM-768 decapsulation (secret) key. The underlying type zeroizes on
/// drop; the wrapper does not add another zeroize layer.
pub struct MlKem768DecapsulationKey(ml_kem::DecapsulationKey<MlKem768>);

/// ML-KEM-768 ciphertext (KEM encapsulation output).
#[derive(Clone, Debug)]
pub struct MlKem768Ciphertext(KemCiphertext<MlKem768>);

/// ML-KEM-768 shared secret. Marker type — hybrid combiner is the only
/// public consumer.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKemSharedSecret([u8; ML_KEM_768_SHARED_SECRET_LEN]);

impl MlKemSharedSecret {
    /// Exposes raw bytes for the hybrid combiner only.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_KEM_768_SHARED_SECRET_LEN] {
        &self.0
    }
}

impl MlKem768EncapsulationKey {
    /// Raw wire encoding (1184 bytes for ML-KEM-768).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    /// Load from a raw wire encoding.
    ///
    /// FIPS 203 input validation (modulus check) is performed by the
    /// underlying `ml-kem` implementation: `EncryptionKey::from_bytes` parses
    /// the polynomial coefficients and rejects any value outside the
    /// modular range. A malformed key surfaces here as `KemFailure`. This
    /// is the layer that protects the X3DH responder/initiator from being
    /// fed an invalid peer encapsulation key (SPEC slice 4 requirement C).
    ///
    /// # Errors
    /// `CryptoError::BadLength` if `bytes.len() != ML_KEM_768_ENCAPSULATION_KEY_LEN`.
    /// `CryptoError::KemFailure` if the bytes do not decode to a valid key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != ML_KEM_768_ENCAPSULATION_KEY_LEN {
            return Err(CryptoError::BadLength {
                expected: ML_KEM_768_ENCAPSULATION_KEY_LEN,
                actual: bytes.len(),
            });
        }
        <MlKem768 as Kem>::EncapsulationKey::new_from_slice(bytes)
            .map(Self)
            .map_err(|_| CryptoError::KemFailure)
    }
}

impl MlKem768Ciphertext {
    /// Raw wire encoding (1088 bytes for ML-KEM-768).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0[..].to_vec()
    }

    /// Load from a raw wire encoding.
    ///
    /// # Errors
    /// `CryptoError::BadLength` if `bytes.len() != ML_KEM_768_CIPHERTEXT_LEN`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != ML_KEM_768_CIPHERTEXT_LEN {
            return Err(CryptoError::BadLength {
                expected: ML_KEM_768_CIPHERTEXT_LEN,
                actual: bytes.len(),
            });
        }
        let array: KemCiphertext<MlKem768> =
            ml_kem::array::Array::try_from(bytes).map_err(|_| CryptoError::BadLength {
                expected: ML_KEM_768_CIPHERTEXT_LEN,
                actual: bytes.len(),
            })?;
        Ok(Self(array))
    }
}

/// Generate an ML-KEM-768 keypair. `rng` MUST be a cryptographically secure
/// RNG; the caller controls randomness so tests can drive the function
/// deterministically.
pub fn generate<R: CryptoRng>(rng: &mut R) -> (MlKem768DecapsulationKey, MlKem768EncapsulationKey) {
    let (dk, ek) = MlKem768::generate_keypair_from_rng(rng);
    (MlKem768DecapsulationKey(dk), MlKem768EncapsulationKey(ek))
}

/// Encapsulate a shared secret to `ek`. Returns ciphertext and the sender's
/// copy of the shared secret.
///
/// # Errors
/// Never errors today — `encapsulate_with_rng` is infallible — but the
/// signature keeps the door open for future hard-failure paths.
pub fn encapsulate<R: CryptoRng + ?Sized>(
    ek: &MlKem768EncapsulationKey,
    rng: &mut R,
) -> Result<(MlKem768Ciphertext, MlKemSharedSecret), CryptoError> {
    let (ct, ss) = ek.0.encapsulate_with_rng(rng);
    let mut ss_bytes = [0u8; ML_KEM_768_SHARED_SECRET_LEN];
    ss_bytes.copy_from_slice(&ss);
    Ok((MlKem768Ciphertext(ct), MlKemSharedSecret(ss_bytes)))
}

/// Decapsulate a ciphertext. Implicit-rejection per FIPS 203: a malformed
/// ciphertext does not produce a distinguishable error — the function
/// returns a pseudorandom shared secret instead, which simply fails to
/// agree with any sender's secret.
#[must_use]
pub fn decapsulate(dk: &MlKem768DecapsulationKey, ct: &MlKem768Ciphertext) -> MlKemSharedSecret {
    let ss = dk.0.decapsulate(&ct.0);
    let mut ss_bytes = [0u8; ML_KEM_768_SHARED_SECRET_LEN];
    ss_bytes.copy_from_slice(&ss);
    MlKemSharedSecret(ss_bytes)
}

#[cfg(test)]
// tg_id / tc_id are ACVP JSON field names — keep them as-is rather than
// rename for clippy. Same for d / z, which are FIPS 203 §6.1 notation.
#[allow(clippy::similar_names)]
mod kat {
    use super::*;
    use ml_kem::kem::KeyExport;
    #[allow(deprecated)]
    use ml_kem::ExpandedKeyEncoding;
    use rand_core::SeedableRng;
    use serde_json::Value;
    use sha2::Digest;
    use std::path::PathBuf;

    // Deterministic round-trip using a seeded ChaCha-based RNG. Cheap
    // smoke test that the wrapper's encap/decap pair agrees end to end;
    // the byte-exact NIST conformance work lives in the `nist_acvp_*`
    // tests below.
    #[test]
    fn ml_kem_768_deterministic_round_trip() {
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
        let (dk, ek) = generate(&mut rng);
        let (ct, ss_sender) = encapsulate(&ek, &mut rng).unwrap();
        let ss_recipient = decapsulate(&dk, &ct);
        assert_eq!(ss_sender.as_bytes(), ss_recipient.as_bytes());
    }

    // ---------- NIST ACVP vector loading ----------
    //
    // SOURCE: github.com/usnistgov/ACVP-Server, pinned commit
    // 15c0f3deeefbfa8cb6cd32a99e1ca3b738c66bf0, paths
    //   gen-val/json-files/ML-KEM-keyGen-FIPS203/
    //   gen-val/json-files/ML-KEM-encapDecap-FIPS203/
    // See kat-vectors/ml-kem-768/README.md for full provenance.

    const KAT_DIR: &str = "kat-vectors/ml-kem-768";

    const KEYGEN_PROMPT: &str = "ML-KEM-keyGen-FIPS203-prompt.json";
    const KEYGEN_EXPECTED: &str = "ML-KEM-keyGen-FIPS203-expectedResults.json";
    const ENCAPDECAP_PROMPT: &str = "ML-KEM-encapDecap-FIPS203-prompt.json";
    const ENCAPDECAP_EXPECTED: &str = "ML-KEM-encapDecap-FIPS203-expectedResults.json";

    // SHA-256s mirrored from kat-vectors/ml-kem-768/README.md. If either
    // diverges the drift_check_* tests fail.
    const SHA_KEYGEN_PROMPT: &str =
        "3f9ce34f6c836c77958bad2729e837c3b213f44ac36c3065976e7acca6389523";
    const SHA_KEYGEN_EXPECTED: &str =
        "a253d0ad91c95ebea5b409673defef0aa49d65d4ed72286399e2e798ddf073a4";
    const SHA_ENCAPDECAP_PROMPT: &str =
        "91d405f78eb450d42e59e40948148212566e7b31b3ff953366c01c084152a0e3";
    const SHA_ENCAPDECAP_EXPECTED: &str =
        "5f1544d9604ca27c0388d114344fa14ee4d8f8e902a1c13832aa8ff5db3c535d";

    const PARAM_SET: &str = "ML-KEM-768";

    fn kat_path(file: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(KAT_DIR)
            .join(file)
    }

    fn load_json(file: &str) -> Value {
        let bytes = std::fs::read(kat_path(file)).unwrap_or_else(|e| panic!("read {file}: {e}"));
        serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("parse {file}: {e}"))
    }

    fn file_sha256(file: &str) -> String {
        let bytes = std::fs::read(kat_path(file)).unwrap();
        let digest = sha2::Sha256::digest(&bytes);
        hex::encode(digest)
    }

    fn hex_bytes(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex string")).expect("valid hex")
    }

    fn ml_kem_768_groups<'a>(root: &'a Value, function: Option<&str>) -> Vec<&'a Value> {
        root["testGroups"]
            .as_array()
            .expect("testGroups array")
            .iter()
            .filter(|g| g["parameterSet"].as_str() == Some(PARAM_SET))
            .filter(|g| match function {
                None => true,
                Some(f) => g["function"].as_str() == Some(f),
            })
            .collect()
    }

    fn find_expected_test(expected_root: &Value, tg_id: u64, tc_id: u64) -> &Value {
        expected_root["testGroups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["tgId"].as_u64() == Some(tg_id))
            .expect("expected tgId")["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["tcId"].as_u64() == Some(tc_id))
            .expect("expected tcId")
    }

    #[test]
    fn nist_acvp_drift_check_sha256() {
        assert_eq!(file_sha256(KEYGEN_PROMPT), SHA_KEYGEN_PROMPT);
        assert_eq!(file_sha256(KEYGEN_EXPECTED), SHA_KEYGEN_EXPECTED);
        assert_eq!(file_sha256(ENCAPDECAP_PROMPT), SHA_ENCAPDECAP_PROMPT);
        assert_eq!(file_sha256(ENCAPDECAP_EXPECTED), SHA_ENCAPDECAP_EXPECTED);
    }

    // keyGen: from_seed(d || z) must produce the published (ek, dk).
    #[test]
    fn nist_acvp_keygen_kat() {
        let prompt = load_json(KEYGEN_PROMPT);
        let expected = load_json(KEYGEN_EXPECTED);

        let mut checked = 0usize;
        for group in ml_kem_768_groups(&prompt, None) {
            let tg_id = group["tgId"].as_u64().unwrap();
            for test in group["tests"].as_array().unwrap() {
                let tc_id = test["tcId"].as_u64().unwrap();
                let d = hex_bytes(&test["d"]);
                let z = hex_bytes(&test["z"]);
                assert_eq!(d.len(), 32);
                assert_eq!(z.len(), 32);

                // FIPS 203 §6.1 ML-KEM.KeyGen: seed = d || z.
                let mut seed_bytes = [0u8; 64];
                seed_bytes[..32].copy_from_slice(&d);
                seed_bytes[32..].copy_from_slice(&z);
                let seed: ml_kem::Seed = ml_kem::array::Array::from(seed_bytes);
                let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(seed);
                let ek = dk.encapsulation_key();

                let exp = find_expected_test(&expected, tg_id, tc_id);
                let ek_expected = hex_bytes(&exp["ek"]);
                let dk_expected = hex_bytes(&exp["dk"]);

                let ek_bytes_out = ek.to_bytes();
                assert_eq!(
                    &ek_bytes_out[..],
                    ek_expected.as_slice(),
                    "ek mismatch for tcId {tc_id}",
                );
                #[allow(deprecated)]
                let dk_bytes = dk.to_expanded_bytes();
                assert_eq!(
                    &dk_bytes[..],
                    dk_expected.as_slice(),
                    "dk mismatch for tcId {tc_id}",
                );
                checked += 1;
            }
        }
        assert!(checked > 0, "no ML-KEM-768 keyGen tests found");
    }

    // encapsulation: encapsulate_deterministic(ek, m) must produce the
    // published (c, K). Uses the `hazmat` ml-kem feature.
    #[test]
    fn nist_acvp_encapsulation_kat() {
        let prompt = load_json(ENCAPDECAP_PROMPT);
        let expected = load_json(ENCAPDECAP_EXPECTED);

        let mut checked = 0usize;
        for group in ml_kem_768_groups(&prompt, Some("encapsulation")) {
            let tg_id = group["tgId"].as_u64().unwrap();
            for test in group["tests"].as_array().unwrap() {
                let tc_id = test["tcId"].as_u64().unwrap();
                let ek_bytes = hex_bytes(&test["ek"]);
                let m_bytes = hex_bytes(&test["m"]);
                assert_eq!(m_bytes.len(), 32);

                let ek_inner =
                    <MlKem768 as ml_kem::kem::Kem>::EncapsulationKey::new_from_slice(&ek_bytes)
                        .expect("ACVP ek valid");
                let m_array: ml_kem::B32 = {
                    let arr: [u8; 32] = m_bytes.as_slice().try_into().unwrap();
                    ml_kem::array::Array::from(arr)
                };
                let (ct, k) = ek_inner.encapsulate_deterministic(&m_array);

                let exp = find_expected_test(&expected, tg_id, tc_id);
                let c_expected = hex_bytes(&exp["c"]);
                let k_expected = hex_bytes(&exp["k"]);

                assert_eq!(
                    &ct[..],
                    c_expected.as_slice(),
                    "ciphertext mismatch for tcId {tc_id}",
                );
                assert_eq!(
                    &k[..],
                    k_expected.as_slice(),
                    "shared-secret mismatch for tcId {tc_id}",
                );
                checked += 1;
            }
        }
        assert!(checked > 0, "no ML-KEM-768 encapsulation tests found");
    }

    // decapsulation: decapsulate(dk, c) must produce the published K. The
    // ACVP dk field is the legacy expanded form per FIPS 203 §6.3.
    #[test]
    fn nist_acvp_decapsulation_kat() {
        let prompt = load_json(ENCAPDECAP_PROMPT);
        let expected = load_json(ENCAPDECAP_EXPECTED);

        let mut checked = 0usize;
        for group in ml_kem_768_groups(&prompt, Some("decapsulation")) {
            let tg_id = group["tgId"].as_u64().unwrap();
            for test in group["tests"].as_array().unwrap() {
                let tc_id = test["tcId"].as_u64().unwrap();
                let dk_bytes = hex_bytes(&test["dk"]);
                let c_bytes = hex_bytes(&test["c"]);

                let dk_array: ml_kem::ExpandedDecapsulationKey<MlKem768> = {
                    let slice: &[u8] = &dk_bytes;
                    ml_kem::array::Array::try_from(slice).expect("expanded dk size")
                };
                #[allow(deprecated)]
                let dk_inner = ml_kem::DecapsulationKey::<MlKem768>::from_expanded_bytes(&dk_array)
                    .expect("ACVP dk valid");

                let ct_inner: KemCiphertext<MlKem768> = {
                    let slice: &[u8] = &c_bytes;
                    ml_kem::array::Array::try_from(slice).expect("ciphertext size")
                };
                let k = dk_inner.decapsulate(&ct_inner);

                let exp = find_expected_test(&expected, tg_id, tc_id);
                let k_expected = hex_bytes(&exp["k"]);
                assert_eq!(
                    &k[..],
                    k_expected.as_slice(),
                    "shared-secret mismatch for tcId {tc_id}",
                );
                checked += 1;
            }
        }
        assert!(checked > 0, "no ML-KEM-768 decapsulation tests found");
    }
}
