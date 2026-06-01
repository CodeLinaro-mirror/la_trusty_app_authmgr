/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! Trusty-specific BoringSSL cryptographic implementations using bssl_crypto.

use alloc::boxed::Box;
use alloc::vec::Vec;
use authgraph_core::key::{EcSignKey, EcVerifyKey};
use authgraph_core::traits::{EcDsa, Rng};
use authgraph_core::{ag_err, error::Error};
use authgraph_wire::ErrorCode;
use authmgr_common::CryptoTraitImpl;
use bssl_crypto::ecdsa::{PrivateKey as EcdsaPrivateKey, PublicKey as EcdsaPublicKey};
use bssl_crypto::ed25519::{PrivateKey as Ed25519PrivateKey, PublicKey as Ed25519PublicKey};
use cbor_util::get_label_value_as_bytes;
use coset::{cbor::Value, iana, CoseKey, Label};

const P256_COORD_LEN: usize = 32;
const P384_COORD_LEN: usize = 48;
const MAX_NIST_COORD_LEN: usize = P384_COORD_LEN;
const MAX_X962_LEN: usize = 1 + 2 * MAX_NIST_COORD_LEN;
const X962_UNCOMPRESSED_POINT: u8 = 0x04;

/// RNG implementation using the safe official bssl_crypto rand wrapper.
#[derive(Clone, Default)]
pub struct BsslRng;

impl Rng for BsslRng {
    fn fill_bytes(&self, nonce: &mut [u8]) {
        bssl_crypto::rand_bytes(nonce);
    }

    fn box_clone(&self) -> Box<dyn Rng> {
        Box::new(self.clone())
    }
}

/// ECDSA/Ed25519 cryptography engine using the safe official bssl_crypto wrapper.
pub struct BsslEcDsa;

fn create_nist_key_pair<C>(
    curve: iana::EllipticCurve,
    algorithm: iana::Algorithm,
    coord_len: usize,
) -> Result<(Vec<u8>, CoseKey), Error>
where
    C: bssl_crypto::ec::Curve,
{
    let private_key = EcdsaPrivateKey::<C>::generate();
    let der = private_key.to_der_ec_private_key().as_ref().to_vec();
    let public_key = private_key.to_public_key();
    let x962_bytes = public_key.to_x962_uncompressed();
    let x962 = x962_bytes.as_ref();
    if x962.len() != 1 + 2 * coord_len || x962.first() != Some(&X962_UNCOMPRESSED_POINT) {
        return Err(ag_err!(InternalError, "invalid x962 format"));
    }
    let (x, y) = x962[1..].split_at(coord_len);
    let pub_key_cose = coset::CoseKeyBuilder::new_ec2_pub_key(curve, x.to_vec(), y.to_vec())
        .algorithm(algorithm)
        .build();
    Ok((der, pub_key_cose))
}

fn verify_nist_signature<C>(
    cose_key: &CoseKey,
    coord_len: usize,
    data: &[u8],
    signature: &[u8],
    curve_name: &str,
) -> Result<(), Error>
where
    C: bssl_crypto::ec::Curve,
{
    assert!(coord_len <= MAX_NIST_COORD_LEN, "unsupported coordinate length: {}", coord_len);
    let mut x962_buf = [0u8; MAX_X962_LEN];
    let len = nist_cose_key_to_x962(cose_key, coord_len, &mut x962_buf)?;
    let pub_key = EcdsaPublicKey::<C>::from_x962_uncompressed(&x962_buf[..len])
        .ok_or_else(|| ag_err!(InvalidCertChain, "invalid {} key", curve_name))?;
    pub_key
        .verify_p1363(data, signature)
        .map_err(|_| ag_err!(InvalidSignature, "{} signature verification failed", curve_name))?;
    Ok(())
}

fn create_ecdsa_p256_key_pair() -> Result<(EcSignKey, EcVerifyKey), Error> {
    let (der, pub_key) = create_nist_key_pair::<bssl_crypto::ec::P256>(
        iana::EllipticCurve::P_256,
        iana::Algorithm::ES256,
        P256_COORD_LEN,
    )?;
    Ok((EcSignKey::P256(der), EcVerifyKey::P256(pub_key)))
}

fn create_ecdsa_p384_key_pair() -> Result<(EcSignKey, EcVerifyKey), Error> {
    let (der, pub_key) = create_nist_key_pair::<bssl_crypto::ec::P384>(
        iana::EllipticCurve::P_384,
        iana::Algorithm::ES384,
        P384_COORD_LEN,
    )?;
    Ok((EcSignKey::P384(der), EcVerifyKey::P384(pub_key)))
}

fn create_ed25519_key_pair() -> Result<(EcSignKey, EcVerifyKey), Error> {
    let private_key = Ed25519PrivateKey::generate();
    let seed = private_key.to_seed();
    let public_key = private_key.to_public();
    let raw_pub_key = public_key.as_bytes().to_vec();
    let pub_key_cose = coset::CoseKeyBuilder::new_okp_key()
        .param(iana::OkpKeyParameter::Crv as i64, Value::from(iana::EllipticCurve::Ed25519 as u64))
        .param(iana::OkpKeyParameter::X as i64, Value::from(raw_pub_key))
        .algorithm(coset::iana::Algorithm::EdDSA)
        .build();
    Ok((EcSignKey::Ed25519(seed), EcVerifyKey::Ed25519(pub_key_cose)))
}

impl EcDsa for BsslEcDsa {
    fn generate_key(&self, curve: iana::EllipticCurve) -> Result<(EcSignKey, EcVerifyKey), Error> {
        match curve {
            iana::EllipticCurve::Ed25519 => create_ed25519_key_pair(),
            iana::EllipticCurve::P_256 => create_ecdsa_p256_key_pair(),
            iana::EllipticCurve::P_384 => create_ecdsa_p384_key_pair(),
            _ => Err(ag_err!(Unimplemented, "unexpected curve {:?} for ECDSA keygen", curve)),
        }
    }

    fn sign(&self, sign_key: &EcSignKey, data: &[u8]) -> Result<Vec<u8>, Error> {
        match sign_key {
            EcSignKey::Ed25519(seed) => {
                let private_key = Ed25519PrivateKey::from_seed(seed);
                let sig = private_key.sign(data);
                Ok(sig.to_vec())
            }
            EcSignKey::P256(der) => {
                let private_key =
                    EcdsaPrivateKey::<bssl_crypto::ec::P256>::from_der_ec_private_key(der)
                        .ok_or_else(|| ag_err!(InternalError, "invalid P256 key"))?;
                let sig = private_key.sign_p1363(data);
                Ok(sig)
            }
            EcSignKey::P384(der) => {
                let private_key =
                    EcdsaPrivateKey::<bssl_crypto::ec::P384>::from_der_ec_private_key(der)
                        .ok_or_else(|| ag_err!(InternalError, "invalid P384 key"))?;
                let sig = private_key.sign_p1363(data);
                Ok(sig)
            }
        }
    }

    fn verify_signature(
        &self,
        verify_key: &EcVerifyKey,
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        verify_key.validate_cose_key_params()?;
        match verify_key {
            EcVerifyKey::Ed25519(cose_key) => {
                let pub_key_bytes =
                    get_label_value_as_bytes(cose_key, Label::Int(iana::OkpKeyParameter::X as i64))
                        .map_err(|e| ag_err!(InvalidCertChain, "CBOR error: {:?}", e))?;
                let pub_key_bytes: &[u8; 32] = pub_key_bytes
                    .try_into()
                    .map_err(|_| ag_err!(InvalidCertChain, "invalid Ed25519 public key length"))?;
                let pub_key = Ed25519PublicKey::from_bytes(pub_key_bytes);
                let signature_bytes: &[u8; 64] = signature
                    .try_into()
                    .map_err(|_| ag_err!(InvalidSignature, "invalid Ed25519 signature length"))?;
                pub_key.verify(data, signature_bytes).map_err(|_| {
                    ag_err!(InvalidSignature, "Ed25519 signature verification failed")
                })?;
                Ok(())
            }
            EcVerifyKey::P256(cose_key) => verify_nist_signature::<bssl_crypto::ec::P256>(
                cose_key,
                P256_COORD_LEN,
                data,
                signature,
                "P256",
            ),
            EcVerifyKey::P384(cose_key) => verify_nist_signature::<bssl_crypto::ec::P384>(
                cose_key,
                P384_COORD_LEN,
                data,
                signature,
                "P384",
            ),
        }
    }
}

fn nist_cose_key_to_x962(
    cose_key: &CoseKey,
    coord_len: usize,
    out: &mut [u8],
) -> Result<usize, Error> {
    let x = get_label_value_as_bytes(cose_key, Label::Int(iana::Ec2KeyParameter::X as i64))
        .map_err(|e| ag_err!(InvalidCertChain, "CBOR error: {:?}", e))?;
    let y = get_label_value_as_bytes(cose_key, Label::Int(iana::Ec2KeyParameter::Y as i64))
        .map_err(|e| ag_err!(InvalidCertChain, "CBOR error: {:?}", e))?;
    if x.len() != coord_len || y.len() != coord_len {
        return Err(ag_err!(InvalidCertChain, "invalid coordinate length"));
    }
    let expected_len = 1 + 2 * coord_len;
    if out.len() < expected_len {
        return Err(ag_err!(InternalError, "output buffer too small"));
    }
    out[0] = X962_UNCOMPRESSED_POINT;
    out[1..1 + coord_len].copy_from_slice(x);
    out[1 + coord_len..expected_len].copy_from_slice(y);
    Ok(expected_len)
}

/// Returns a populated [`CryptoTraitImpl`] structure using BoringSSL bssl_crypto implementation.
pub fn trusty_crypto_impls() -> CryptoTraitImpl {
    CryptoTraitImpl { ecdsa: Box::new(BsslEcDsa), rng: Box::new(BsslRng) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_p256_keygen_succeeds() {
        let ecdsa = BsslEcDsa;
        let (priv_key, pub_key) = ecdsa.generate_key(iana::EllipticCurve::P_256).unwrap();
        assert!(matches!(priv_key, EcSignKey::P256(_)));
        let EcVerifyKey::P256(cose_key) = &pub_key else {
            panic!("Unexpected pub key variant from generate_key()");
        };
        assert!(pub_key.validate_cose_key_params().is_ok());
        let mut buf = [0u8; MAX_X962_LEN];
        assert!(nist_cose_key_to_x962(cose_key, P256_COORD_LEN, &mut buf).is_ok());
    }

    #[test]
    fn ecdsa_p384_keygen_succeeds() {
        let ecdsa = BsslEcDsa;
        let (priv_key, pub_key) = ecdsa.generate_key(iana::EllipticCurve::P_384).unwrap();
        assert!(matches!(priv_key, EcSignKey::P384(_)));
        let EcVerifyKey::P384(cose_key) = &pub_key else {
            panic!("Unexpected pub key variant from generate_key()");
        };
        assert!(pub_key.validate_cose_key_params().is_ok());
        let mut buf = [0u8; MAX_X962_LEN];
        assert!(nist_cose_key_to_x962(cose_key, P384_COORD_LEN, &mut buf).is_ok());
    }

    #[test]
    fn ed25519_keygen_succeeds() {
        let ecdsa = BsslEcDsa;
        let (priv_key, pub_key) = ecdsa.generate_key(iana::EllipticCurve::Ed25519).unwrap();
        assert!(matches!(priv_key, EcSignKey::Ed25519(_)));
        let EcVerifyKey::Ed25519(cose_key) = &pub_key else {
            panic!("Unexpected pub key variant from generate_key()");
        };
        assert!(pub_key.validate_cose_key_params().is_ok());
        assert!(
            get_label_value_as_bytes(cose_key, Label::Int(iana::OkpKeyParameter::X as i64)).is_ok()
        );
    }

    #[test]
    fn wrong_data_fails_verification() {
        let ecdsa = BsslEcDsa;
        let curves =
            [iana::EllipticCurve::Ed25519, iana::EllipticCurve::P_256, iana::EllipticCurve::P_384];
        let data = b"hello world";
        for curve in curves {
            let (priv_key, pub_key) = ecdsa.generate_key(curve).unwrap();
            let sig = ecdsa.sign(&priv_key, data).unwrap();
            assert!(ecdsa.verify_signature(&pub_key, data, &sig).is_ok());

            assert!(ecdsa.verify_signature(&pub_key, b"wrong data", &sig).is_err());

            let mut wrong_sig = sig.clone();
            if !wrong_sig.is_empty() {
                wrong_sig[0] ^= 1;
                assert!(ecdsa.verify_signature(&pub_key, data, &wrong_sig).is_err());
            }
        }
    }
}
