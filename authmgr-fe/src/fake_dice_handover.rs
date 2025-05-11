/*
 * Copyright (C) 2025 The Android Open Source Project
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

use authgraph_core_test::create_dice_cert_chain_for_guest_os;
use ciborium::Value;
use coset::{AsCborValue, CborSerializable, CoseKey};

// It would be nice to directly define these constants as
// Value e.g.
//
// const HANDOVER_CDI_ATTEST_KEY: Value = Value::Integer(1.into());
//
// but this depends on the nightly feature `const_trait_impl` since
// ciborium::value::Integer can't be constructed directly but only
// from its From/TryFrom implementations.
const HANDOVER_CDI_ATTEST_KEY: i32 = 1;
const HANDOVER_CDI_SEAL_KEY: i32 = 2;
const HANDOVER_DICE_CHAIN_KEY: i32 = 3;

/// Get a fake dice handover. This will only succeed if TEST_BUILD is
/// set. This method panics on failure - the rationale being that this
/// handover is critical for the operation of an authmgr-fe. Without it,
/// the app can't run.
pub(crate) fn get_dice_handover() -> Vec<u8> {
    if !cfg!(TEST_BUILD) {
        panic!("Cannot provide a fake dice chain because this is not a TEST_BUILD");
    }

    log::warn!("Using a hardcoded fake dice chain handover.");

    let fake_instance_hash = Some([9; 64]);
    let fake_security_version = 1;
    let (_signing_key, cdi_values, explicit_chain) =
        create_dice_cert_chain_for_guest_os(fake_instance_hash, fake_security_version);

    // The dice chain in the handover format is slightly different than the ExplicitKeyDiceChain
    // that the helper implements above so we deserialize completely to mutate it.
    let explicit_chain: Value = ciborium::from_reader(explicit_chain.as_slice()).unwrap();
    let mut explicit_chain = explicit_chain.into_array().unwrap();
    // The first and second entries in the explicit format are the version and key,
    // respectively. Everything at index 2 and beyond is a cert.
    let certs = explicit_chain.split_off(2);
    // ExplicitKeyDiceChain includes the CoseKey as serialized bytes, but
    // the handover format includes the CoseKey directly, which is a map.
    let cose_key = match explicit_chain.remove(1) {
        Value::Bytes(encoded_key) => CoseKey::from_slice(&encoded_key)
            .expect("cose key to be deserialized")
            .to_cbor_value()
            .expect("cose key to be serialized"),
        _ => panic!("expected cose key to be serialized bytes"),
    };

    let mut non_explicit_chain = vec![cose_key];
    non_explicit_chain.extend(certs);

    let dice_handover = Value::Map(vec![
        (
            Value::Integer(HANDOVER_CDI_ATTEST_KEY.into()),
            Value::Bytes(cdi_values.cdi_attest.to_vec()),
        ),
        (Value::Integer(HANDOVER_CDI_SEAL_KEY.into()), Value::Bytes(cdi_values.cdi_seal.to_vec())),
        (Value::Integer(HANDOVER_DICE_CHAIN_KEY.into()), Value::Array(non_explicit_chain)),
    ]);

    let mut dice_handover_cbor = Vec::new();
    let _ = ciborium::into_writer(&dice_handover, &mut dice_handover_cbor)
        .expect("serialize dice handover");

    dice_handover_cbor
}
