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

//! Implementations of authmgr_fe_core::traits and a few helper functions
//! for use in the authmgr-fe TA.

use authgraph_boringssl::{ec::BoringEcDsa, BoringRng};
use authgraph_core::key::{
    CertChain, ConfigurationDescriptorOrLegacy, DiceChainEntry, EcSignKey,
};
use ciborium::Value;
use coset::AsCborValue;
use authmgr_fe_core::traits::{Device, ConnectionToAuthorize};
use authmgr_fe_core::error::Error;
use authmgr_fe_core::authorization::AuthMgrFe;
use android_hardware_security_see_authmgr::aidl::android::hardware::security::see::authmgr::IAuthMgrAuthorization::IAuthMgrAuthorization;
use service_manager::{wait_for_interface, service_name_to_trusty_c_port};
use alloc::boxed::Box;
use authmgr_common::signed_connection_request::{TransportID, TransportIdInfo};
use authmgr_common::signed_connection_request::AUTHMGR_BE_TRANSPORT_ID;
use authmgr_common::CryptoTraitImpl;
use authmgr_common_util::get_constraints_spec_for_trusty_vm;
use tipc::Handle;
use std::borrow::Cow;
use std::os::fd::{FromRawFd, OwnedFd, IntoRawFd};
use crate::error::AuthMgrFeTrustyError;
use crate::sys::{TRUSTY_AT_INSTANCE_ID_PTR, TRUSTY_AT_INSTANCE_ID_SIZE};
use coset::CborSerializable;
use dice_policy_builder::policy_for_dice_chain;
use diced_open_dice::DiceArtifacts;
#[cfg(not(feature = "authmgr_mock_transport_id"))]
use peer_id::PeerIdIterator;
use pvmdice::PvmDice;
#[cfg(feature = "authmgr_mock_transport_id")]
use zerocopy::IntoBytes;

pub const AUTHMGR_BE_SERVICE_NAME: &str =
    "android.hardware.security.see.authmgr.IAuthMgrAuthorization/default";

pub struct AuthMgrFeDevice;

impl Device for AuthMgrFeDevice {
    type Connection = TrustyConnectionToAuthorize;
    fn get_transport_id_info(&self) -> Result<TransportIdInfo, authmgr_fe_core::error::Error> {
        #[cfg(feature = "authmgr_mock_transport_id")]
        let fe_id: TransportID = {
            // Use the authmgr-fe TA's UUID to be used in case of direct connection
            // (i.e. place-holder trusted-hal mode where the test-TA and the authmgr-be TA are in
            // the same trusty VM)
            let uuid = peer_id::Uuid::new_from_string("2b5d904d-a589-44db-9f0d-72de76729736")
                .expect("could not convert to an uuid");
            let uuid = uuid
                .as_bytes()
                .get(0..2)
                .expect("cannot retrieve first two bytes from the uuid bytes slice")
                .try_into()
                .expect("cannot convert to an array of two bytes");
            u16::from_ne_bytes(uuid)
        };
        #[cfg(not(feature = "authmgr_mock_transport_id"))]
        let fe_id: TransportID = {
            let mut iter = PeerIdIterator::ffa_vmids();
            let fe_id = iter.next().expect("kernel did not provide an FF-A ID");
            assert!(iter.next().is_none(), "kernel provided multiple FF-A IDs");
            fe_id
        };
        Ok(TransportIdInfo::FFATransportId { fe_id, be_id: AUTHMGR_BE_TRANSPORT_ID })
    }

    fn get_out_of_band_identifier(&self) -> Option<[u8; 64]> {
        // SAFETY: This is a pure libc call that takes and returns an integer
        let sz = unsafe { libc::getauxval(TRUSTY_AT_INSTANCE_ID_SIZE.into()) };
        log::info!("authmgr instance ID size {sz}");
        // We could also check errno here, but there is
        // only one error code returned here (ENOENT) per
        // the man page, and the function always returns
        // 0 in that case so the check would be redundant.
        if sz == 0 {
            // The kernel did not provide us an instance ID
            return None;
        } else if sz != 64 {
            panic!("unexpected instance ID size {sz}");
        }

        // SAFETY: This is a pure libc call that takes and returns an integer
        let ptr = unsafe { libc::getauxval(TRUSTY_AT_INSTANCE_ID_PTR.into()) };
        assert_ne!(ptr, 0);

        let ptr = ptr as usize as *const [u8; 64];
        // SAFETY: If we got a non-zero size from the first call,
        // the kernel should also return a valid non-NULL pointer
        // (which we also assert on). The data is an array of bytes,
        // so there are no alignment requirements.
        unsafe { Some(*ptr) }
    }

    fn new_connection_to_authorize(&self) -> Result<Self::Connection, Error> {
        TrustyConnectionToAuthorize::new()
    }
}

pub struct TrustyConnectionToAuthorize {
    handle: Handle,
}

impl TrustyConnectionToAuthorize {
    pub fn new() -> Result<Self, authmgr_fe_core::error::Error> {
        let port_name = service_name_to_trusty_c_port(AUTHMGR_BE_SERVICE_NAME)
            .map_err(|_| authmgr_fe_core::error::Error::AuthMgrBeConnectionFailed)?;

        Ok(TrustyConnectionToAuthorize {
            handle: Handle::connect(port_name.as_c_str())
                .map_err(|_| authmgr_fe_core::error::Error::AuthMgrBeConnectionFailed)?,
        })
    }
}

impl From<TrustyConnectionToAuthorize> for OwnedFd {
    fn from(conn: TrustyConnectionToAuthorize) -> OwnedFd {
        let fd = conn.handle.into_raw_fd();

        // SAFETY: The fd is open since self can only be constructed with a successful call
        // to Handle::connect() in Self::new(). The underlying fd cannot be subsequently
        // accessed to be closed by any public methods of Self.
        //
        // The fd is suitable for transferring ownership because it was obtained using
        // Handle::into_raw_fd() which transfers ownership.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }
}

impl ConnectionToAuthorize for TrustyConnectionToAuthorize {
    fn send(&self, buff: &[u8]) -> Result<(), authmgr_fe_core::error::Error> {
        self.handle
            .send(&buff)
            .map_err(|_| authmgr_fe_core::error::Error::AuthMgrBeConnectionFailed)
    }
}

/// Initialize and return a new AuthmgrFe instance that can be used to authenticate
/// this pVM and authorize client services.
pub fn get_authmgr_fe() -> Result<AuthMgrFe<AuthMgrFeDevice>, Error> {
    let device = AuthMgrFeDevice;

    let authmgr_be: binder::Strong<dyn IAuthMgrAuthorization> =
        wait_for_interface(AUTHMGR_BE_SERVICE_NAME)?;

    let crypto = CryptoTraitImpl { ecdsa: Box::new(BoringEcDsa), rng: Box::new(BoringRng) };

    Ok(AuthMgrFe::new(device, crypto, authmgr_be))
}

fn get_component_name(dice_certificate: Value) -> Result<String, AuthMgrFeTrustyError> {
    let leaf_entry = DiceChainEntry::from_cbor_value(dice_certificate)
        .map_err(|_| AuthMgrFeTrustyError::UnknownError("Failed to parse leaf cert entry"))?;

    let os_name = match leaf_entry.payload.get_full_payload() {
        Ok(Some(payload)) => match payload.configuration_descriptor {
            Some(ConfigurationDescriptorOrLegacy::Descriptor(desc)) => desc
                .component_name
                .ok_or(AuthMgrFeTrustyError::UnknownError("No component_name on leaf cert"))?,
            _ => {
                return Err(AuthMgrFeTrustyError::UnknownError("Invalid configuration descriptor"))
            }
        },
        _ => return Err(AuthMgrFeTrustyError::UnknownError("Failed to get leaf cert payload")),
    };

    Ok(os_name)
}

/// Authenticate this pVM (phase 1 of the AuthMgr protocol)
///
/// This function will succeed if authenticated or panic otherwise.
/// Panicking is acceptable because we're initializing state for the core object in the AuthMgr-FE
/// TA. The TA will exit on failure anyways.
pub fn authenticate_pvm(
    authmgr: &mut AuthMgrFe<AuthMgrFeDevice>,
    pvmdice: &PvmDice,
) -> Result<(), AuthMgrFeTrustyError> {
    let original_dice_chain = pvmdice.bcc().ok_or(AuthMgrFeTrustyError::UnknownError(
        "PvmDice does not have a cert chain. Initialization should have failed.",
    ))?;

    let mut array = Value::from_slice(original_dice_chain)
        .map_err(|_| AuthMgrFeTrustyError::UnknownError("Invalid CBOR dice chain"))?
        .into_array()
        .map_err(|_| AuthMgrFeTrustyError::UnknownError("DICE chain is not a CBOR array"))?;

    let is_explicit = matches!(&array[..], [Value::Integer(_), Value::Bytes(_), ..]);

    let leaf_cert =
        array.pop().ok_or(AuthMgrFeTrustyError::UnknownError("Empty DICE chain array"))?;
    drop(array);

    let leaf_cert_component_name = get_component_name(leaf_cert)?;

    let explicit_dice_chain: Cow<'_, [u8]> = if is_explicit {
        Cow::Borrowed(original_dice_chain)
    } else {
        let converted = CertChain::from_non_explicit_key_cert_chain(original_dice_chain)
            .map_err(|e| {
                log::error!("Failed to convert cert chain: {e:?}");
                AuthMgrFeTrustyError::UnknownError("Failed to convert cert chain")
            })?
            .to_vec()
            .map_err(|e| {
                log::error!("Failed to serialize cert chain: {e:?}");
                AuthMgrFeTrustyError::UnknownError("Failed to serialize cert chain")
            })?;
        Cow::Owned(converted)
    };

    let policy = policy_for_dice_chain(
        &explicit_dice_chain,
        get_constraints_spec_for_trusty_vm(&leaf_cert_component_name),
    )
    .map_err(|e| {
        log::error!("Failed to get policy for pvm dice chain {e}");
        AuthMgrFeTrustyError::UnknownError("failed to get policy for pvm dice chain")
    })?;

    // An authgraph EcSignKey::Ed25519 is actually constructed from just the private key seed, which
    // ends up being the first 32 bytes of the eventual private key.
    let signing_key_seed = diced_open_dice::derive_cdi_private_key_seed(pvmdice.cdi_attest())?;
    let signing_key = EcSignKey::Ed25519(signing_key_seed.as_array().clone());

    let success = authmgr.authenticate_pvm(
        explicit_dice_chain.into_owned(),
        signing_key,
        policy.to_vec()?,
    )?;
    log::info!("authmgr protocol phase 1 succeeded. pVM is authenticated.");

    Ok(success)
}
