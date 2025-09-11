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

use crate::authorization::{authenticate_pvm, TrustyConnectionToAuthorize};
use alloc::sync::Arc;
use authgraph_core::key::DiceChainEntry;
use authmgr_common_util::get_constraint_spec_for_static_trusty_ta;
use authmgr_common_util::policy_for_dice_node;
use authmgr_fe_core::authorization::AuthMgrFe;
use authmgr_fe_core::error::Error as AuthMgrFeCoreError;
use binder::{BinderFeatures, Interface, ParcelFileDescriptor, Status, StatusCode};
use coset::CborSerializable;
use pvmdice::PvmDice;
use std::ffi::{CStr, CString};
use std::os::fd::IntoRawFd;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::Mutex;
use tipc::Uuid;
use trusty_binder_accessor::aidl::trusty::os::ITrustyAccessor::{
    BnTrustyAccessor, ITrustyAccessor, ERROR_FAILED_TO_CONNECT_EACCES,
    ERROR_FAILED_TO_CREATE_SOCKET,
};

/// A helper macro for the common task in this file of mapping a result
/// to a binder::Status with a service-specific error of EACCESS.
///
/// E.g.
/// ```
/// let thing = ok_or_eaccess!(other.might_fail(), "Failed to do thing")?;
/// ```
macro_rules! ok_or_eaccess {
    ($e:expr, $msg:literal) => {
        $e.map_err(|e| {
            log::error!("AuthMgrAccessor: {} {:?}", $msg, e);
            binder::Status::new_service_specific_error_str(
                ERROR_FAILED_TO_CONNECT_EACCES,
                Some($msg),
            )
        })
    };
}

#[derive(Clone)]
pub enum SecurityConfig {
    // The accessor will resolve connections using the AuthMgr protocol.
    Secure { authmgr: Arc<Mutex<AuthMgrFe>>, pvmdice: Arc<Mutex<PvmDice>> },
    // The accessor will not perform any authentication or authorization,
    // but simply establish a connection to the target port.
    Insecure { target_port: CString },
}

pub struct AuthMgrAccessor {
    service_name: &'static str,
    security_config: SecurityConfig,
    uuid: Uuid,
}

impl AuthMgrAccessor {
    pub fn new_binder(
        service_name: &'static str,
        security_config: SecurityConfig,
        uuid: Uuid,
    ) -> binder::Strong<dyn ITrustyAccessor> {
        let accessor = AuthMgrAccessor { service_name, security_config, uuid };
        BnTrustyAccessor::new_binder(accessor, BinderFeatures::default())
    }

    fn add_secure_connection(
        &self,
        authmgr: Arc<Mutex<AuthMgrFe>>,
        pvmdice: Arc<Mutex<PvmDice>>,
    ) -> Result<ParcelFileDescriptor, Status> {
        let connection_to_authorize = TrustyConnectionToAuthorize::new().map_err(|_| {
            binder::Status::new_service_specific_error_str(
                ERROR_FAILED_TO_CREATE_SOCKET,
                Some("AuthMgrAccessor failed to set up TrustyConnectionToAuthorize"),
            )
        })?;

        let dice_cbor = ok_or_eaccess!(
            pvmdice.lock().unwrap().derive_dice_cert_for_ta(self.uuid.clone()),
            "Failed to derive TA DICE cert"
        )?;

        match &self.try_authorize_connection(&authmgr, &connection_to_authorize, &dice_cbor) {
            Ok(_) => (),
            Err(AuthMgrFeCoreError::AuthMgrFeNotAuthenticated) => {
                log::info!(
                    "Not authenticated but attempting to authorize a new connection. \
                Trying to authenticate (phase 1) before retrying authorization (phase 2)."
                );
                // Note that this is only sound because we know trusty user space is
                // single threaded and all the calls in this method are blocking.
                // Otherwise we'd have a race where multiple threads could try to
                // re-authenticate the pVM which the backend may treat as an error.
                ok_or_eaccess!(
                    authenticate_pvm(&mut authmgr.lock().unwrap(), &pvmdice.lock().unwrap()),
                    "pVM auth failed"
                )?;
                ok_or_eaccess!(
                    self.try_authorize_connection(&authmgr, &connection_to_authorize, &dice_cbor),
                    "Authorization failed"
                )?
            }
            Err(e) => ok_or_eaccess!(Err(e), "Authorization failed")?,
        };

        Ok(ParcelFileDescriptor::new(connection_to_authorize))
    }

    fn try_authorize_connection(
        &self,
        authmgr: &Arc<Mutex<AuthMgrFe>>,
        connection_to_authorize: &TrustyConnectionToAuthorize,
        dice_cbor: &[u8],
    ) -> Result<(), AuthMgrFeCoreError> {
        let dice_leaf = DiceChainEntry::from_slice(&dice_cbor)?;
        let constraint_spec = get_constraint_spec_for_static_trusty_ta();
        let leaf_policy = policy_for_dice_node(&dice_leaf, constraint_spec)?;
        let leaf_policy_cbor = leaf_policy.to_vec()?;
        let client_id = self.uuid.to_string();
        let client_id_bytes = client_id.as_bytes();

        log::info!(
            "Attempting to authorize connection for {} from caller {:02x?}",
            self.service_name,
            client_id_bytes,
        );

        authmgr
            .lock()
            .unwrap()
            .authorize_connection(
                connection_to_authorize,
                client_id_bytes,
                self.service_name,
                dice_leaf,
                leaf_policy_cbor,
            )
            .inspect(|_| {
                log::info!(
                    "Successfully authorized connection to {} for {client_id:?}",
                    self.service_name
                )
            })
    }
}

impl ITrustyAccessor for AuthMgrAccessor {
    fn addConnection(&self) -> Result<ParcelFileDescriptor, Status> {
        match &self.security_config {
            SecurityConfig::Secure { authmgr, pvmdice } => {
                log::debug!(
                    "Attempting to add secure connection for {} from caller {:?}",
                    self.service_name,
                    &self.uuid
                );
                self.add_secure_connection(Arc::clone(authmgr), Arc::clone(pvmdice))
            }
            SecurityConfig::Insecure { target_port } => {
                log::debug!(
                    "Attempting to add insecure connection for {} from caller {:?}",
                    self.service_name,
                    &self.uuid
                );
                add_insecure_connection(&target_port)
            }
        }
    }

    fn getInstanceName(&self) -> Result<String, Status> {
        let mut out_name = String::new();
        out_name.try_reserve_exact(self.service_name.len()).map_err(|_| StatusCode::NO_MEMORY)?;
        out_name.push_str(self.service_name);

        Ok(out_name)
    }
}

impl Interface for AuthMgrAccessor {}

fn add_insecure_connection(port: &CStr) -> Result<ParcelFileDescriptor, Status> {
    let handle = tipc::Handle::connect(port).map_err(|_| {
        binder::Status::new_service_specific_error(
            ERROR_FAILED_TO_CREATE_SOCKET,
            Some(c"AuthMgrAccessor failed to connect to port"),
        )
    })?;

    let fd = handle.into_raw_fd();

    // SAFETY: The fd is open since it was obtained from a successful call to
    // tipc::Handle::connect. The fd is suitable for transferring ownership because
    // it's been obtained by an implementation of IntoRawFd on Handle.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(fd) };
    Ok(ParcelFileDescriptor::new(owned_fd))
}
