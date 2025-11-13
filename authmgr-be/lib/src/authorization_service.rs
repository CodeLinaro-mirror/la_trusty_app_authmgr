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

//! The implementation of the `IAuthMgrAuthorization` AIDL interface.
#![allow(dead_code)]
use android_hardware_security_see_authmgr::aidl::android::hardware::security::see::authmgr::{
    DiceLeafArtifacts::DiceLeafArtifacts,
    DicePolicy::DicePolicy,
    ExplicitKeyDiceCertChain::ExplicitKeyDiceCertChain,
    IAuthMgrAuthorization::{BnAuthMgrAuthorization, IAuthMgrAuthorization},
    SignedConnectionRequest::SignedConnectionRequest,
};
use android_hardware_security_see_authmgr::binder;
use authmgr_be::{
    am_err,
    authorization::AuthMgrBE,
    data_structures::{ConnectionAuthState, MemoryLimits},
    error::{Error, ErrorCode},
    traits::{Device, PersistentStorage, RawConnection, RpcConnection, Storage, WriteMode},
};
use authmgr_be_storage_impl::{ISecureStorage, SecureStorage, DEFAULT_SECURE_STORAGE_SERVICE_NAME};
use authmgr_common::{
    signed_connection_request::{Challenge, TransportID, AUTHMGR_BE_TRANSPORT_ID},
    Token,
};
use authmgr_handover_aidl::aidl::android::trusty::handover::ITrustedServicesHandover::ITrustedServicesHandover;
use binder::ParcelFileDescriptor;
use binder::SpIBinder;
use binder::Strong;
use log::{debug, error, info, warn};
use rpcbinder::{FileDescriptorTransportMode, RpcSession};
use service_manager::{service_name_to_trusty_c_port, wait_for_interface, HANDOVER_SERVICE_PREFIX};
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::Mutex;
use storage::{OpenMode, Port, SecureFile, Session};
use system_state::{ProvisioningAllowedFlagValues, SystemState, SystemStateFlag};
use tipc::{ClientIdentifier, Handle};

/// Represents a per-session RPC binder object which implements the `IAuthMgrAuthorization`
/// interface. This encapsulates the connection information as well as the global state of the
/// AuthMgr Authorization service.
/// `global_state` is shared across the all the binder RPC root objects of
///  `AuthMgrAuthorizationRPCService` and the AuthMgr main service of this TA.
/// `connection_information` is shared across multiple binder RPC sessions of the samme connection.
/// Therefore, we are not locking both mutexes together. In the usage of both mutexes (which is
/// in the below implementation of `AuthMgrAuthorizationRPCService`, the locks on them should be
/// grabbed in the same order as they are ordered in the struct below.
pub struct AuthMgrAuthorizationRPCService {
    global_state: Arc<Mutex<AuthMgrGlobalState>>,
    connection_information: Arc<Mutex<RpcConnectionInformation>>,
}

impl binder::Interface for AuthMgrAuthorizationRPCService {}

impl AuthMgrAuthorizationRPCService {
    pub fn new_authorization_session(
        client_id: ClientIdentifier,
        global_state: Arc<Mutex<AuthMgrGlobalState>>,
    ) -> Option<SpIBinder> {
        let vm_id = match client_id.try_ffa_vm_id() {
            Ok(vm_id) => vm_id,
            Err(e) => {
                error!(
                    "could not retrieve ffa vm-id from the given client identifier: {:?},
                 due to: {:?}",
                    client_id, e
                );
                return None;
            }
        };
        debug!("Accepted AuthMgr BE RPC connection from vm_id: {vm_id:?}.");

        let connection_information =
            RpcConnectionInformation::new(vm_id, ConnectionAuthState::None);
        let authmgr_authorization = AuthMgrAuthorizationRPCService {
            global_state,
            connection_information: Arc::new(Mutex::new(connection_information)),
        };
        Some(
            BnAuthMgrAuthorization::new_binder(
                authmgr_authorization,
                binder::BinderFeatures::default(),
            )
            .as_binder(),
        )
    }
}

impl Drop for AuthMgrAuthorizationRPCService {
    fn drop(&mut self) {
        let mut global_state = self.global_state.lock().unwrap();
        let mut connection_info = self.connection_information.lock().unwrap();
        let _ = global_state
            .authmgr_core
            .clear_cache_upon_main_connection_close(&mut *connection_info)
            .map_err(|e| {
                error!("Failed to clear cache: {e:?}");
                errcode_to_binder_err(e.0)
            });
    }
}

impl IAuthMgrAuthorization for AuthMgrAuthorizationRPCService {
    fn initAuthentication(
        &self,
        dice_cert_chain: &ExplicitKeyDiceCertChain,
        instance_id: Option<&[u8]>,
    ) -> binder::Result<Challenge> {
        let mut global_state = self.global_state.lock().unwrap();
        let mut connection_info = self.connection_information.lock().unwrap();
        global_state
            .authmgr_core
            .init_authentication(&mut *connection_info, &dice_cert_chain.diceCertChain, instance_id)
            .map_err(|e| {
                error!("Failed step 1 of phase 1: {e:?}");
                errcode_to_binder_err(e.0)
            })
    }

    fn completeAuthentication(
        &self,
        signed_response: &SignedConnectionRequest,
        dice_policy: &DicePolicy,
    ) -> binder::Result<()> {
        let mut global_state = self.global_state.lock().unwrap();
        let mut connection_info = self.connection_information.lock().unwrap();
        global_state
            .authmgr_core
            .complete_authentication(
                &mut *connection_info,
                &signed_response.signedConnectionRequest,
                &dice_policy.dicePolicy,
            )
            .map_err(|e| {
                error!("Failed step 2 of phase 1: {e:?}");
                errcode_to_binder_err(e.0)
            })
    }

    fn authorizeAndConnectClientToTrustedService(
        &self,
        client_id: &[u8],
        service_name: &str,
        token: &Token,
        client_dice_artifacts: &DiceLeafArtifacts,
    ) -> binder::Result<()> {
        info!("Attempting to authorize and connect client {client_id:02x?} to {service_name}");
        let mut global_state = self.global_state.lock().unwrap();
        let mut connection_info = self.connection_information.lock().unwrap();
        global_state
            .authmgr_core
            .authorize_and_connect_client_to_trusted_service(
                &mut *connection_info,
                client_id,
                service_name,
                *token,
                &client_dice_artifacts.diceLeaf.diceChainEntry,
                &client_dice_artifacts.diceLeafPolicy.dicePolicy,
            )
            .inspect(|_| {
                info!(
                    "Successfully authorized and connected client {client_id:02x?} to {service_name}"
                );
            })
            .map_err(|e| {
                error!("Failed step 2 of phase 1: {e:?}");
                errcode_to_binder_err(e.0)
            })
    }
}

/// Convert an AuthMgr ErrorCode into a binder error.
pub fn errcode_to_binder_err(err: ErrorCode) -> binder::Status {
    // Translate the internal errors for `Unimplemented` and `InternalError` to their counterparts
    // in binder errors
    match err {
        ErrorCode::Unimplemented => {
            binder::Status::new_exception(binder::ExceptionCode::UNSUPPORTED_OPERATION, None)
        }
        ErrorCode::InternalError => {
            binder::Status::new_exception(binder::ExceptionCode::SERVICE_SPECIFIC, None)
        }
        _ => binder::Status::new_service_specific_error(err as i32, None),
    }
}

/// The global state that needs to be maintained by the AuthMgr service.
pub struct AuthMgrGlobalState {
    pub authmgr_core: AuthMgrBE,
}

impl AuthMgrGlobalState {
    pub fn new() -> Result<Self, Error> {
        // TODO: Here we use the default constants in the reference implementation. These should be
        // adjusted appropriately.
        let memory_limits = MemoryLimits::default();

        let authmgr_core = AuthMgrBE::new(
            authmgr_be_impl::crypto_trait_impls(),
            Box::new(DeviceInformation::new()?),
            // TODO b/404865387: Deletion of the test vms is yet to be implemented.
            Box::new(SecureStorage::new(&get_secure_storage_binder()?)?),
            memory_limits,
        )?;

        Ok(AuthMgrGlobalState { authmgr_core })
    }
}

pub struct RpcConnectionInformation {
    transport_id: TransportID,
    connection_state: ConnectionAuthState,
}

impl RpcConnectionInformation {
    /// Constructor
    pub fn new(transport_id: TransportID, connection_state: ConnectionAuthState) -> Self {
        RpcConnectionInformation { transport_id, connection_state }
    }
}

impl RpcConnection for RpcConnectionInformation {
    fn get_peer_transport_id(&self) -> Result<TransportID, Error> {
        Ok(self.transport_id)
    }

    fn set_current_auth_state(&mut self, auth_state: ConnectionAuthState) {
        self.connection_state = auth_state;
    }

    fn current_auth_state(&self) -> Result<&ConnectionAuthState, Error> {
        Ok(&self.connection_state)
    }

    fn current_mut_auth_state(&mut self) -> Result<&mut ConnectionAuthState, Error> {
        Ok(&mut self.connection_state)
    }
}

pub struct RawConnectionInformation {
    // Raw file descriptor
    handle: Handle,
    peer_transport_id: TransportID,
}

impl RawConnectionInformation {
    /// Constructor
    pub fn new(handle: Handle, peer_transport_id: TransportID) -> Self {
        RawConnectionInformation { handle, peer_transport_id }
    }
}

impl RawConnection for RawConnectionInformation {
    fn get_peer_transport_id(&self) -> Result<TransportID, Error> {
        Ok(self.peer_transport_id)
    }

    fn into_raw_fd(self: Box<Self>) -> i32 {
        let fd = self.handle.as_raw_fd();
        // Prevent the destructor of the handle from being called
        core::mem::forget(self.handle);
        fd
    }
}

#[derive(Default)]
struct DeviceInformation;

impl DeviceInformation {
    fn new() -> Result<Self, Error> {
        Ok(Self)
    }
}

impl Device for DeviceInformation {
    fn get_self_transport_id(&self) -> Result<TransportID, Error> {
        // Current authmgr protocol only supports a single hardcoded transport id
        Ok(AUTHMGR_BE_TRANSPORT_ID)
    }

    fn handover_client_connection(
        &self,
        service_name: &str,
        client_seq_number: i64,
        client_conn_handle: Box<dyn RawConnection>,
        _is_persistent: bool,
    ) -> Result<(), Error> {
        // TODO: We may be able to retrieve an already setup RPC session to a trusted service from
        // the cache
        let handover_service_port_name_len = service_name.len() + HANDOVER_SERVICE_PREFIX.len();
        let mut handover_service_port_name = String::new();
        handover_service_port_name.try_reserve(handover_service_port_name_len)?;
        handover_service_port_name.push_str(HANDOVER_SERVICE_PREFIX);
        handover_service_port_name.push_str(service_name);
        let updated_handover_service_port_name =
            service_name_to_trusty_c_port(&handover_service_port_name).map_err(|_| {
                am_err!(InternalError, "Failed to retrieve the handover port name.")
            })?;
        let rpc_session = RpcSession::new();
        rpc_session.set_file_descriptor_transport_mode(FileDescriptorTransportMode::Trusty);
        let rpc_session: Strong<dyn ITrustedServicesHandover> =
            rpc_session.setup_trusty_client(&updated_handover_service_port_name).map_err(|_e| {
                am_err!(
                    ConnectionHandoverFailed,
                    "Failed to setup connection to the handover service."
                )
            })?;

        let raw_fd: i32 = client_conn_handle.into_raw_fd();
        // SAFETY: As specified in the definition of the `RawConnection` trait (in system/see/
        // authmgr/authmgr-be/src/traits.rs), `RawConnection` trait object should have the ownership
        // of the underlying file descriptor. Therefore, the `raw_fd` passed into the `from_raw_fd`
        // is an owned file descriptor.
        let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let fd = ParcelFileDescriptor::new(owned_fd);
        rpc_session.handoverConnection(&fd, client_seq_number).map_err(|_e| {
            am_err!(ConnectionHandoverFailed, "Failed to handover the connection.")
        })?;
        Ok(())
    }

    /// Return true if TEE  is in the factory provisioning stage.
    fn is_factory_provisioning_allowed(&self) -> Result<bool, Error> {
        let system_state = SystemState::try_connect().map_err(|e| {
            am_err!(
                InternalError,
                "Failed to connect to the system state server to retrieve provisioning state: {:?}",
                e
            )
        })?;
        let flag: ProvisioningAllowedFlagValues = system_state
            .get_flag(SystemStateFlag::ProvisioningAllowed)
            .map_err(|e| {
                am_err!(
                    InternalError,
                    "Failed to retrieve provisioning allowed system state flag: {:?}",
                    e
                )
            })?
            .try_into()
            .map_err(|_e| {
                am_err!(
                    InternalError,
                    "Failed to convert system state flag into provisioning allowed flag values"
                )
            })?;
        Ok(matches!(flag, ProvisioningAllowedFlagValues::ProvisioningAllowed))
    }
}

fn get_secure_storage_binder() -> Result<Strong<dyn ISecureStorage>, Error> {
    let storage_binder = wait_for_interface(DEFAULT_SECURE_STORAGE_SERVICE_NAME)
        .map_err(|e| am_err!(InternalError, "error in obtaining the storage binder: {:?}", e))?;
    Ok(storage_binder)
}

struct TrustyPersistentStorage {
    session: Arc<Mutex<Session>>,
}

impl TrustyPersistentStorage {
    fn new() -> Result<Self, Error> {
        let session = Session::new(Port::TamperDetectEarlyAccess, true).map_err(|e| {
            am_err!(InternalError, "error in creating a secure storage session: {:?}", e)
        })?;
        Ok(TrustyPersistentStorage { session: Arc::new(Mutex::new(session)) })
    }
}

fn open_existing_file(
    session: &mut Session,
    file_path: &str,
    open_mode: OpenMode,
) -> Result<Option<SecureFile>, Error> {
    session.open_file(file_path, open_mode).map_or_else(
        |e| {
            if let storage::Error::Code(trusty_sys::Error::NotFound) = e {
                Ok(None)
            } else if let storage::Error::Code(trusty_sys::Error::ChannelClosed) = e {
                // TODO: This is a temporary fix, until storage client is fixed. This is added only
                // to the open_existing_file path because that is the first call path to storage.
                warn!("Storage returned ChannelClosed. Re-establishing the session.");
                let new_session =
                    Session::new(Port::TamperDetectEarlyAccess, true).map_err(|e| {
                        am_err!(
                            InternalError,
                            "error in re-creating a secure storage session: {:?}",
                            e
                        )
                    })?;
                *session = new_session;
                session.open_file(file_path, open_mode).map_or_else(
                    |e| {
                        if let storage::Error::Code(trusty_sys::Error::NotFound) = e {
                            Ok(None)
                        } else {
                            Err(am_err!(
                                InternalError,
                                "error in opening the file: {:?}, due to: {:?}",
                                file_path,
                                e
                            ))
                        }
                    },
                    |file| Ok(Some(file)),
                )
            } else {
                Err(am_err!(
                    InternalError,
                    "error in opening the file: {:?}, due to: {:?}",
                    file_path,
                    e
                ))
            }
        },
        |file| Ok(Some(file)),
    )
}

fn open_new_file(session: &mut Session, file_path: &str) -> Result<SecureFile, Error> {
    session.open_file(file_path, OpenMode::CreateExclusive).map_err(|e| {
        if let storage::Error::Code(trusty_sys::Error::AlreadyExists) = e {
            am_err!(InternalError, "storage already exists in the given file path: {:?}", file_path)
        } else {
            am_err!(InternalError, "error in opening the file: {:?}", e)
        }
    })
}

impl Storage for TrustyPersistentStorage {
    fn read(&self, file_path: &str) -> Result<Option<Vec<u8>>, Error> {
        let mut session = self.session.lock().unwrap();
        match open_existing_file(&mut session, file_path, OpenMode::Open)? {
            Some(file) => {
                let file_size = session.get_size(&file).map_err(|e| {
                    am_err!(InternalError, "error in getting the file size: {:?}", e)
                })?;
                let mut buffer = Vec::<u8>::new();
                buffer.try_reserve(file_size)?;
                for _i in 0..file_size {
                    buffer.push(0u8);
                }
                let content = session
                    .read_all(&file, &mut buffer)
                    .map_err(|e| am_err!(InternalError, "error in reading the file: {:?}", e))?;
                let file_content_size = content.len();
                buffer.truncate(file_content_size);
                Ok(Some(buffer))
            }
            None => Ok(None),
        }
    }

    fn write(&mut self, file_path: &str, data: &[u8], write_mode: WriteMode) -> Result<(), Error> {
        let mut session = self.session.lock().unwrap();
        let mut file = match write_mode {
            WriteMode::CreateExclusive => open_new_file(&mut session, file_path)?,
            WriteMode::OverwriteExisting => {
                match open_existing_file(&mut session, file_path, OpenMode::TruncateExisting)? {
                    Some(file) => file,
                    None => {
                        return Err(am_err!(
                            InternalError,
                            "storage does not exist in the given file path: {:?}",
                            file_path
                        ))
                    }
                }
            }
        };
        session
            .write_all(&mut file, data)
            .map_err(|e| am_err!(InternalError, "error in writing to the file: {:?}", e))
    }
}

impl PersistentStorage for TrustyPersistentStorage {}
