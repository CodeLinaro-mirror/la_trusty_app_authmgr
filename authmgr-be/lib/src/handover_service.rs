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

//! module to support creation of handover services by providing a generic implementation.
use authmgr_be::error::ErrorCode;
use authmgr_handover_aidl::aidl::android::trusty::handover::ITrustedServicesHandover::{
    BnTrustedServicesHandover, ITrustedServicesHandover,
};
use binder::ParcelFileDescriptor;
use log::error;
use rpcbinder::RpcServer;
use service_manager::service_name_to_trusty_c_port;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Weak};
use tipc::raw::{HandleSetWrapper, ToConnect, WorkToDo};
use tipc::{ClientIdentifier, Handle, PortCfg, TipcError, Uuid};
use trusty_std::TryClone;

const ALLOWED_UUIDS: [Uuid; 1] =
    [
        /* authmgr_be uuid */
        Uuid::new(0xf4768956, 0x62d9, 0x4904, [0x95, 0x12, 0x86, 0xdf, 0x36, 0x0d, 0x8d, 0x50]),
    ];

pub struct HandoverService {
    handle_set: Weak<HandleSetWrapper<RpcServer>>,
    trusted_service: Arc<RpcServer>,
    service_port_config: PortCfg,
}

impl HandoverService {
    pub fn new_handover_session(
        _client_id: ClientIdentifier,
        // Handleset is a weak reference to avoid potential cyclic references
        handle_set: Weak<HandleSetWrapper<RpcServer>>,
        trusted_service: Arc<RpcServer>,
        service_port_config: PortCfg,
    ) -> binder::Strong<dyn ITrustedServicesHandover> {
        let handover_service = Self { handle_set, trusted_service, service_port_config };
        BnTrustedServicesHandover::new_binder(handover_service, binder::BinderFeatures::default())
    }
}

impl binder::Interface for HandoverService {}

impl ITrustedServicesHandover for HandoverService {
    fn handoverConnection(
        &self,
        fd: &ParcelFileDescriptor,
        client_seq_num: i64,
    ) -> binder::Result<()> {
        let raw_fd = fd.as_raw_fd();
        let handle = Handle::from_raw(raw_fd).map_err(|e| {
            error!("Failed to create the handle from the raw fd: {:?}.", e);
            binder::Status::new_exception_str(
                binder::ExceptionCode::ILLEGAL_ARGUMENT,
                Some("Could not create the handle from the raw fd."),
            )
        })?;
        let dup_handle = handle.try_clone().map_err(|e| {
            error!("Failed to clone the handle: {:?}", e);
            binder::Status::new_service_specific_error(
                ErrorCode::InternalError as i32,
                Some(c"Failed to clone the handle."),
            )
        })?;
        let port_config = self.service_port_config.try_clone().map_err(|e| {
            error!("Failed to clone the port config: {:?}", e);
            binder::Status::new_service_specific_error(
                ErrorCode::MemoryAllocationFailed as i32,
                Some(c"Failed to clone the port config."),
            )
        })?;
        // Prevent the destructor of the handle from calling because it will be closed by the Parcel
        // File Descriptor which owns it.
        core::mem::forget(handle);
        let to_connect = ToConnect::new(
            dup_handle,
            Arc::clone(&self.trusted_service),
            port_config,
            client_seq_num,
        );
        self.handle_set
            .upgrade()
            .ok_or(binder::Status::new_exception_str(
                binder::ExceptionCode::ILLEGAL_ARGUMENT,
                Some("Failed to get the handle set."),
            ))?
            .add_work(WorkToDo::Connect(to_connect));
        Ok(())
    }
}

pub fn default_handover_port_config(handover_service_name: &str) -> Result<PortCfg, TipcError> {
    Ok(PortCfg::new_raw(service_name_to_trusty_c_port(handover_service_name).map_err(|e| {
        error!("Failed to construct the handover port name: {:?}", e);
        TipcError::UnknownError
    })?)
    .allow_ta_connect()
    .allowed_uuids(&ALLOWED_UUIDS))
}
