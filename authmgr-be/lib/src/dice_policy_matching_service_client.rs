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

//! This module provides a helper function to establish a connection to the
//! `IAuthMgrDICEPolicyMatching` service exposed by AuthMgr BE.
use crate::{
    server::AUTHMGR_POLICY_SERVICE_NAME,
};
use authmgr_dice_policy_matching_aidl::aidl::android::trusty::dice::policy::matching::{
    IAuthMgrDICEPolicyMatching::IAuthMgrDICEPolicyMatching,
};
use service_manager::service_name_to_trusty_c_port;
use log::error;
use rpcbinder::RpcSession;
use tipc::{TipcError};

// TODO: b/395096422 - once `service_manager::wait_for_interface` is optimized for direct
// connections in Trusty in TEE, it is preferable to use that for consistency.
pub fn get_dice_policy_matching_service(
) -> Result<binder::Strong<dyn IAuthMgrDICEPolicyMatching>, TipcError> {
    let port_cstr = service_name_to_trusty_c_port(AUTHMGR_POLICY_SERVICE_NAME).map_err(|e| {
        error!("Could not retrieve the port name for the policy service due to: {:?}", e);
        TipcError::UnknownError
    })?;
    let service: binder::Strong<dyn IAuthMgrDICEPolicyMatching> =
        RpcSession::new().setup_trusty_client(&port_cstr).map_err(|e| {
            error!("Failed to setup client for the authmgr policy matching service: {:?}", e);
            TipcError::UnknownError
        })?;
    Ok(service)
}
