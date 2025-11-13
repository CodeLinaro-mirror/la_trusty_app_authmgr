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

//! The implementation of the 'IAuthMgrDICEPolicyMatching' AIDL interface.
use crate::authorization_service::AuthMgrGlobalState;
use alloc::sync::Arc;
use authmgr_be::data_structures::PolicyMatchingResult as AmCorePolicyMatchingResult;
use authmgr_be::error::PolicyMatchingError;
use authmgr_dice_policy_matching_aidl::aidl::android::trusty::dice::policy::matching::{
    ClientMetaData::ClientMetaData,
    Error::Error,
    IAuthMgrDICEPolicyMatching::{BnAuthMgrDICEPolicyMatching, IAuthMgrDICEPolicyMatching},
    PolicyMatchingResult::PolicyMatchingResult,
};
use binder::SpIBinder;
use log::error;
use std::sync::Mutex;

pub struct DICEPolicyMatchingService {
    global_state: Arc<Mutex<AuthMgrGlobalState>>,
}

impl binder::Interface for DICEPolicyMatchingService {}

impl DICEPolicyMatchingService {
    /// Constructor which takes the authmgr global state as an input and returns an instance of this
    /// binder RPC service.
    pub fn new_policy_matching_session(
        global_state: Arc<Mutex<AuthMgrGlobalState>>,
    ) -> Option<SpIBinder> {
        let policy_matching_service = DICEPolicyMatchingService { global_state };
        Some(
            BnAuthMgrDICEPolicyMatching::new_binder(
                policy_matching_service,
                binder::BinderFeatures::default(),
            )
            .as_binder(),
        )
    }
}

impl IAuthMgrDICEPolicyMatching for DICEPolicyMatchingService {
    fn getPolicy(&self, client_seq_num: i64) -> binder::Result<Vec<u8>> {
        let global_state = self.global_state.lock().unwrap();
        global_state.authmgr_core.get_policy(client_seq_num).map_err(|e| {
            error!("Failed to get policy for client seq num: {client_seq_num}, due to: {e:?}");
            errcode_to_binder_err(e)
        })
    }

    fn matchPolicy(
        &self,
        client_seq_num: i64,
        dice_policy: &[u8],
    ) -> binder::Result<PolicyMatchingResult> {
        let global_state = self.global_state.lock().unwrap();
        let result =
            global_state.authmgr_core.match_policy(client_seq_num, dice_policy).map_err(|e| {
                error!("Failed to get policy for client seq num: {client_seq_num}, due to: {e:?}");
                errcode_to_binder_err(e)
            })?;
        let aidl_result = match result {
            AmCorePolicyMatchingResult::Success => PolicyMatchingResult::SUCCESS,
            AmCorePolicyMatchingResult::MatchedNotCurrent => {
                PolicyMatchingResult::MATCHED_NOT_CURRENT
            }
            AmCorePolicyMatchingResult::Failed => PolicyMatchingResult::FAILED,
        };
        Ok(aidl_result)
    }

    fn getClientMetaData(&self, client_seq_num: i64) -> binder::Result<ClientMetaData> {
        let global_state = self.global_state.lock().unwrap();
        let client_metadata =
            global_state.authmgr_core.get_client_metadata(client_seq_num).map_err(|e| {
                error!(
                    "Failed to get metadata for client seq num: {client_seq_num}, due to: {e:?}"
                );
                errcode_to_binder_err(e)
            })?;
        Ok(ClientMetaData {
            instanceIdentifier: client_metadata
                .instance_id
                .try_to_vec()
                .map_err(errcode_to_binder_err)?,
            clientIdentifier: client_metadata.client_id.0,
            isPersistent: client_metadata.is_persistent,
        })
    }
}

/// Convert an AuthMgr `PolicyMatchingError` into a binder error.
pub fn errcode_to_binder_err(err: PolicyMatchingError) -> binder::Status {
    // Translate the internal errors for `Unimplemented` and `InternalError` to their counterparts
    // in binder errors
    match err {
        PolicyMatchingError::ClientSeqNumNotFound => {
            binder::Status::new_service_specific_error(Error::CLIENT_SEQ_NUMBER_NOT_FOUND.0, None)
        }
        PolicyMatchingError::MemoryAllocationFailed(_) => {
            binder::Status::new_service_specific_error(Error::MEMORY_ALLOCATION_FAILED.0, None)
        }
        PolicyMatchingError::InvalidDicePolicy => {
            binder::Status::new_service_specific_error(Error::INVALID_DICE_POLICY.0, None)
        }
        PolicyMatchingError::AuthMgrCommonError(_) | PolicyMatchingError::InternalError => {
            binder::Status::new_exception(binder::ExceptionCode::SERVICE_SPECIFIC, None)
        }
    }
}
