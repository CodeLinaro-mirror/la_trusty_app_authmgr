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

//! Implementation of the IDice Binder service

use binder::Interface;
use dice_aidl::aidl::android::trusty::dice::IDice::{BnDice, IDice};
use dice_aidl::binder;
use hwbcc::srv::{HwBccOps, RequestContext};
use hwbcc::HwBccMode;
use pvmdice::PvmDiceThreadSafe;
use std::sync::Arc;
use tipc::Uuid;

pub(super) struct DiceService {
    pvmdice: Arc<PvmDiceThreadSafe>,
    peer_uuid: Uuid,
}

impl Interface for DiceService {}

impl DiceService {
    /// Creates a new per-session Binder instance for an authorized client connection.
    pub(super) fn new_binder(
        pvmdice: Arc<PvmDiceThreadSafe>,
        peer_uuid: Uuid,
    ) -> binder::Strong<dyn IDice> {
        let service = DiceService { pvmdice, peer_uuid };
        BnDice::new_binder(service, binder::BinderFeatures::default())
    }
}

impl IDice for DiceService {
    fn getDiceChain(&self) -> binder::Result<Vec<u8>> {
        let request_ctx = RequestContext { peer: self.peer_uuid };

        self.pvmdice.get_bcc(&request_ctx, HwBccMode::Release).map_err(|e| {
            let msg = format!("get_bcc failed: {:?}", e);
            binder::Status::new_service_specific_error_str(-1, Some(&msg))
        })
    }

    fn sign(&self, data: &[u8], aad: &[u8]) -> binder::Result<Vec<u8>> {
        let request_ctx = RequestContext { peer: self.peer_uuid };

        self.pvmdice.sign_data(&request_ctx, data, aad, HwBccMode::Release).map_err(|e| {
            let msg = format!("sign_data failed: {:?}", e);
            binder::Status::new_service_specific_error_str(-1, Some(&msg))
        })
    }
}
