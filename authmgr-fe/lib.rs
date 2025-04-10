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

mod accessor;
#[cfg(not(feature = "authmgrfe_fake_dice_chain"))]
mod dice_handover;

#[cfg(feature = "authmgrfe_fake_dice_chain")]
mod fake_dice_handover;
#[cfg(feature = "authmgrfe_fake_dice_chain")]
use fake_dice_handover as dice_handover;

use alloc::rc::Rc;
use dice_handover::get_dice_handover;
use hwbcc::srv::HwBccService;
use pvmdice::{PvmDice, PvmDiceThreadSafe};
use rpcbinder::RpcServer;
use std::ffi::CStr;
use std::sync::{Arc, Mutex};
use tipc::Uuid;
use tipc::{service_dispatcher, Manager, PortCfg};

pub use accessor::{AuthMgrAccessor, SecurityConfig};

const SECURE_STORAGE_SERVICE_NAME: &str =
    "android.hardware.security.see.storage.ISecureStorage/default";
const SECURE_STORAGE_TARGET_PORT: &CStr = c"com.android.hardware.security.see.storage";
const HWKEY_SERVICE_NAME: &str = "android.hardware.security.see.hwcrypto.IHwCryptoKey/default";
const HWKEY_TARGET_PORT: &CStr = c"com.android.trusty.rust.hwcryptohal.V1";

const HWBCC_PORT: &str = "com.android.trusty.hwbcc";

const PORT_COUNT: usize = 3;
const CONNECTION_COUNT: usize = 6;

const KEYMINT_UUID: Uuid =
    Uuid::new(0x5f902ace, 0x5e5c, 0x4cd8, [0xae, 0x54, 0x87, 0xb8, 0x8c, 0x22, 0xdd, 0xaf]);
const WV_UUID: Uuid =
    Uuid::new(0x19c7289c, 0x5004, 0x4a30, [0xb8, 0x5a, 0x2a, 0x22, 0xa7, 0x6e, 0x63, 0x27]);
const HWBCC_TEST_UUID: Uuid =
    Uuid::new(0x0e109d31, 0x8bbe, 0x47d6, [0xbb, 0x47, 0xe1, 0xdd, 0x08, 0x91, 0x0e, 0x16]);
const HWBCC_RUST_TEST_UUID: Uuid =
    Uuid::new(0x67925337, 0x2c03, 0x49ed, [0x92, 0x40, 0xd5, 0x1b, 0x6f, 0xea, 0x3e, 0x30]);

const PVMDICE_TEST_BUILD_ALLOWED_UUIDS: [Uuid; 4] =
    [KEYMINT_UUID, WV_UUID, HWBCC_TEST_UUID, HWBCC_RUST_TEST_UUID];

const PVMDICE_ALLOWED_UUIDS: [Uuid; 2] = [KEYMINT_UUID, WV_UUID];

fn get_pvmdice_allowed_uuids() -> &'static [Uuid] {
    if cfg!(TEST_BUILD) {
        &PVMDICE_TEST_BUILD_ALLOWED_UUIDS
    } else {
        &PVMDICE_ALLOWED_UUIDS
    }
}

type AuthMgrAccessorService = rpcbinder::RpcServer;

service_dispatcher! {
    pub enum AuthMgrFeDispatcher {
        AuthMgrAccessorService,
        HwBccService,
    }
}

fn add_accessor_to_authmgr_dispatcher(
    dispatcher: &mut AuthMgrFeDispatcher<PORT_COUNT>,
    service_name: &'static str,
    target_port: &'static CStr,
) {
    let accessor_server = RpcServer::new_per_session(move |uuid| {
        Some(
            AuthMgrAccessor::new_binder(service_name, get_security_config(target_port), uuid)
                .as_binder(),
        )
    });
    let serving_port = service_manager::service_name_to_trusty_port(service_name)
        .expect("Port name to be derivable from service name");

    log::info!("Adding {} to authmgr-fe dispatcher on port {}", service_name, &serving_port);

    let service_cfg =
        PortCfg::new(serving_port).expect("Service port should be valid").allow_ta_connect();

    dispatcher
        .add_service(Rc::new(accessor_server), service_cfg)
        .expect("RPC service should add to dispatcher");
}

#[cfg(feature = "authmgrfe_mode_insecure")]
fn get_security_config(target_port: &'static CStr) -> SecurityConfig {
    log::warn!("Using authmgr-fe SecurityConfig::Insecure - no authentication or authorization for trusted services.");
    SecurityConfig::Insecure { target_port }
}

#[cfg(not(feature = "authmgrfe_mode_insecure"))]
fn get_security_config(_target_port: &'static CStr) -> SecurityConfig {
    log::info!("Using authmgr-fe SecurityConfig::Secure.");
    SecurityConfig::Secure
}

pub fn init_and_start_loop() {
    let mut dispatcher =
        AuthMgrFeDispatcher::<PORT_COUNT>::new().expect("Dispatcher creation should not fail");

    let handover = get_dice_handover();
    log::info!(
        "Initializing hwbcc server with PvmDice using handover of size: {} bytes.",
        handover.len()
    );

    let pvmdice = Arc::new(Mutex::new(
        PvmDice::try_new(&handover).expect("Could not create pvmdice service"),
    ));
    let pvmdice_service = HwBccService::new(Rc::new(PvmDiceThreadSafe::new(pvmdice)));

    let pvmdice_port_cfg = PortCfg::new(HWBCC_PORT)
        .expect("PvmDice PortCfg creation to succeed")
        .allow_ta_connect()
        .allowed_uuids(get_pvmdice_allowed_uuids());

    dispatcher
        .add_service(Rc::new(pvmdice_service), pvmdice_port_cfg)
        .expect("PvmDice hwbcc service should be added to dispatcher");

    add_accessor_to_authmgr_dispatcher(
        &mut dispatcher,
        SECURE_STORAGE_SERVICE_NAME,
        SECURE_STORAGE_TARGET_PORT,
    );

    add_accessor_to_authmgr_dispatcher(&mut dispatcher, HWKEY_SERVICE_NAME, HWKEY_TARGET_PORT);

    log::info!("Starting authmgr-fe event loop");

    // We provide a buffer because this Manager is handling buffered and unbuffered services.
    // On construction, the Manager will check if the buffer is sufficient for the configured
    // services.
    Manager::<_, _, PORT_COUNT, CONNECTION_COUNT>::new_with_dispatcher(dispatcher, [0u8; 4096])
        .expect("Service manager should be created")
        .run_event_loop()
        .expect("authmgr-fe event loop should not terminate")
}

#[cfg(test)]
mod tests {
    use super::*;
    use binder::IBinder;
    use test::*;
    use service_manager::*;
    use android_hardware_security_see_storage::aidl::android::hardware::security::see::storage::ISecureStorage::ISecureStorage;

    test::init!();

    #[test]
    fn test_get_secure_storage_binder() {
        let ss: Result<binder::Strong<dyn ISecureStorage>, binder::StatusCode> =
            wait_for_interface(SECURE_STORAGE_SERVICE_NAME);

        assert_ok!(ss.expect("secure storage interface to be resolved").as_binder().ping_binder());
    }
}
