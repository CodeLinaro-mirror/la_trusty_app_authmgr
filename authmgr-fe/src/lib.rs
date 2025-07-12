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
mod authorization;
mod error;

#[cfg(not(feature = "authmgrfe_fake_dice_chain"))]
mod dice_handover;

#[cfg(feature = "authmgrfe_fake_dice_chain")]
mod fake_dice_handover;
#[cfg(feature = "authmgrfe_fake_dice_chain")]
use fake_dice_handover as dice_handover;

use crate::authorization::{authenticate_pvm, get_authmgr_fe};
use crate::error::AuthMgrFeTrustyError;
use alloc::rc::Rc;
use dice_handover::get_dice_handover;
use hwbcc::srv::HwBccService;
use pvmdice::{PvmDice, PvmDiceThreadSafe};
use rpcbinder::RpcServer;
use std::ffi::CStr;
use std::sync::{Arc, Mutex};
use tipc::{service_dispatcher, Manager, PortCfg};
use tipc::{ClientIdentifier, Uuid};

pub use accessor::{AuthMgrAccessor, SecurityConfig};

const SECURE_STORAGE_SERVICE_NAME: &str =
    "android.hardware.security.see.storage.ISecureStorage/default";
const SECURE_STORAGE_TARGET_PORT: &CStr = c"com.android.hardware.security.see.storage";
const HWKEY_SERVICE_NAME: &str = "android.hardware.security.see.hwcrypto.IHwCryptoKey/default";
const HWKEY_TARGET_PORT: &CStr = c"com.android.trusty.rust.hwcryptohal.V1";
const HELLO_WORLD_SERVICE: &str = "android.hardware.security.IHelloWorld/default";

const HWBCC_PORT: &str = "com.android.trusty.hwbcc";

// The IHelloWorld service only exists in secure mode as its purpose is to test
// the e2e AuthMgr protocol.
#[cfg(not(feature = "authmgrfe_mode_insecure"))]
const PORT_COUNT: usize = 4;
#[cfg(feature = "authmgrfe_mode_insecure")]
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
    security_config: SecurityConfig,
) -> Result<(), AuthMgrFeTrustyError> {
    let accessor_server = RpcServer::new_per_session(move |client_id| {
        let uuid = match client_id {
            ClientIdentifier::UUID(uuid) => uuid,
            _ => {
                log::error!("Expected a Uuid as client id, got: {:?}", client_id);
                return None;
            }
        };
        Some(AuthMgrAccessor::new_binder(service_name, security_config.clone(), uuid).as_binder())
    });
    let serving_port = service_manager::service_name_to_trusty_port(service_name)?;

    log::info!("Adding {} to authmgr-fe dispatcher on port {}", service_name, &serving_port);

    let service_cfg = PortCfg::new(serving_port)?.allow_ta_connect();

    dispatcher.add_service(Rc::new(accessor_server), service_cfg)?;

    Ok(())
}

pub fn init_and_start_loop() -> Result<(), AuthMgrFeTrustyError> {
    let mut dispatcher = AuthMgrFeDispatcher::<PORT_COUNT>::new()?;

    let handover = get_dice_handover();
    log::info!(
        "Initializing hwbcc server with PvmDice using handover of size: {} bytes.",
        handover.len()
    );

    let pvmdice = Arc::new(Mutex::new(PvmDice::try_new(&handover)?));
    let pvmdice_service = HwBccService::new(Rc::new(PvmDiceThreadSafe::new(Arc::clone(&pvmdice))));

    let pvmdice_port_cfg =
        PortCfg::new(HWBCC_PORT)?.allow_ta_connect().allowed_uuids(get_pvmdice_allowed_uuids());

    dispatcher.add_service(Rc::new(pvmdice_service), pvmdice_port_cfg)?;

    if cfg!(feature = "authmgrfe_mode_insecure") {
        let _ = add_accessor_to_authmgr_dispatcher(
            &mut dispatcher,
            SECURE_STORAGE_SERVICE_NAME,
            SecurityConfig::Insecure { target_port: SECURE_STORAGE_TARGET_PORT },
        )?;

        let _ = add_accessor_to_authmgr_dispatcher(
            &mut dispatcher,
            HWKEY_SERVICE_NAME,
            SecurityConfig::Insecure { target_port: HWKEY_TARGET_PORT },
        )?;
    } else {
        let authmgr = Arc::new(Mutex::new(get_authmgr_fe()?));

        if cfg!(feature = "authmgrfe_lazy_phase_1") {
            log::info!(
                "authmgr protocol phase 1 deferred because lazy pVM authentication was configured."
            );
        } else {
            authenticate_pvm(&mut authmgr.lock().unwrap(), &pvmdice.lock().unwrap())?;
        }

        let _ = add_accessor_to_authmgr_dispatcher(
            &mut dispatcher,
            SECURE_STORAGE_SERVICE_NAME,
            SecurityConfig::Secure { authmgr: Arc::clone(&authmgr), pvmdice: Arc::clone(&pvmdice) },
        )?;

        let _ = add_accessor_to_authmgr_dispatcher(
            &mut dispatcher,
            HWKEY_SERVICE_NAME,
            SecurityConfig::Secure { authmgr: Arc::clone(&authmgr), pvmdice: Arc::clone(&pvmdice) },
        )?;

        let _ = add_accessor_to_authmgr_dispatcher(
            &mut dispatcher,
            HELLO_WORLD_SERVICE,
            SecurityConfig::Secure { authmgr: Arc::clone(&authmgr), pvmdice: Arc::clone(&pvmdice) },
        )?;
    }

    log::info!("Starting authmgr-fe event loop");

    // We provide a buffer because this Manager is handling buffered and unbuffered services.
    // On construction, the Manager will check if the buffer is sufficient for the configured
    // services.
    Ok(Manager::<_, _, PORT_COUNT, CONNECTION_COUNT>::new_with_dispatcher(dispatcher, [0u8; 4096])?
        .run_event_loop()?)
}

// Since tests are compiled conditionally, it's expected that
// some imports are unused for certain builds.
#[allow(unused_imports)]
#[cfg(test)]
mod tests {
    use super::*;
    use binder::IBinder;
    use service_manager::*;
    use test::*;
    use android_hardware_security_see_hwcrypto::aidl::android::hardware::security::see::hwcrypto::IHwCryptoKey::IHwCryptoKey;
    use hello_world_trusted_aidl::aidl::android::trusty::trustedhal::IHelloWorld::IHelloWorld;

    test::init!();

    #[cfg(feature = "authmgrfe_mode_insecure")]
    #[test]
    fn test_get_hwcrypto_binder_insecure_mode() {
        let hwcrypto: binder::Strong<dyn IHwCryptoKey> =
            assert_ok!(wait_for_interface(HWKEY_SERVICE_NAME));

        assert_ok!(hwcrypto.as_binder().ping_binder());
    }

    #[cfg(not(feature = "authmgrfe_mode_insecure"))]
    #[test]
    fn test_get_hello_world() {
        let hello: binder::Strong<dyn IHelloWorld> =
            assert_ok!(wait_for_interface(HELLO_WORLD_SERVICE));

        assert_ok!(hello.as_binder().ping_binder());
    }
}
