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

//! Unit tests for AuthMgr BE
use crate::server::{AuthMgrMessage, AUTHMGR_SERVICE_NAME};
use alloc::vec::Vec;
use android_hardware_security_see_authmgr::aidl::android::hardware::security::see::authmgr::{
    DiceChainEntry::DiceChainEntry as AidlDiceChainEntry, DiceLeafArtifacts::DiceLeafArtifacts,
    DicePolicy::DicePolicy, Error::Error, ExplicitKeyDiceCertChain::ExplicitKeyDiceCertChain,
    IAuthMgrAuthorization::IAuthMgrAuthorization, SignedConnectionRequest::SignedConnectionRequest,
};
use android_hardware_security_see_hwcrypto::aidl::android::hardware::security::see::hwcrypto::IHwCryptoKey::IHwCryptoKey;
use authgraph_boringssl::{BoringEcDsa, BoringRng};
use authgraph_core::key::{CertChain, DiceChainEntry, EcSignKey};
use authgraph_core::traits::Rng;
use authgraph_core_test::{
    create_dice_cert_chain_for_guest_os, create_dice_leaf_cert, TEST_OS_COMPONENT_NAME,
};
use authmgr_common::{
    signed_connection_request::{
        Challenge, ConnectionRequest, TEMP_AUTHMGR_BE_TRANSPORT_ID, TEMP_AUTHMGR_FE_TRANSPORT_ID,
    },
    Token, CMD_RAW, CMD_RPC, TOKEN_LENGTH,
};
use authmgr_common_util::{
    get_constraint_spec_for_static_trusty_ta, get_constraints_spec_for_trusty_vm,
    policy_for_dice_node,
};
use binder::Strong;
use coset::CborSerializable;
use authmgr_dice_policy_matching_aidl::aidl::android::trusty::dice::policy::matching::{
    PolicyMatchingResult::PolicyMatchingResult,
};
use hello_world_trusted_aidl::aidl::android::trusty::trustedhal::{
    IHelloWorld::IHelloWorld,
};
use rpcbinder::RpcSession;
use service_manager::{service_name_to_trusty_c_port};
use std::ffi::CString;
use std::os::fd::IntoRawFd;
use test::assert_ok;
use tipc::{Deserialize, Handle, Serialize, Serializer, TipcError};
use trusty_std::alloc::TryAllocFrom;

// Note: Test vms are created as persistent VMs and they are deleted upon reboot of AuthMgr-BE
// (with trusty-locked-status = true). Therefore, we need to use a different instance hash
// (instance id) for each test vm context "stored" in AuthMgrBE storage, in order to avoid multiple
// tests interfering with each other.

// TODO: b/432561840 - apply the refactoring listed in this parent bug.

// TODO: b/428305572 - we use this simple internal AIDL service to test the AuthMgr connection
// handover. This should be replaced by a vendor stable trusted service like HWCrypto.
const HELLO_WORLD_TRUSTED_SERVICE_NAME: &str = "android.trusty.IHelloWorld/default";

const HWCRYPTO_TRUSTED_SERVICE_NAME: &str =
    "android.hardware.security.see.hwcrypto.IHwCryptoKey/default";

test::init!();

#[test]
fn test_authmgr_connection() {
    assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
}

#[test]
fn test_authmgr_rpc_command() {
    // Test the AuthMgr Init Service by sending just CMD_RPC over the connection, expect success.

    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
}

#[test]
fn test_authmgr_rpc_command_with_session_setup() {
    // Test the AuthMgr Init Service by sending CMD_RPC over the connection and then setting
    // up session, expect success.

    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let _rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
}

#[test]
fn test_authmgr_init_auth_ok() {
    // Test the IAuthMgrAuthorization AIDL interface - initAuthentication, expect success.
    // Connect and send message indicating the intent to connect to the RPC service

    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (_signing_key, _cdi_values, cert_chain) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session
        .initAuthentication(&ExplicitKeyDiceCertChain { diceCertChain: cert_chain }, None);
    let _challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");
}

#[test]
fn test_authmgr_init_auth_with_invalid_dice_chain() {
    // Test the IAuthMgrAuthorization AIDL interface - initAuthentication with an invalid
    // DICE chain, expect error.
    // Connect and send message indicating the intent to connect to the RPC service
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );

    let result_init_auth = rpc_session
        .initAuthentication(&ExplicitKeyDiceCertChain { diceCertChain: Vec::<u8>::new() }, None);
    let expected_err =
        binder::Status::new_service_specific_error(Error::INVALID_DICE_CERT_CHAIN.0, None);
    assert_eq!(result_init_auth.err(), Some(expected_err));
}

#[test]
fn test_authmgr_init_auth_no_instance_id() {
    // Test the IAuthMgrAuthorization AIDL interface - initAuthentication with no instance id,
    // expect error.
    // Connect and send message indicating the intent to connect to the RPC service
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) without instance hash
    let (_signing_key, _cdi_values, cert_chain) = create_dice_cert_chain_for_guest_os(None, 1);
    let result_init_auth = rpc_session
        .initAuthentication(&ExplicitKeyDiceCertChain { diceCertChain: cert_chain }, None);
    // Expect error because the instance hash is neither in the DICE chain nor provided externally
    let expected_err =
        binder::Status::new_service_specific_error(Error::INVALID_INSTANCE_IDENTIFIER.0, None);
    assert_eq!(result_init_auth.err(), Some(expected_err));
}

#[test]
fn test_authmgr_duplicate_init_auth_with_same_vm_id() {
    // Test the IAuthMgrAuthorization AIDL interface - with two calls to initAuthentication, from
    // the same transport id (i.e. VM-ID), expect error.
    // Connect and send message indicating the intent to connect to the RPC service
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (_signing_key, _cdi_values, cert_chain) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session
        .initAuthentication(&ExplicitKeyDiceCertChain { diceCertChain: cert_chain.clone() }, None);
    let _challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let result_init_auth2 = rpc_session
        .initAuthentication(&ExplicitKeyDiceCertChain { diceCertChain: cert_chain }, None);
    let expected_err =
        binder::Status::new_service_specific_error(Error::AUTHENTICATION_ALREADY_STARTED.0, None);
    assert_eq!(result_init_auth2.err(), Some(expected_err));
}

#[test]
fn test_authmgr_duplicate_init_auth_with_same_vm_id_after_cache_cleanup() {
    // Test the IAuthMgrAuthorization AIDL interface - with two calls to initAuthentication, from
    // the same transport id (i.e. VM-ID), but after cache cleanup triggered by closing the initial
    // connection, expect success.
    // Connect and send message indicating the intent to connect to the RPC service
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (_signing_key, _cdi_values, cert_chain) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session
        .initAuthentication(&ExplicitKeyDiceCertChain { diceCertChain: cert_chain.clone() }, None);
    let _challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");
    // Drop the first connection to trigger cache cleanup
    core::mem::drop(conn_rpc);

    // Setup a new connection
    let conn_rpc_2 =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    assert_ok!(conn_rpc_2.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb_authmgr_2 = || {
        let fd = conn_rpc_2.as_raw_fd();
        Some(fd)
    };

    // Setup RPC connection to the AuthMgr service and execute step 1 of phase 1
    let rpc_session_2 = RpcSession::new();
    let rpc_session_2: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session_2.setup_preconnected_client(cb_authmgr_2),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );

    let result_init_auth2 = rpc_session_2
        .initAuthentication(&ExplicitKeyDiceCertChain { diceCertChain: cert_chain }, None);
    let _challenge = assert_ok!(result_init_auth2);
}

#[test]
fn test_authmgr_complete_auth_ok() {
    // Test the IAuthMgrAuthorization AIDL interface - completeAuthentication, expect success.
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (signing_key, _cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );
    // Create a DICE policy
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes, constraint_spec),
        "Failed to building policy for pvm"
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    assert_ok!(result_complete_auth);
}

#[test]
fn test_authmgr_duplicate_init_auth_on_authenticated_connection() {
    // Test the IAuthMgrAuthorization AIDL interface - with two calls to initAuthentication, over
    // an already authenticated connection, expect error.
    // Connect and send message indicating the intent to connect to the RPC service
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (signing_key, _cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );
    // Create a DICE policy
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes, constraint_spec),
        "Failed to building policy for pvm"
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    assert_ok!(result_complete_auth);

    // Invoke step 1 of phase 1 of the protocol over the same connection**
    let result_init_auth2 = rpc_session
        .initAuthentication(&ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes }, None);
    let expected_err =
        binder::Status::new_service_specific_error(Error::INSTANCE_ALREADY_AUTHENTICATED.0, None);
    assert_eq!(result_init_auth2.err(), Some(expected_err));
}

#[test]
fn test_authmgr_duplicate_init_auth_with_same_instance_id_of_authenticatd_vm_on_new_connection() {
    // Test the IAuthMgrAuthorization AIDL interface - with two calls to initAuthentication, using
    // the same instance id of an authenticated pvm, over a new connection, expect error.
    // Connect and send message indicating the intent to connect to the RPC service
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (signing_key, _cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );
    // Create a DICE policy
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes, constraint_spec),
        "Failed to building policy for pvm"
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    assert_ok!(result_complete_auth);

    // Invoke step 1 of phase 1 of the protocol over a different connection**
    let conn_rpc_2 = assert_ok!(Handle::connect(&get_authmgr_port_name()));
    assert_ok!(conn_rpc_2.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb_authmgr_2 = || {
        let fd = conn_rpc_2.as_raw_fd();
        Some(fd)
    };

    // Setup RPC connection to the AuthMgr service and execute step 1 of phase 1
    let rpc_session_2 = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session_2.setup_preconnected_client(cb_authmgr_2),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );

    let result_init_auth2 = rpc_session
        .initAuthentication(&ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes }, None);
    let expected_err =
        binder::Status::new_service_specific_error(Error::INSTANCE_ALREADY_AUTHENTICATED.0, None);
    assert_eq!(result_init_auth2.err(), Some(expected_err));
}

#[test]
fn test_authmgr_duplicate_init_auth_with_diff_instance_ids_same_vm_id_of_authenticatd_vm_on_new_connection(
) {
    // Test the IAuthMgrAuthorization AIDL interface - with two calls to initAuthentication, using
    // different instance ids, but the same vm-id of an authenticated pvm, over a new connection,
    // expect error.
    // Connect and send message indicating the intent to connect to the RPC service
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (signing_key, _cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );
    // Create a DICE policy
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes, constraint_spec),
        "Failed to building policy for pvm"
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    assert_ok!(result_complete_auth);

    // Create a DICE chain with a different instance hash
    let (_signing_key_2, _cdi_values_2, cert_chain_bytes_2) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);

    // Invoke step 1 of phase 1 of the protocol over a different connection
    let conn_rpc_2 = assert_ok!(Handle::connect(&get_authmgr_port_name()));
    assert_ok!(conn_rpc_2.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb_authmgr_2 = || {
        let fd = conn_rpc_2.as_raw_fd();
        Some(fd)
    };

    // Setup RPC connection to the AuthMgr service and execute step 1 of phase 1
    let rpc_session_2 = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session_2.setup_preconnected_client(cb_authmgr_2),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );

    let result_init_auth2 = rpc_session
        .initAuthentication(&ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes_2 }, None);
    let expected_err =
        binder::Status::new_service_specific_error(Error::INSTANCE_ALREADY_AUTHENTICATED.0, None);
    assert_eq!(result_init_auth2.err(), Some(expected_err));
}

#[test]
fn test_authmgr_raw_command_without_authentication() {
    // Test the AuthMgr Init Service by sending CMD_RAW over the connection, which should result in
    // an error and connection close at the service side because the previous steps of the protocol
    // have not been performed yet. The only way we can assert that this results in an error in the
    // service is by waiting for `recv` on the connection and trying to send another command and
    // asserting that it fails.
    let conn_raw =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");

    let mut token = [0u8; TOKEN_LENGTH];
    let boring_rng = BoringRng;
    boring_rng.fill_bytes(&mut token);
    let mut msg = Vec::<u8>::new();
    msg.push(CMD_RAW);
    msg.extend_from_slice(&token);
    let cmd_raw = AuthMgrMessage(msg);
    assert_ok!(conn_raw.send(&cmd_raw));

    pub struct AuthMgrMessage(pub Vec<u8>);

    impl Deserialize for AuthMgrMessage {
        type Error = TipcError;
        const MAX_SERIALIZED_SIZE: usize = 4000;

        fn deserialize(bytes: &[u8], _handles: &mut [Option<Handle>]) -> Result<Self, TipcError> {
            Ok(AuthMgrMessage(Vec::try_alloc_from(bytes)?))
        }
    }

    impl<'s> Serialize<'s> for AuthMgrMessage {
        fn serialize<'a: 's, S: Serializer<'s>>(
            &'a self,
            serializer: &mut S,
        ) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(self.0.as_slice())
        }
    }

    let mut buf = [0u8; 1];
    let _resul: Result<AuthMgrMessage, TipcError> = conn_raw.recv(&mut buf);

    let result2 = conn_raw.send(&cmd_raw);
    assert!(result2.is_err());
}

#[test]
fn test_authmgr_complete_auth_without_init_auth() {
    // Test IAuthMgrAuthorization AIDL interface - by invoking completeAuthentication without
    // invoking initAuthentication before - expect error
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: Vec::new() },
        &DicePolicy { dicePolicy: Vec::new() },
    );
    let expected_err =
        binder::Status::new_service_specific_error(Error::AUTHENTICATION_NOT_STARTED.0, None);
    assert_eq!(result_complete_auth.err(), Some(expected_err));
}

#[test]
fn test_authmgr_duplicate_complete_auth_on_the_same_connection() {
    // Test IAuthMgrAuthorization AIDL interface - by invoking completeAuthentication on an alerady
    // authenticated connection, expect error.
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (signing_key, _cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );
    // Create a DICE policy
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes, constraint_spec),
        "Failed to building policy for pvm"
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature.clone() },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.clone().to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    assert_ok!(result_complete_auth);

    let result_complete_auth2 = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    let expected_err =
        binder::Status::new_service_specific_error(Error::INSTANCE_ALREADY_AUTHENTICATED.0, None);
    assert_eq!(result_complete_auth2.err(), Some(expected_err));
}

#[test]
fn test_authmgr_duplicate_complete_auth_on_new_connection() {
    // Test the IAuthMgrAuthorization AIDL interface - by invoking completeAuthentication from
    // an authenticated pvm, over a new connection, expect error.
    // Connect and send message indicating the intent to connect to the RPC service
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (signing_key, _cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );
    // Create a DICE policy
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes, constraint_spec),
        "Failed to building policy for pvm"
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature.clone() },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.clone().to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    assert_ok!(result_complete_auth);

    // Invoke step 2 of phase 1 of the protocol over a different connection
    let conn_rpc_2 = assert_ok!(Handle::connect(&get_authmgr_port_name()));
    assert_ok!(conn_rpc_2.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb_authmgr_2 = || {
        let fd = conn_rpc_2.as_raw_fd();
        Some(fd)
    };

    // Setup RPC connection to the AuthMgr service and execute step 1 of phase 1
    let rpc_session_2 = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session_2.setup_preconnected_client(cb_authmgr_2),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );

    let result_complete_auth_2 = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    let expected_err =
        binder::Status::new_service_specific_error(Error::AUTHENTICATION_NOT_STARTED.0, None);
    assert_eq!(result_complete_auth_2.err(), Some(expected_err));
}

#[test]
fn test_authmgr_duplicate_complete_auth_after_cache_cleanup() {
    // Test the IAuthMgrAuthorization AIDL interface - with two attempts for phase 1, from
    // the same transport id (i.e. VM-ID), but after cache cleanup triggered by closing the initial
    // connection, expect success.
    // Connect and send message indicating the intent to connect to the RPC service
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (signing_key, _cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );
    // Create a DICE policy
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes, constraint_spec),
        "Failed to building policy for pvm"
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.clone().to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    assert_ok!(result_complete_auth);

    // Drop the first connection to trigger cache cleanup
    core::mem::drop(conn_rpc);

    // Setup a new connection
    let conn_rpc_2 =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    assert_ok!(conn_rpc_2.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb_authmgr_2 = || {
        let fd = conn_rpc_2.as_raw_fd();
        Some(fd)
    };

    // Setup RPC connection to the AuthMgr service and execute step 1 of phase 1
    let rpc_session_2 = RpcSession::new();
    let rpc_session_2: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session_2.setup_preconnected_client(cb_authmgr_2),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );

    let result_init_auth_2 = rpc_session_2
        .initAuthentication(&ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes }, None);
    let challenge_2: [u8; TOKEN_LENGTH] = assert_ok!(result_init_auth_2);

    // Build the connection request to be signed
    let conn_req_2 = ConnectionRequest::new_for_ffa_transport(
        challenge_2,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    let signature_2 = assert_ok!(
        conn_req_2.sign(&signing_key, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );

    let result_complete_auth_2 = rpc_session_2.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature_2 },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    assert_ok!(result_complete_auth_2);
}

#[test]
fn authmgr_complete_auth_with_dice_chain_signature_error() {
    // Test the IAuthMgrAuthorization AIDL interface - invoking completeAuthentication where the
    // DICE chain has invalid signatures (note that although the DICE chain is passed in the
    // initAuthentication call, the signatures are verified only in completeAuthentication, because
    // the signature on the challenge is passed in the second call), expect error.
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain with an invalid signature in the leaf certificate
    let (_signing_key, _cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let (_signing_key_diff, cdi_values_diff, _cert_chain_bytes_diff) =
        create_dice_cert_chain_for_guest_os(None, 1);
    let leaf_cert_bytes = create_dice_leaf_cert(cdi_values_diff, "keymint", 1);
    let mut dice_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes), "Failed to decode dice chain");
    let leaf_cert =
        assert_ok!(DiceChainEntry::from_slice(&leaf_cert_bytes), "Failed to decode the leaf cert");
    if let Some(ref mut cert_chain) = dice_chain.dice_cert_chain {
        cert_chain.push(leaf_cert);
    } else {
        dice_chain.dice_cert_chain = Some(vec![leaf_cert]);
    };

    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain {
            diceCertChain: assert_ok!(dice_chain.to_vec(), "Failed to encode DICE cert chain."),
        },
        None,
    );
    let _challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    // Create a DICE policy
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes, constraint_spec),
        "Failed to building policy for pvm"
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: Vec::new() },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    let expected_err =
        binder::Status::new_service_specific_error(Error::INVALID_DICE_CERT_CHAIN.0, None);
    assert_eq!(result_complete_auth.err(), Some(expected_err));
}

#[test]
fn authmgr_complete_auth_with_invalid_signature() {
    // Test the IAuthMgrAuthorization AIDL interface - invoking completeAuthentication with
    // an invalid signature, expect error.
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain
    let (_signing_key, _cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    // Create another DICE chain and use the signing key for (invalid) signing
    let (signing_key_diff, _cdi_values_diff, _cert_chain_bytes_diff) =
        create_dice_cert_chain_for_guest_os(None, 1);

    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");
    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key_diff, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );
    // Create a DICE policy
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes, constraint_spec),
        "Failed to building policy for pvm"
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    let expected_err =
        binder::Status::new_service_specific_error(Error::SIGNATURE_VERIFICATION_FAILED.0, None);
    assert_eq!(result_complete_auth.err(), Some(expected_err));
}

#[test]
fn authmgr_complete_auth_with_invalid_dice_policy() {
    // Test the IAuthMgrAuthorization AIDL interface - invoking completeAuthentication with
    // an invalid policy, expect error.
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain
    let (signing_key, _cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);

    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");
    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy { dicePolicy: Vec::new() },
    );
    // TODO: b/406264572 expect INVALID_DICE_POLICY error code after refactoring authmgr-common
    // code to use DicePolicy struct from the dice_policy library
    let expected_err =
        binder::Status::new_service_specific_error(Error::DICE_POLICY_MATCHING_FAILED.0, None);
    assert_eq!(result_complete_auth.err(), Some(expected_err));
}

#[test]
fn authmgr_complete_auth_with_non_matching_dice_chain_and_policy() {
    // Test the IAuthMgrAuthorization AIDL interface by invoking completeAuthentication where the
    // DICE chain doesn't match the policy
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create two test DICE chains with different inputs, and corresponding DICE policies
    let (signing_key_1, _cdi_values_1, cert_chain_bytes_1) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let _policy_1 = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes_1, constraint_spec.clone()),
        "Failed to building policy for pvm"
    );

    let (_signing_key_2, _cdi_values_2, cert_chain_bytes_2) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 3);
    let policy_2 = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes_2, constraint_spec),
        "Failed to building policy for pvm"
    );

    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes_1.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes_1), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key_1, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy {
            dicePolicy: assert_ok!(policy_2.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    let expected_err =
        binder::Status::new_service_specific_error(Error::DICE_POLICY_MATCHING_FAILED.0, None);
    assert_eq!(result_complete_auth.err(), Some(expected_err));
}

#[test]
fn authmgr_rollback_protection_with_version_upgrade_for_pvm() {
    // Test the IAuthMgrAuthorization AIDL interface by invoking completeAuthentication twice, where
    // the DICE chain security version has been upgraded in the second call, expect success.
    // Then try to authenticate with original DICE chain and policy, and expect error
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a DICE chain with security version 1, and the DICE policy
    let instance_hash = generate_random_instance_hash();
    const INITIAL_SECURITY_VERSION: u64 = 1;
    let (signing_key_1, _cdi_values_1, cert_chain_bytes_1) =
        create_dice_cert_chain_for_guest_os(Some(instance_hash), INITIAL_SECURITY_VERSION);
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy_1 = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes_1, constraint_spec.clone()),
        "Failed to building policy for pvm"
    );

    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes_1.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes_1), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key_1, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy {
            dicePolicy: assert_ok!(
                policy_1.clone().to_vec(),
                "Failed to encode DICE policy for pvm"
            ),
        },
    );
    assert_ok!(result_complete_auth);
    // Drop the first connection to trigger cache cleanup
    core::mem::drop(conn_rpc);

    // Create a DICE chain with security version 3, and the DICE policy
    let (signing_key_2, _cdi_values_2, cert_chain_bytes_2) =
        create_dice_cert_chain_for_guest_os(Some(instance_hash), INITIAL_SECURITY_VERSION + 2);
    let policy_2 = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes_2, constraint_spec),
        "Failed to building policy for pvm"
    );

    // Setup a new connection
    let conn_rpc_2 =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    assert_ok!(conn_rpc_2.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb_authmgr_2 = || {
        let fd = conn_rpc_2.as_raw_fd();
        Some(fd)
    };

    // Setup RPC connection to the AuthMgr service and execute step 1 of phase 1
    let rpc_session_2 = RpcSession::new();
    let rpc_session_2: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session_2.setup_preconnected_client(cb_authmgr_2),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );

    let result_init_auth_2 = rpc_session_2
        .initAuthentication(&ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes_2 }, None);
    let challenge_2: [u8; TOKEN_LENGTH] = assert_ok!(result_init_auth_2);

    // Build the connection request to be signed
    let conn_req_2 = ConnectionRequest::new_for_ffa_transport(
        challenge_2,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    let signature_2 = assert_ok!(
        conn_req_2.sign(&signing_key_2, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );

    let result_complete_auth_2 = rpc_session_2.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature_2 },
        &DicePolicy {
            dicePolicy: assert_ok!(policy_2.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    assert_ok!(result_complete_auth_2);

    // Drop the second connection to trigger cache cleanup
    core::mem::drop(conn_rpc_2);

    // Setup a new connection
    let conn_rpc_3 =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    assert_ok!(
        conn_rpc_3.send(&AuthMgrMessage(vec![CMD_RPC])),
        "Failed to send the command requesting RPC service."
    );
    let cb_authmgr_3 = || {
        let fd = conn_rpc_3.as_raw_fd();
        Some(fd)
    };

    // Setup RPC connection to the AuthMgr service and execute step 1 of phase 1
    let rpc_session_3 = RpcSession::new();
    let rpc_session_3: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session_3.setup_preconnected_client(cb_authmgr_3),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );

    let result_init_auth_3 = rpc_session_3
        .initAuthentication(&ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes_1 }, None);
    let challenge_3: [u8; TOKEN_LENGTH] = assert_ok!(result_init_auth_3);

    // Build the connection request to be signed
    let conn_req_3 = ConnectionRequest::new_for_ffa_transport(
        challenge_3,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    let signature_3 = assert_ok!(
        conn_req_3.sign(&signing_key_1, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );

    let result_complete_auth_3 = rpc_session_3.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature_3 },
        &DicePolicy {
            dicePolicy: assert_ok!(policy_1.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    let expected_err =
        binder::Status::new_service_specific_error(Error::DICE_POLICY_MATCHING_FAILED.0, None);
    assert_eq!(result_complete_auth_3.err(), Some(expected_err));
}

#[test]
fn authmgr_rollback_protection_with_version_downgrade_for_pvm() {
    // Test the IAuthMgrAuthorization AIDL interface by invoking completeAuthentication twice, where
    // the DICE chain security version has been downgraded in the second call, expect error.
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create two test DICE chains with different inputs, and corresponding DICE policies
    let instance_hash = generate_random_instance_hash();
    const CURRENT_SECURITY_VERSION: u64 = 3;
    let (signing_key_1, _cdi_values_1, cert_chain_bytes_1) =
        create_dice_cert_chain_for_guest_os(Some(instance_hash), CURRENT_SECURITY_VERSION);
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy_1 = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes_1, constraint_spec.clone()),
        "Failed to building policy for pvm"
    );

    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes_1.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes_1), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key_1, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy {
            dicePolicy: assert_ok!(policy_1.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    assert_ok!(result_complete_auth);
    // Drop the first connection to trigger cache cleanup
    core::mem::drop(conn_rpc);

    let (signing_key_2, _cdi_values_2, cert_chain_bytes_2) =
        create_dice_cert_chain_for_guest_os(Some(instance_hash), CURRENT_SECURITY_VERSION - 2);
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy_2 = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes_2, constraint_spec),
        "Failed to building policy for pvm"
    );

    // Setup a new connection
    let conn_rpc_2 =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    assert_ok!(
        conn_rpc_2.send(&AuthMgrMessage(vec![CMD_RPC])),
        "Failed to send the command requesting RPC service."
    );
    let cb_authmgr_2 = || {
        let fd = conn_rpc_2.as_raw_fd();
        Some(fd)
    };

    // Setup RPC connection to the AuthMgr service and execute step 1 of phase 1
    let rpc_session_2 = RpcSession::new();
    let rpc_session_2: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session_2.setup_preconnected_client(cb_authmgr_2),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );

    let result_init_auth_2 = rpc_session_2.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes_2.clone() },
        None,
    );
    let challenge_2: [u8; TOKEN_LENGTH] = assert_ok!(result_init_auth_2);

    // Build the connection request to be signed
    let conn_req_2 = ConnectionRequest::new_for_ffa_transport(
        challenge_2,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes_2), "Failed to decode the cert chain");
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature_2 = assert_ok!(
        conn_req_2.sign(&signing_key_2, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );

    let result_complete_auth_2 = rpc_session_2.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature_2 },
        &DicePolicy {
            dicePolicy: assert_ok!(policy_2.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    let expected_err =
        binder::Status::new_service_specific_error(Error::DICE_POLICY_MATCHING_FAILED.0, None);
    assert_eq!(result_complete_auth_2.err(), Some(expected_err));
}

// TODO: b/428305572 - remove the HelloWorld service from VTS tests as it is not a vendor stable API
#[test]
fn authmgr_full_protocol_happy_path() {
    // Connect to the TA and send message indicating the intent to connect to the binder RPC service
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (signing_key, cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );
    // Create a DICE policy
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes, constraint_spec),
        "Failed to building policy for pvm"
    );

    //  Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    assert_ok!(result_complete_auth);

    // Connect to the TA and send a message indicating the intent establish a raw connection and
    // send a token
    let conn_raw =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to setup a raw connection");
    let mut token = [0u8; TOKEN_LENGTH];
    let boring_rng = BoringRng;
    boring_rng.fill_bytes(&mut token);
    let mut msg = Vec::<u8>::new();
    msg.push(CMD_RAW);
    msg.extend_from_slice(&token);
    let cmd_raw = AuthMgrMessage(msg);
    assert_ok!(conn_raw.send(&cmd_raw));

    // Execute phase 2 of the AuthMgr protocol
    // Create DICE certificate and a DICE policy for the client
    let leaf_cert_bytes = create_dice_leaf_cert(cdi_values, "keymint", 1);
    let client_constraint_spec_km = get_constraint_spec_for_static_trusty_ta();
    let leaf_cert =
        assert_ok!(DiceChainEntry::from_slice(&leaf_cert_bytes), "Failed to decode leaf cert");
    let client_policy = assert_ok!(
        policy_for_dice_node(&leaf_cert, client_constraint_spec_km),
        "Failed to create policy for leaf cert"
    );
    let result_client_authz = rpc_session.authorizeAndConnectClientToTrustedService(
        &[],
        HELLO_WORLD_TRUSTED_SERVICE_NAME,
        &token,
        &DiceLeafArtifacts {
            diceLeaf: AidlDiceChainEntry { diceChainEntry: leaf_cert_bytes },
            diceLeafPolicy: DicePolicy {
                dicePolicy: assert_ok!(
                    client_policy.to_vec(),
                    "Failed to encode client dice policy."
                ),
            },
        },
    );
    assert_ok!(result_client_authz);

    // Simulate the client connecting to the IHelloWorld example trusted service over the raw
    // connection authorized via AuthMgr protocol execution above
    let cb_trusted_hal = || {
        let fd = conn_raw.as_raw_fd();
        Some(fd)
    };

    let trusted_service_rpc_session = RpcSession::new();
    let trusted_service_rpc_session: Strong<dyn IHelloWorld> = assert_ok!(
        trusted_service_rpc_session.setup_preconnected_client(cb_trusted_hal),
        "Failed to setup pre-connected client for the trusted service."
    );
    let result = assert_ok!(trusted_service_rpc_session.sayHello("Test."));
    assert_eq!("Hello Test.", result);
}

#[test]
fn authmgr_full_protocol_happy_path_with_hwcrypto() {
    // Connect to the TA and send message indicating the intent to connect to the binder RPC service
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (signing_key, cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );
    // Create a DICE policy
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes, constraint_spec),
        "Failed to building policy for pvm"
    );

    //  Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    assert_ok!(result_complete_auth);

    // Connect to the TA and send a message indicating the intent establish a raw connection and
    // send a token
    let conn_raw =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to setup a raw connection");
    let mut token = [0u8; TOKEN_LENGTH];
    let boring_rng = BoringRng;
    boring_rng.fill_bytes(&mut token);
    let mut msg = Vec::<u8>::new();
    msg.push(CMD_RAW);
    msg.extend_from_slice(&token);
    let cmd_raw = AuthMgrMessage(msg);
    assert_ok!(conn_raw.send(&cmd_raw));

    // Execute phase 2 of the AuthMgr protocol
    // Create DICE certificate and a DICE policy for the client
    let leaf_cert_bytes = create_dice_leaf_cert(cdi_values, "keymint", 1);
    let client_constraint_spec_km = get_constraint_spec_for_static_trusty_ta();
    let leaf_cert =
        assert_ok!(DiceChainEntry::from_slice(&leaf_cert_bytes), "Failed to decode leaf cert");
    let client_policy = assert_ok!(
        policy_for_dice_node(&leaf_cert, client_constraint_spec_km),
        "Failed to create policy for leaf cert"
    );
    let result_client_authz = rpc_session.authorizeAndConnectClientToTrustedService(
        &[],
        HWCRYPTO_TRUSTED_SERVICE_NAME,
        &token,
        &DiceLeafArtifacts {
            diceLeaf: AidlDiceChainEntry { diceChainEntry: leaf_cert_bytes },
            diceLeafPolicy: DicePolicy {
                dicePolicy: assert_ok!(
                    client_policy.to_vec(),
                    "Failed to encode client dice policy."
                ),
            },
        },
    );
    assert_ok!(result_client_authz);

    // Simulate the client connecting to the IHWCrypto example trusted service over the raw
    // connection authorized via AuthMgr protocol execution above
    let cb_trusted_hal = || {
        let fd = conn_raw.as_raw_fd();
        Some(fd)
    };

    let trusted_service_rpc_session = RpcSession::new();
    let trusted_service_rpc_session: Strong<dyn IHwCryptoKey> = assert_ok!(
        trusted_service_rpc_session.setup_preconnected_client(cb_trusted_hal),
        "Failed to setup pre-connected client for the trusted service."
    );
    let _result = assert_ok!(trusted_service_rpc_session.getCurrentDicePolicy());
}

// TODO: b/428305572 - remove the HelloWorld service from VTS tests as it is not a vendor stable API
#[test]
fn authmgr_full_protocol_with_policy_matching() {
    // This test executes the full authmgr protocol, and additionally, invokes the helloworld
    // trusted service to exercise the policy matching interface of authmgr.

    // Connect to the TA and send message indicating the intent to connect to the binder RPC service
    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let cb = || {
        let fd = conn_rpc.as_raw_fd();
        Some(fd)
    };
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(cb),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (signing_key, cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let cert_chain =
        assert_ok!(CertChain::from_slice(&cert_chain_bytes), "Failed to decode the cert chain");
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = assert_ok!(cert_chain.validate(&ecdsa), "Failed to validate the cert chain");
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = assert_ok!(
        conn_req.sign(&signing_key, &ecdsa, signing_algorithm),
        "Failed to sign connection request"
    );
    // Create a DICE policy
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes, constraint_spec),
        "Failed to building policy for pvm"
    );

    //  Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy {
            dicePolicy: assert_ok!(policy.to_vec(), "Failed to encode DICE policy for pvm"),
        },
    );
    assert_ok!(result_complete_auth);

    // Connect to the TA and send a message indicating the intent establish a raw connection and
    // send a token
    let conn_raw =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to setup a raw connection");
    let mut token = [0u8; TOKEN_LENGTH];
    let boring_rng = BoringRng;
    boring_rng.fill_bytes(&mut token);
    let mut msg = Vec::<u8>::new();
    msg.push(CMD_RAW);
    msg.extend_from_slice(&token);
    let cmd_raw = AuthMgrMessage(msg);
    assert_ok!(conn_raw.send(&cmd_raw));

    // Execute phase 2 of the AuthMgr protocol
    // Create DICE certificate and a DICE policy for the client
    let leaf_cert_bytes = create_dice_leaf_cert(cdi_values, "keymint", 1);
    let client_constraint_spec_km = get_constraint_spec_for_static_trusty_ta();
    let leaf_cert =
        assert_ok!(DiceChainEntry::from_slice(&leaf_cert_bytes), "Failed to decode leaf cert");
    let client_policy = assert_ok!(
        policy_for_dice_node(&leaf_cert, client_constraint_spec_km),
        "Failed to create policy for leaf cert"
    );
    let result_client_authz = rpc_session.authorizeAndConnectClientToTrustedService(
        &[],
        HELLO_WORLD_TRUSTED_SERVICE_NAME,
        &token,
        &DiceLeafArtifacts {
            diceLeaf: AidlDiceChainEntry { diceChainEntry: leaf_cert_bytes },
            diceLeafPolicy: DicePolicy {
                dicePolicy: assert_ok!(
                    client_policy.to_vec(),
                    "Failed to encode client dice policy."
                ),
            },
        },
    );
    assert_ok!(result_client_authz);

    // Simulate the client connecting to the IHelloWorld example trusted service over the raw
    // connection authorized via AuthMgr protocol execution above
    let cb_trusted_hal = || {
        let fd = conn_raw.as_raw_fd();
        Some(fd)
    };

    let trusted_service_rpc_session = RpcSession::new();
    // As per `IHelloWorld.aidl`, when `sayHelloWithPolicy` is called without a dice policy input
    // for the first time, the dice policy of the client is retrieved from the AuthMgr and stored
    // in-memory.
    let trusted_service_rpc_session: Strong<dyn IHelloWorld> = assert_ok!(
        trusted_service_rpc_session.setup_preconnected_client(cb_trusted_hal),
        "Failed to setup pre-connected client for the trusted service."
    );
    let result = assert_ok!(trusted_service_rpc_session.sayHelloWithPolicy(None));
    assert_eq!(PolicyMatchingResult::SUCCESS, result);

    // When `sayHelloWithPolicy` is called without a dice policy subsequently, the in-memory dice
    // policy is used to invoke `matchPolicy` of AuthMgr policy matching service.
    let result = assert_ok!(trusted_service_rpc_session.sayHelloWithPolicy(None));
    assert_eq!(PolicyMatchingResult::SUCCESS, result);

    // When `sayHelloWithPolicy` is called with a dice policy, it is used to invoke `matchPolicy` of
    // AuthMgr policy matching service. We are sending an invalid dice policy and expect a failed
    // matching result.
    let (_, _, inv_cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let inv_policy = assert_ok!(
        dice_policy_builder::policy_for_dice_chain(&inv_cert_chain_bytes, constraint_spec),
        "Failed to building policy for pvm"
    );
    let result = assert_ok!(trusted_service_rpc_session.sayHelloWithPolicy(Some(&assert_ok!(
        inv_policy.to_vec(),
        "Failed to encode DICE policy for pvm"
    ))));
    assert_eq!(PolicyMatchingResult::FAILED, result);

    // TODO: Test more policy matching cases
}

#[test]
fn test_authmgr_duplicate_init_auth_attempts_preserve_first_attempt() {
    // Test the IAuthMgrAuthorization AIDL interface:
    // The first connection completes initAuthentication. The second connection, with the same
    // transport id (i.e. VM-ID), attempts initAuthentication, fails and drops upon error.
    // Although the second connection is dropped due to the error, the first connection should be
    // able to continue with the complete authentication step.
    // This test is added to make sure that b/420920847 is fixed.

    // Connect and send message indicating the intent to connect to the RPC service
    let conn_rpc_1 =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc_1.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let fd_1 = conn_rpc_1.into_raw_fd();
    let rpc_session_1 = RpcSession::new();
    let rpc_session_1: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session_1.setup_preconnected_client(move || { Some(fd_1) }),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );

    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (signing_key, _cdi_values, cert_chain_1) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth_1 = rpc_session_1.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_1.clone() },
        None,
    );
    let challenge_1 = assert_ok!(result_init_auth_1, "Failed to invoke initAuthentication.");

    {
        // Adding the second connection in a separate scope to force the connection to drop at the
        // end of the scope
        let conn_rpc_2 = assert_ok!(
            Handle::connect(&get_authmgr_port_name()),
            "Failed to connect to AuthMgr BE."
        );
        assert_ok!(conn_rpc_2.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
        let fd_2 = conn_rpc_2.into_raw_fd();
        let rpc_session_2 = RpcSession::new();
        let rpc_session_2: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
            rpc_session_2.setup_preconnected_client(move || { Some(fd_2) }),
            "Failed to setup pre-connected client for the authmgr rpc service."
        );

        // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
        let (_signing_key, _cdi_values, cert_chain_2) =
            create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
        let result_init_auth_2 = rpc_session_2.initAuthentication(
            &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_2.clone() },
            None,
        );
        let expected_err = binder::Status::new_service_specific_error(
            Error::AUTHENTICATION_ALREADY_STARTED.0,
            None,
        );
        assert_eq!(result_init_auth_2.err(), Some(expected_err));
    }

    let (signature, dice_policy) = assert_ok!(
        prepare_artifacts_for_complete_auth(&cert_chain_1, &signing_key, challenge_1),
        "Falied to get artifacts for complete_auth.",
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session_1.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy { dicePolicy: dice_policy },
    );
    assert_ok!(result_complete_auth);
}

#[test]
fn test_authmgr_duplicate_auth_attempts_preserve_authenticated_connection() {
    // Test the IAuthMgrAuthorization AIDL interface:
    // The first connection completes authentication (i.e. phase 1 of the protocol).
    // The second connection (with the same VM-ID) attempts initAuthentication, fails and drops upon
    // error. The first connection which has completed authentication should be able to continue
    // with authorizing clients. This test is added to make sure that b/420920847 is fixed.

    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let fd_1 = conn_rpc.into_raw_fd();
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(move || { Some(fd_1) }),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (signing_key, cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let (signature, dice_policy) = assert_ok!(
        prepare_artifacts_for_complete_auth(&cert_chain_bytes, &signing_key, challenge),
        "Falied to get artifacts for complete_auth.",
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy { dicePolicy: dice_policy },
    );
    assert_ok!(result_complete_auth);
    {
        let conn_rpc_2 = assert_ok!(
            Handle::connect(&get_authmgr_port_name()),
            "Failed to connect to AuthMgr BE."
        );
        assert_ok!(conn_rpc_2.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
        let fd_2 = conn_rpc_2.into_raw_fd();
        let rpc_session_2 = RpcSession::new();
        let rpc_session_2: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
            rpc_session_2.setup_preconnected_client(move || { Some(fd_2) }),
            "Failed to setup pre-connected client for the authmgr rpc service."
        );
        // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
        let (_signing_key, _cdi_values, cert_chain_2) =
            create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
        let result_init_auth_2 = rpc_session_2.initAuthentication(
            &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_2.clone() },
            None,
        );
        let expected_err = binder::Status::new_service_specific_error(
            Error::INSTANCE_ALREADY_AUTHENTICATED.0,
            None,
        );
        assert_eq!(result_init_auth_2.err(), Some(expected_err));
    }
    // Connect to the TA and send a message indicating the intent establish a raw connection and
    // send a token
    let conn_raw =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to setup a raw connection");
    let (token, cmd_raw) = get_artifacts_for_pending_client_authorization();
    assert_ok!(conn_raw.send(&cmd_raw));

    // Execute phase 2 of the AuthMgr protocol
    // Create DICE certificate and a DICE policy for the client
    let leaf_cert_bytes = create_dice_leaf_cert(cdi_values, "keymint", 1);
    let client_policy = assert_ok!(
        create_dice_policy_for_client(&leaf_cert_bytes),
        "Failed to create DICE policy for the client."
    );
    let result_client_authz = rpc_session.authorizeAndConnectClientToTrustedService(
        &[],
        HELLO_WORLD_TRUSTED_SERVICE_NAME,
        &token,
        &DiceLeafArtifacts {
            diceLeaf: AidlDiceChainEntry { diceChainEntry: leaf_cert_bytes },
            diceLeafPolicy: DicePolicy { dicePolicy: client_policy.to_vec() },
        },
    );
    assert_ok!(result_client_authz);
}

#[test]
fn test_authmgr_duplicated_auth_attempts_preserve_pending_authorization() {
    // Test the IAuthMgrAuthorization AIDL interface:
    // The first connection completes authentication (i.e. phase 1 of the protocol), starts phase 2
    // and requests a pending client authorization on a new connection.
    // A third connection attempts authentication, fails and drops upon error.
    // The first connection should still be able to continue authorizing the client using the
    // connection that is pending authorization.
    // This test is added to make sure that b/420920847 is fixed.

    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let fd_1 = conn_rpc.into_raw_fd();
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(move || { Some(fd_1) }),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (signing_key, cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let (signature, dice_policy) = assert_ok!(
        prepare_artifacts_for_complete_auth(&cert_chain_bytes, &signing_key, challenge),
        "Falied to get artifacts for complete_auth."
    );

    // Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy { dicePolicy: dice_policy },
    );
    assert_ok!(result_complete_auth);

    // Connect to the TA and send a message indicating the intent establish a raw connection and
    // send a token
    let conn_raw =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to setup a raw connection");
    let (token, cmd_raw) = get_artifacts_for_pending_client_authorization();
    assert_ok!(conn_raw.send(&cmd_raw));

    {
        let conn_rpc_2 = assert_ok!(
            Handle::connect(&get_authmgr_port_name()),
            "Failed to connect to AuthMgr BE."
        );
        assert_ok!(conn_rpc_2.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
        let fd_2 = conn_rpc_2.into_raw_fd();
        let rpc_session_2 = RpcSession::new();
        let rpc_session_2: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
            rpc_session_2.setup_preconnected_client(move || { Some(fd_2) }),
            "Failed to setup pre-connected client for the authmgr rpc service."
        );
        // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
        let (_signing_key, _cdi_values, cert_chain_2) =
            create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
        let result_init_auth_2 = rpc_session_2.initAuthentication(
            &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_2.clone() },
            None,
        );
        let expected_err = binder::Status::new_service_specific_error(
            Error::INSTANCE_ALREADY_AUTHENTICATED.0,
            None,
        );
        assert_eq!(result_init_auth_2.err(), Some(expected_err));
    }
    // Execute phase 2 of the AuthMgr protocol
    let leaf_cert_bytes = create_dice_leaf_cert(cdi_values, "keymint", 1);
    let client_policy = assert_ok!(
        create_dice_policy_for_client(&leaf_cert_bytes),
        "Failed to create DICE policy for the client."
    );
    let result_client_authz = rpc_session.authorizeAndConnectClientToTrustedService(
        &[],
        HELLO_WORLD_TRUSTED_SERVICE_NAME,
        &token,
        &DiceLeafArtifacts {
            diceLeaf: AidlDiceChainEntry { diceChainEntry: leaf_cert_bytes },
            diceLeafPolicy: DicePolicy { dicePolicy: client_policy },
        },
    );
    assert_ok!(result_client_authz);
}

#[test]
fn test_authmgr_duplicated_auth_attempts_preserve_authorized_client() {
    // Test the IAuthMgrAuthorization AIDL interface:
    // The first connection completes authentication, authorizes a client and the client connects to
    // a trusted service.
    // Another connection (with the same VM-ID) attempts authentication, fails and drops upon error.
    // The authorized client should be able to continue access the trusted service
    // and the trusted service should be able to retrieve the client's DICE artifacts held in
    // AuthMgr-BE's in-memory storage. This test is added to make sure that b/420920847 is fixed.

    let conn_rpc =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to connect to AuthMgr BE.");
    let cmd_rpc = AuthMgrMessage(vec![CMD_RPC]);
    assert_ok!(conn_rpc.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
    let fd_1 = conn_rpc.into_raw_fd();
    let rpc_session = RpcSession::new();
    let rpc_session: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
        rpc_session.setup_preconnected_client(move || { Some(fd_1) }),
        "Failed to setup pre-connected client for the authmgr rpc service."
    );
    // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
    let (signing_key, cdi_values, cert_chain_bytes) =
        create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
    let result_init_auth = rpc_session.initAuthentication(
        &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_bytes.clone() },
        None,
    );
    let challenge = assert_ok!(result_init_auth, "Failed to invoke initAuthentication.");

    let (signature, dice_policy) = assert_ok!(
        prepare_artifacts_for_complete_auth(&cert_chain_bytes, &signing_key, challenge),
        "Falied to get artifacts for complete_auth."
    );

    //  Invoke step 2 of phase 1 of the protocol
    let result_complete_auth = rpc_session.completeAuthentication(
        &SignedConnectionRequest { signedConnectionRequest: signature },
        &DicePolicy { dicePolicy: dice_policy },
    );
    assert_ok!(result_complete_auth);

    // Connect to the TA and send a message indicating the intent establish a raw connection and
    // send a token
    let conn_raw =
        assert_ok!(Handle::connect(&get_authmgr_port_name()), "Failed to setup a raw connection");
    let (token, cmd_raw) = get_artifacts_for_pending_client_authorization();
    assert_ok!(conn_raw.send(&cmd_raw));

    // Execute phase 2 of the AuthMgr protocol
    // Create DICE certificate and a DICE policy for the client
    let leaf_cert_bytes = create_dice_leaf_cert(cdi_values, "keymint", 1);
    let client_policy = assert_ok!(
        create_dice_policy_for_client(&leaf_cert_bytes),
        "Failed to create DICE policy for the client."
    );
    let result_client_authz = rpc_session.authorizeAndConnectClientToTrustedService(
        &[],
        HELLO_WORLD_TRUSTED_SERVICE_NAME,
        &token,
        &DiceLeafArtifacts {
            diceLeaf: AidlDiceChainEntry { diceChainEntry: leaf_cert_bytes },
            diceLeafPolicy: DicePolicy { dicePolicy: client_policy },
        },
    );
    assert_ok!(result_client_authz);

    // Simulate the client connecting to the IHelloWorld example trusted service over the raw
    // connection authorized via AuthMgr protocol execution above
    let cb_trusted_hal = || {
        let fd = conn_raw.as_raw_fd();
        Some(fd)
    };

    let trusted_service_rpc_session = RpcSession::new();
    let trusted_service_rpc_session: Strong<dyn IHelloWorld> = assert_ok!(
        trusted_service_rpc_session.setup_preconnected_client(cb_trusted_hal),
        "Failed to setup pre-connected client for the trusted service."
    );
    let result = assert_ok!(trusted_service_rpc_session.sayHello("Test."));
    assert_eq!("Hello Test.", result);
    {
        let conn_rpc_2 = assert_ok!(
            Handle::connect(&get_authmgr_port_name()),
            "Failed to connect to AuthMgr BE."
        );
        assert_ok!(conn_rpc_2.send(&cmd_rpc), "Failed to send the command requesting RPC service.");
        let fd_2 = conn_rpc_2.into_raw_fd();
        let rpc_session_2 = RpcSession::new();
        let rpc_session_2: Strong<dyn IAuthMgrAuthorization> = assert_ok!(
            rpc_session_2.setup_preconnected_client(move || { Some(fd_2) }),
            "Failed to setup pre-connected client for the authmgr rpc service."
        );
        // Create a test DICE chain (with CDI secrets for signing) with an instance hash in vm_entry
        let (_signing_key, _cdi_values, cert_chain_2) =
            create_dice_cert_chain_for_guest_os(Some(generate_random_instance_hash()), 1);
        let result_init_auth_2 = rpc_session_2.initAuthentication(
            &ExplicitKeyDiceCertChain { diceCertChain: cert_chain_2.clone() },
            None,
        );
        let expected_err = binder::Status::new_service_specific_error(
            Error::INSTANCE_ALREADY_AUTHENTICATED.0,
            None,
        );
        assert_eq!(result_init_auth_2.err(), Some(expected_err));
    }
    let result = assert_ok!(trusted_service_rpc_session.sayHelloWithPolicy(None));
    assert_eq!(PolicyMatchingResult::SUCCESS, result);
}

// A helper function to generate a random instance hash
// TODO: b/404865387 - instance hash should adhere to the requirements of a "persistent" "test" vm
// so that they can be cleaned up selectively.
fn generate_random_instance_hash() -> [u8; 64] {
    let mut instance_hash = [0u8; 64];
    let boring_rng = BoringRng;
    boring_rng.fill_bytes(&mut instance_hash);
    instance_hash
}

fn get_authmgr_port_name() -> CString {
    service_name_to_trusty_c_port(AUTHMGR_SERVICE_NAME)
        .expect("Could not retrieve the port name for the authorization service")
}

// A helper function to get the two artifacts (signature and encoded DICE policy) required for the
// "complete_authentication" step.
fn prepare_artifacts_for_complete_auth(
    cert_chain_bytes: &[u8],
    signing_key: &EcSignKey,
    challenge: Challenge,
) -> Result<(Vec<u8>, Vec<u8>), TipcError> {
    let cert_chain = CertChain::from_slice(&cert_chain_bytes).map_err(|e| {
        log::error!("Failed to decode the cert chain: {:?}", e);
        TipcError::UnknownError
    })?;
    // Build the connection request to be signed
    let conn_req = ConnectionRequest::new_for_ffa_transport(
        challenge,
        TEMP_AUTHMGR_FE_TRANSPORT_ID,
        TEMP_AUTHMGR_BE_TRANSPORT_ID,
    );
    // Sign the connection request with the DICE CDI secrets
    let ecdsa = BoringEcDsa;
    let verify_key = cert_chain.validate(&ecdsa).map_err(|e| {
        log::error!("Failed to validate the cert chain: {:?}", e);
        TipcError::UnknownError
    })?;
    let signing_algorithm = verify_key.get_cose_sign_algorithm();
    let signature = conn_req.sign(signing_key, &ecdsa, signing_algorithm).map_err(|e| {
        log::error!("Failed to sign the connection request: {:?}", e);
        TipcError::UnknownError
    })?;
    // Create a DICE policy
    let constraint_spec = get_constraints_spec_for_trusty_vm(TEST_OS_COMPONENT_NAME);
    let policy = dice_policy_builder::policy_for_dice_chain(&cert_chain_bytes, constraint_spec)
        .map_err(|e| {
            log::error!("Failed to build the policy for pvm: {:?}", e);
            TipcError::UnknownError
        })?;
    let policy_encoded = policy.to_vec().map_err(|e| {
        log::error!("Failed to encode the DICE policy for pvm: {:?}", e);
        TipcError::UnknownError
    })?;
    Ok((signature, policy_encoded))
}

// A helper function to get the two artifacts (token and the message) required to request a pending
// client authorization.
fn get_artifacts_for_pending_client_authorization() -> (Token, AuthMgrMessage) {
    let mut token = [0u8; TOKEN_LENGTH];
    let boring_rng = BoringRng;
    boring_rng.fill_bytes(&mut token);
    let mut msg = Vec::<u8>::new();
    msg.push(CMD_RAW);
    msg.extend_from_slice(&token);
    let cmd_raw = AuthMgrMessage(msg);
    (token, cmd_raw)
}

// A helper function to create an encoded DICE policy for the client, given the client certificate
fn create_dice_policy_for_client(client_cert_bytes: &[u8]) -> Result<Vec<u8>, TipcError> {
    let client_constraint_spec_km = get_constraint_spec_for_static_trusty_ta();
    let client_cert = DiceChainEntry::from_slice(&client_cert_bytes).map_err(|e| {
        log::error!("Failed to decode the client cert: {:?}", e);
        TipcError::UnknownError
    })?;
    let client_policy =
        policy_for_dice_node(&client_cert, client_constraint_spec_km).map_err(|e| {
            log::error!("Failed to create a DICE policy for the client cert: {:?}", e);
            TipcError::UnknownError
        })?;
    let client_policy_encoded = client_policy.to_vec().map_err(|e| {
        log::error!("Failed to encode the client dice policy: {:?}", e);
        TipcError::UnknownError
    })?;
    Ok(client_policy_encoded)
}
