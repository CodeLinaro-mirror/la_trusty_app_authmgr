# AuthMgr-BE TA Porting Guide

## Objective

AuthMgr is the component in TEE that authenticates, authorizes and enforces rollback protection, when the clients outside the TEE (in pVMs) want to access critical TEE services (e.g. HWCrypto and secure storage). The goal of this document is to provide an overview of the protocol, the design decisions, the challenges encountered when implementing it in Trusty and based on that, to provide guidance for implementing AuthMgr in other TEE environments.

**Non-goal**: This document does not cover the threat model and the protocol details of how the authentication, authorization and enforcement of rollback is performed.

## Background

This section provides an overview of the motivation for the AuthMgr in the Trust Zone Reduction project, the decisions we made in the design of the AuthMgr protocol and the challenges encountered in implementing AuthMgr in Trusty, while adhering to those design decisions.

### Motivation

Non secure clients (the clients outside the TEE) should not be able to set up direct connections to the critical TEE services, because of:

1. Impersonation attacks:

   E.g. widevine TA can impersonate keymint TA to access keymint TA’s secrets.
   When the clients are inside the TEE, this is prevented via the unique UUID assigned to each client and the ACLs based on such UUIDs.
2. Rollback attacks:

   E.g. Once the keymint TA is upgraded to security version 3 (or any component in the bootchain leading upto the keymint TA is upgraded for that matter),
   an older version of the keymint TA tries to access the secrets of the latest version.
   When the clients are bundled in the same TEE image, this is not a concern.

![](./images/fig_1_ext_client_to_tee.png)

**Fig 1**: External clients should not be allowed to directly connect to critical TEE services.

This calls for:

1. a dedicated TEE service (a.k.a AuthMgr) which performs the authentication, authorization and enforce rollback protection on the external clients,
1. enforcement of the permissions at the critical TEE services s.t. only AuthMgr can set up connections on behalf of the external clients.
1. enforcement at the critical TEE services such that the external clients can talk to TEE services only over the authorized connections set up by the AuthMgr.
1. enabling the client and the critical TEE services to communicate independent of AuthMgr, once the authorized connection is set up.

![](./images/fig_2_authmgr_why.png)

**Fig 2**: High level overview of how external clients should talk to critical TEE services

### Design Decisions:

This section summarizes the decisions made during the design of the protocol to accomplish the aforementioned motivation, some of which lead to implementation challenges and calls for special requirements in the TEE environment.

1. Provide a standardized interface (i.e. AIDL over binder RPC) for external clients to authenticate to TEE services.
1. DICE based authentication and enforcement of rollback protection (signing key, DICE certificate and policy)
1. Use FFA-VM-ID assigned to the pVM to prevent person-in-the-middle attacks.
1. AuthMgr-BE assigns a unique sequence number to each client, in order to prevent use-after-destroy attacks.
1. Assign a dedicated component in a pVM (a.k.a AuthMgr-FE) which has access to the DICE artifacts of the pVM (the AuthMgr service in the TEE is named as AuthMgr-BE).
1. Reuse the authentication and enforcement of the rollback protection on the pVM for different clients connecting from the same pVM (or the same client connecting multiple times).

This calls for two types of connection (use a command byte to indicate which type):

  - **Type 1**: (per-boot) authenticated connection between AuthMgr-FE (in PVM) and AuthMgr-BE (in TEE)
  - **Type 2**: new connection to be authorized for each client who wants to talk to a critical TEE service.

Connection type 2 is authorized based on the trust established on connection type 1.

1. Expose a **single port for AuthMgr-BE TA** (for setting up both types of connections).
1. Make the connection **handover** from an external client **transparent** to the critical TEE service's AIDL interface (i.e. not adding any new methods to the AIDL interface for this).
1. Authentication and connection setup phase should have minimal round-trips.
1. Abstract the vendor agnostic logic of the AuthMgr protocol into authMgr-core library, which can be re-used, with vendor specific implementations being invoked via traits (e.g. crypto operations, handing over of connection type 2 to the TEE service upon client authorization)

![](./images/fig_3_authmgr_high_level.png)

**Fig 3**: Overview of the key components and key steps involved in communication between an external client and a TEE service, based on the aforementioned design decisions for AuthMgr.

### Deriving requirements for AuthMgr-BE:

This section lists the challenges encountered when implementing AuthMgr-BE in Trusty adhering to the aforementioned motivations/design decisions and derives the requirements to overcome those challenges.

<table>
  <tr>
    <td><p>Index</p></td>
    <td><p><strong>Motivation/Design Decision</strong></p></td>
    <td><p><strong>Challenge</strong></p></td>
    <td><p><strong>Requirements to fulfill column #2 and/or #3</strong></p></td>
  </tr>
  <tr>
    <td><p>1</p></td>
    <td><p>- Provide a standardized interface for authmgr (AIDL over binder RPC)</p><p>- Client needs to setup a binder RPC session with the critical TEE service upon successful authorization</p></td>
    <td><p>Cannot setup a binder RPC session with authmgr on a given connection, tear it down, and set up a binder RPC session with hwcrypto on the same connection <strong>=></strong> cannot have a single binder RPC service covering all the steps of authmgr protocol</p></td>
    <td><p>Need connection type 2 to be set up out-of-band (as a raw ipc connection) of the authmgr binder rpc service.</p></td>
  </tr>
  <tr>
    <td><p>2</p></td>
    <td><p>- Single port for AuthMgr-BE</p><p>- Need for setting up two types of connections with AuthMgr-BE</p></td>
    <td><p>N/A</p></td>
    <td><p>Need a service endpoint other than the binder RPC service in AuthMgr-BE TA</p></td>
  </tr>
  <tr>
    <td><p>3</p></td>
    <td><p>- Make "connection handover" transparent to the binder RPC service implementing the critical TEE service</p></td>
    <td><p>N/A</p></td>
    <td><p>Need a service endpoint other than the binder RPC service in the critical TEE service TA</p></td>
  </tr>
  <tr>
    <td><p>4</p></td>
    <td><p>[<strong>Req 2, 3</strong>] Additional endpoint in the AuthMgr-BE TA and in the critical TEE service TA need to be able to:</p><p>1. forward connections to the binder RPC service</p><p>2. manually register the forwarded connections in the ipc dispatcher against the binder rpc service, so that the subsequent messages do not hit this endpoint, and flow directly to the rpc service.</p></td>
    <td><p>The legacy Rust tipc user space library didn't allow a service registered in the ipc dispatcher (i.e. handle set in trusty) to get a handle to another service or to the ipc dispatcher itself.</p></td>
    <td><p>The ipc dispatcher of a TA should allow a service to:</p><p>1. manually forward connections to another service</p><p>2. to manually register such connections in the ipc dispatcher.</p></td>
  </tr>
  <tr>
    <td><p>5</p></td>
    <td><p>Spit into two steps, the binder RPC session establishment between the client and the critical TEE service, and allow only AuthMgr-BE to perform step 1, upon client authorization:</p><p>- step 1: Connection setup</p><p>- step 2: Establish the binder RPC session on the pre-setup connection</p></td>
    <td><p>The connection setup step of the <a href="https://partner-android.googlesource.com/platform/frameworks/native/+/refs/heads/trunk-widevine_oemcrypto-fs-release/libs/binder/RpcServer.cpp#430">binder RPC session establishment</a> cannot be in a synchronous call, due to a <a href="https://partner-android.googlesource.com/platform/frameworks/native/+/refs/heads/trunk-widevine_oemcrypto-fs-release/libs/binder/trusty/RpcTransportTipcTrusty.cpp#216">blocking call</a>, unlike it is documented in the API:`setupPreconnectedClient`</p></td>
    <td><p>an <strong>asynchronous</strong> process (possibly in the ipc dispatcher of the TA) which can perform the connection setup (which can be delegated to, during connection handover).</p></td>
  </tr>
  <tr>
    <td><p>6</p></td>
    <td><p>- No response is sent back for the message sent on connection type 2, in order to minimize the round trips.</p><p>- The message on connection type 2 should be received by AuthMgr-BE before it receives the "authorize_client" request on connection type 1.</p></td>
    <td><p>The underlying ipc message dispatching layer in Trusty did not preserve the ordering of the messages sent on two different connections</p></td>
    <td><p>The ipc dispatcher should preserve the ordering of messages sent over two different connections in order to avoid race conditions.</p></td>
  </tr>
  <tr>
    <td><p>7</p></td>
    <td><p>Support for two new client identifiers:</p>
      <ol>
      <li>FFA VM-ID</li>
      <li>Client sequence numbers assigned by AuthMgr-BE</li>
      </ol>
    </td>
    <td><p>The legacy Trusty specific wrapper for the binder RPC server accepted <a href="https://partner-android.googlesource.com/platform/frameworks/native/+/refs/heads/trunk-widevine_oemcrypto-fs-release/libs/binder/rust/rpcbinder/src/server/trusty.rs#164">only UUID as the client id</a>.</p></td>
    <td><p>The TEE specific wrapper for the binder RPC server should accept the <a href="https://partner-android.googlesource.com/trusty/lib/+/refs/heads/trunk-widevine_oemcrypto-fs-release/lib/tipc/rust/src/service.rs#310">new client id types</a> during <a href="https://partner-android.googlesource.com/platform/frameworks/native/+/refs/heads/trunk-widevine_oemcrypto-fs-release/libs/binder/rust/rpcbinder/src/server/trusty.rs#188">connection setup</a>.</p></td>
  </tr>
  <tr>
    <td><p>8</p></td>
    <td><p>[<strong>Req 2</strong>] Two services in AuthMgr-BE performing different steps of the protocol</p></td>
    <td><p>Need to maintain a shared state between the two services</p></td>
    <td><p>The TEE specific wrapper for the binder RPC server should provide a <a href="https://partner-android.googlesource.com/trusty/app/authmgr/+/refs/heads/trunk-widevine_oemcrypto-fs-release/authmgr-be/lib/src/authorization_service.rs#70">callback</a> to be invoked during the rpc session setup to initialize the shared state.</p></td>
  </tr>
</table>

**Table 1**: Deriving the requirements to be addressed when implementing AuthMgr-BE. Note that the derived requirements are listed in the last column of the table and they are referenced by the index in column 1.

## Requirements for Implementing AuthMgr-BE in TEE:

This section abstracts out the key requirements for implementing AuthMgr-BE in any TEE environment based on the above discussion. These requirements are referenced back to the points mentioned in Table 1 above, where appropriate.

1. **AuthMgr-BE TA**:

consists of two components; [_req #2_]

  1. A binder RPC server implementing the [IAuthMgrAuthorization AIDL interface](https://partner-android.googlesource.com/platform/hardware/interfaces/+/refs/heads/trunk-widevine_oemcrypto-fs-release/security/see/authmgr/aidl/android/hardware/security/see/authmgr/IAuthMgrAuthorization.aidl), which:
    1. does not listen on the AuthMgr-BE port;
    1. provides a [callback](https://partner-android.googlesource.com/trusty/app/authmgr/+/refs/heads/trunk-widevine_oemcrypto-fs-release/authmgr-be/lib/src/authorization_service.rs#71) to be invoked during the binder RPC session setup, which is able to:
      1. accept a client connection with a VM_ID; [_req. #7.A_]
      1. initialize a shared state with the service (b) below; [_req. #8_]
  1. A service that listens on the AuthMgr-BE port, which:
    1. is be able to accept the client's VM-ID on connection setup
    1. has a reference to the authorization binder RPC service, to forward connections; [_req. #4_]
    1. [if needed] has a reference to the TA's ipc dispatcher to register the [forwarded] connections; [_req. #4_]
    1. has a shared state with the service (a) above; [_req. #8_]
  1. The vendor agnostic logic of the AuthMgr-BE is provided in the [authmgr-be](https://partner-android.googlesource.com/platform/system/see/authmgr/+/refs/heads/trunk-widevine_oemcrypto-fs-release/authmgr-be/) library. If using it for implementing the AuthMgr-BE TA, [this set of traits](https://partner-android.googlesource.com/platform/system/see/authmgr/+/refs/heads/trunk-widevine_oemcrypto-fs-release/authmgr-be/src/traits.rs) should be implemented with the vendor specific logic, and the state shared between services (a) and (b) is an instance of this [AuthMgrBE struct](https://partner-android.googlesource.com/platform/system/see/authmgr/+/refs/heads/trunk-widevine_oemcrypto-fs-release/authmgr-be/src/authorization.rs#49).

Please find the Trusty specific implementation of AuthMgr BE TA [here](https://partner-android.googlesource.com/trusty/app/authmgr/+/refs/heads/trunk-widevine_oemcrypto-fs-release/authmgr-be/).

1. **Each TA that provides a critical TEE service [e.g. HWCrypto, SecureStorage**]:
  1. should provide an endpoint (that is separate from the binder RPC service that implements the critical TEE service) which; [_req. #3_]
    1. exposes an API for connection handover from external clients
    1. **must enforce** that it can only be accessed by AuthMgr-BE TA
    1. has a reference to the binder RPC service for the critical TEE service
    1. [if needed] has a reference to the TA's ipc dispatcher; [_req. #4 for iii, iv_]
  1. binder RPC service implementing the critical TEE service should be able to accept the unique client id assigned by the AuthMgr (i.e. client sequence number) during connection setup.; [_req. #7.B_]

In order to be able to fulfill the aforementioned requirements for the AuthMgr-BE TA and for each TA that provides a critical TEE service, following common infrastructure level capabilities should be present in the TEE:

1. IPC dispatcher used in the TAs:
  1. should preserve the ordering of the messages sent on two different connections; [_req. 6_]
  1. should provide an asynchronous mechanism to accept (and execute) connection handover tasks from the handover service endpoints; [_req. 5_]
1. TEE specific wrapper for the binder RPC service:
  1. should provide a callback to be invoked during the binder RPC session setup
  1. should be able to accept two types of client identifiers during connection setup:
        1. VM-ID
        1. client seq number
        1. TEE specific identifier (in order to identify the AuthMgr-BE during connection handover)

## AuthMgr-BE implementation in Trusty

This section illustrates the detailed steps of how AuthMgr-BE is implemented in Trusty, addressing the challenges and the associated requirements mentioned in Table 1.

- The new tipc Rust user space library addressing the aforementioned requirements can be found [here](https://partner-android.googlesource.com/trusty/lib/+/refs/heads/trunk-widevine_oemcrypto-fs-release/lib/tipc/rust/src/raw/).
- The Trusty specific wrapper for the binder RPC server can be found [here](https://partner-android.googlesource.com/platform/frameworks/native/+/refs/heads/trunk-widevine_oemcrypto-fs-release/libs/binder/rust/rpcbinder/src/server/trusty.rs).

**Notations**:

fd = file descriptor, fd_c = client-side handle of the file descriptor, fd_s = server-side handle

CMD_RPC = command byte indicating the intent to setup **type 1** connection,

CMD_RAW = command byte indicating the intent to setup **type 2** connection

### Phase 1

![](./images/fig_4_authmgr_phase_1.png)

**Fig 4**: Detailed steps of phase 1 of the AuthMgr protocol.

### Phase 2

![](./images/fig_5_authmgr_phase_2.png)

**Fig 5**: Detailed steps of phase 2 of the AuthMgr protocol.

### AuthMgr-BE's Usage of Secure Storage

1. During AuthMgr-BE TA boot time

![](./images/fig_6_authmgr_boot_with_ss.png)

**Fig 6**: AuthMgr-BE TA's interactions with Secure Storage during boot

2. Phase 1: Step 17

![](./images/fig_7_authmgr_ss_phase_2.png)

**Fig 7**: AuthMgr-BE TA's interactions with Secure Storage during phase 1

3. Phase 2: Step 11

Same as Fig 7 above, but we are reading/writing from the secure storage, the client context, instead of instance context.

## Appendix A: AuthMgr-FE Flow:

1. During [init of the AuthMgr-FE TA](https://partner-android.googlesource.com/trusty/app/authmgr/+/refs/heads/trunk-widevine_oemcrypto-fs-release/authmgr-fe/src/lib.rs#161), [AuthMgr-FE instance is created](https://partner-android.googlesource.com/trusty/app/authmgr/+/refs/heads/trunk-widevine_oemcrypto-fs-release/authmgr-fe/src/authorization.rs#150), during which, an binder RPC session is [established to IAuthMgrAuthorization AIDL service](https://partner-android.googlesource.com/trusty/lib/+/refs/heads/trunk-widevine_oemcrypto-fs-release/lib/service_manager/client/src/lib.rs#67) in AuthMgr-BE (with service_manager::wait_for_interface(AUTHMGR_BE_SERVICE_NAME)).
1. The established binder RPC session is used to [authenticate the pvm](https://partner-android.googlesource.com/trusty/app/authmgr/+/refs/heads/trunk-widevine_oemcrypto-fs-release/authmgr-fe/src/authorization.rs#166) during the init phase of the AuthMgr-FE TA.
1. A client calls [wait_for_interface(HWKEY_SERVICE_NAME)](https://partner-android.googlesource.com/trusty/app/authmgr/+/refs/heads/trunk-widevine_oemcrypto-fs-release/authmgr-fe/src/lib.rs#215) [with the TEE service that they want to connect to], which in-turn [calls](https://partner-android.googlesource.com/trusty/lib/+/refs/heads/trunk-widevine_oemcrypto-fs-release/lib/service_manager/client/src/lib.rs#147) into [ITrustyAccessor::addConnection](https://partner-android.googlesource.com/trusty/app/authmgr/+/refs/heads/trunk-widevine_oemcrypto-fs-release/authmgr-fe/src/accessor.rs#153), and the AuthMgr-FE would [execute phase 2](https://partner-android.googlesource.com/platform/system/see/authmgr/+/refs/heads/trunk-widevine_oemcrypto-fs-release/authmgr-fe/src/authorization.rs#124). The [service manager constructs a binder RPC session](https://partner-android.googlesource.com/trusty/lib/+/refs/heads/trunk-widevine_oemcrypto-fs-release/lib/service_manager/client/src/lib.rs#88) to the TEE service from the file descriptor returned from ITrustyAccessor::addConnection.
