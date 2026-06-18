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

//! Entry point to the AuthMgr BE TA library

#[cfg(test)]
mod authmgr_be_tests;
mod authorization_service;
pub mod crypto;
mod dice_policy_matching_service;
pub mod dice_policy_matching_service_client;
mod handover_service;
pub mod server;

pub use handover_service::default_handover_port_config;
pub use handover_service::HandoverService;
