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

//! Entrypoint to the AuthMgr BE Trusted App

use authmgr_be_lib::server::main_loop;
use log::debug;

fn log_formatter(record: &log::Record, writer: &mut dyn std::io::Write) -> std::io::Result<()> {
    // line number should be present, so keeping it simple by just returning a 0.
    let line = record.line().unwrap_or(0);
    let file = record.file().unwrap_or("unknown file");
    writer.write_fmt(format_args!(
        "{}: authmgr-be: {}:{} {}\n",
        record.level(),
        file,
        line,
        record.args()
    ))
}

fn main() {
    let config = trusty_log::TrustyLoggerConfig::default()
        .with_min_level(log::Level::Info)
        .format(log_formatter);
    trusty_log::init_with_config(config);
    debug!("starting AuthMgr BE...");
    main_loop().expect("AuthMgr BE service quits unexpectedly.");
}
