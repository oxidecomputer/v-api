// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use slog::{Drain, KV, Key, Level, Logger, OwnedKVList, Record, Serializer};
use std::fmt;

/// A slog drain that forwards every record to tracing as an event
pub struct TracingDrain;

/// Create a slog logger that forwards its records to tracing
pub fn logger() -> Logger {
    Logger::root(TracingDrain.ignore_res(), slog::o!())
}

/// The values of a slog record. The values that dropshot attaches to its request logs are kept
/// as their own fields so that they arrive in tracing as structured data.
#[derive(Default)]
struct RecordFields {
    request_id: Option<String>,
    method: Option<String>,
    uri: Option<String>,
    remote_addr: Option<String>,
    local_addr: Option<String>,
    status_code: Option<u64>,
    latency_us: Option<u64>,
    error_message_internal: Option<String>,
    error_message_external: Option<String>,
    other: Vec<String>,
}

impl RecordFields {
    fn other(&self) -> Option<String> {
        (!self.other.is_empty()).then(|| self.other.join(" "))
    }
}

impl Serializer for RecordFields {
    fn emit_arguments(&mut self, key: Key, val: &fmt::Arguments<'_>) -> slog::Result {
        let value = val.to_string();
        match key.as_str() {
            "req_id" => self.request_id = Some(value),
            "method" => self.method = Some(value),
            "uri" => self.uri = Some(value),
            "remote_addr" => self.remote_addr = Some(value),
            "local_addr" => self.local_addr = Some(value),
            "error_message_internal" => self.error_message_internal = Some(value),
            "error_message_external" => self.error_message_external = Some(value),
            name => self.other.push(format!("{name}={value}")),
        }
        Ok(())
    }

    fn emit_u16(&mut self, key: Key, val: u16) -> slog::Result {
        if key.as_str() == "response_code" {
            self.status_code = Some(u64::from(val));
            Ok(())
        } else {
            self.emit_arguments(key, &format_args!("{val}"))
        }
    }

    fn emit_u128(&mut self, key: Key, val: u128) -> slog::Result {
        if key.as_str() == "latency_us" {
            self.latency_us = Some(u64::try_from(val).unwrap_or(u64::MAX));
            Ok(())
        } else {
            self.emit_arguments(key, &format_args!("{val}"))
        }
    }

    // An absent value is left out rather than recorded as an empty string.
    fn emit_none(&mut self, _key: Key) -> slog::Result {
        Ok(())
    }
}

/// Emit a tracing event at a fixed level from a slog record and its values.
macro_rules! forward {
    ($level:expr, $record:expr, $fields:expr) => {
        tracing::event!(
            target: "slog",
            $level,
            request_id = $fields.request_id.as_deref(),
            http.request.method = $fields.method.as_deref(),
            uri = $fields.uri.as_deref(),
            remote_addr = $fields.remote_addr.as_deref(),
            local_addr = $fields.local_addr.as_deref(),
            http.response.status_code = $fields.status_code,
            latency_us = $fields.latency_us,
            error_message_internal = $fields.error_message_internal.as_deref(),
            error_message_external = $fields.error_message_external.as_deref(),
            fields = $fields.other().as_deref(),
            module = $record.module(),
            "{}",
            $record.msg(),
        )
    };
}

impl Drain for TracingDrain {
    type Ok = ();
    type Err = slog::Error;

    fn log(&self, record: &Record<'_>, values: &OwnedKVList) -> Result<(), slog::Error> {
        let mut fields = RecordFields::default();

        // The values of the record are read last so that they win over the logger's values.
        values.serialize(record, &mut fields)?;
        record.kv().serialize(record, &mut fields)?;

        match record.level() {
            Level::Critical | Level::Error => forward!(tracing::Level::ERROR, record, fields),
            Level::Warning => forward!(tracing::Level::WARN, record, fields),
            Level::Info => forward!(tracing::Level::INFO, record, fields),
            Level::Debug => forward!(tracing::Level::DEBUG, record, fields),
            Level::Trace => forward!(tracing::Level::TRACE, record, fields),
        }

        Ok(())
    }
}
