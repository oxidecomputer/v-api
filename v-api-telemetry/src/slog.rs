// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use slog::{Drain, KV, Key, Level, Logger, OwnedKVList, Record, Serializer};
use std::{
    fmt,
    panic::{RefUnwindSafe, UnwindSafe},
};
use url::form_urlencoded;

/// A pass that rewrites the value of a slog field before the field is forwarded
/// to tracing
pub trait Redaction: Send + Sync + RefUnwindSafe + UnwindSafe {
    /// Rewrite the value of the field with the given key
    fn redact(&self, key: &str, value: String) -> String;
}

/// A redaction pass that hides the values of named query parameters in the
/// request uri
pub struct QueryRedaction {
    parameters: Vec<String>,
}

impl QueryRedaction {
    /// The query parameters that the OAuth flows use to carry secrets.
    pub const OAUTH_PARAMETERS: [&str; 7] = [
        "access_token",
        "client_secret",
        "code",
        "code_verifier",
        "id_token",
        "refresh_token",
        "state",
    ];

    /// Create a pass that hides the values of the named query parameters
    pub fn new<I, S>(parameters: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            parameters: parameters.into_iter().map(Into::into).collect(),
        }
    }

    fn redact_query(&self, query: &str) -> String {
        query
            .split('&')
            .map(|pair| {
                let raw_name = pair.split_once('=').map_or(pair, |(name, _)| name);

                // The name is decoded so that an encoded name such as c%6Fde is
                // still matched.
                let is_hidden = form_urlencoded::parse(raw_name.as_bytes())
                    .next()
                    .is_some_and(|(name, _)| self.parameters.iter().any(|hidden| *hidden == name));
                if is_hidden {
                    format!("{raw_name}=redacted")
                } else {
                    pair.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("&")
    }
}

impl Default for QueryRedaction {
    fn default() -> Self {
        Self::new(Self::OAUTH_PARAMETERS)
    }
}

impl Redaction for QueryRedaction {
    fn redact(&self, key: &str, value: String) -> String {
        if key == "uri" {
            match value.split_once('?') {
                Some((path, query)) => format!("{path}?{}", self.redact_query(query)),
                None => value,
            }
        } else {
            value
        }
    }
}

/// A slog drain that forwards every record to tracing as an event. Every field
/// value passes through the registered redaction passes in order before it is
/// forwarded.
pub struct TracingDrain {
    redactions: Vec<Box<dyn Redaction>>,
}

impl Default for TracingDrain {
    fn default() -> Self {
        Self {
            redactions: vec![Box::new(QueryRedaction::default())],
        }
    }
}

impl TracingDrain {
    /// Register a redaction pass that runs after the passes already registered
    pub fn with_redaction(mut self, redaction: impl Redaction + 'static) -> Self {
        self.redactions.push(Box::new(redaction));
        self
    }

    /// Create a slog logger that forwards its records through this drain
    pub fn logger(self) -> Logger {
        Logger::root(self.ignore_res(), slog::o!())
    }
}

/// Create a slog logger that forwards its records to tracing with the default
/// redaction
pub fn logger() -> Logger {
    TracingDrain::default().logger()
}

/// The values of a slog record. The values that dropshot attaches to its request
/// logs are kept as their own fields so that they arrive in tracing as
/// structured data.
struct RecordFields<'a> {
    redactions: &'a [Box<dyn Redaction>],
    request_id: Option<String>,
    method: Option<String>,
    uri: Option<String>,
    remote_addr: Option<String>,
    status_code: Option<u64>,
    latency_us: Option<u64>,
    error_message_internal: Option<String>,
    error_message_external: Option<String>,
    other: Vec<String>,
}

impl<'a> RecordFields<'a> {
    fn new(redactions: &'a [Box<dyn Redaction>]) -> Self {
        Self {
            redactions,
            request_id: None,
            method: None,
            uri: None,
            remote_addr: None,
            status_code: None,
            latency_us: None,
            error_message_internal: None,
            error_message_external: None,
            other: Vec::new(),
        }
    }

    fn other(&self) -> Option<String> {
        (!self.other.is_empty()).then(|| self.other.join(" "))
    }
}

impl Serializer for RecordFields<'_> {
    fn emit_arguments(&mut self, key: Key, val: &fmt::Arguments<'_>) -> slog::Result {
        let value = self
            .redactions
            .iter()
            .fold(val.to_string(), |value, redaction| {
                redaction.redact(key.as_str(), value)
            });
        match key.as_str() {
            "req_id" => self.request_id = Some(value),
            "method" => self.method = Some(value),
            "uri" => self.uri = Some(value),
            "remote_addr" => self.remote_addr = Some(value),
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
        let mut fields = RecordFields::new(&self.redactions);

        // The values of the record are read last so that they win over the
        // logger's values.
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
