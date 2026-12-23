// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::fmt::Display;

pub mod cmd;
pub mod err;
pub mod printer;
pub mod store;

use crate::cmd::auth::{login::CliMagicLinkAdapter, oauth::CliOAuthAdapter};
pub use cmd::config::VCliConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VerbosityLevel {
    None,
    All,
}

#[derive(
    Copy, Debug, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Clone, Serialize, Deserialize, Default,
)]
pub enum FormatStyle {
    #[default]
    #[value(name = "json")]
    Json,
    #[value(name = "tab")]
    Tab,
}

impl Display for FormatStyle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json => write!(f, "json"),
            Self::Tab => write!(f, "tab"),
        }
    }
}

pub trait VCliContext<C, P> {
    type ShortToken;
    type LongToken;
    type Error;

    fn config(&self) -> &impl VCliConfig;
    fn config_mut(&mut self) -> &mut impl VCliConfig;
    fn client(&self) -> Option<C>;
    fn printer(&self) -> Option<&P>;
    fn verbosity(&self) -> VerbosityLevel;

    fn oauth_adapter(
        &self,
    ) -> impl CliOAuthAdapter<
        ShortToken = Self::ShortToken,
        LongToken = Self::LongToken,
        Error = Self::Error,
    > + Send
    + Sync
    + 'static;
    fn mlink_adapter(
        &self,
    ) -> impl CliMagicLinkAdapter<Token = Self::LongToken, Error = Self::Error> + Send + Sync + 'static;

    /// Adapter used by the interactive saga browser to fetch sagas and their
    /// details. Consumers implement [`crate::cmd::saga::CliSagaAdapter`] on
    /// their own generated types and return it here.
    #[cfg(all(feature = "sagas", feature = "experimental"))]
    fn saga_adapter(&self) -> impl crate::cmd::saga::CliSagaAdapter + Send + Sync + 'static;
}

pub trait VApiErrorMessage {
    fn message(&self) -> Option<&str>;
    fn error_code(&self) -> Option<&str>;
    fn request_id(&self) -> Option<&str>;
}
