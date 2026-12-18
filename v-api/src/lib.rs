// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// MCP support is still experimental. Applications must enable the experimental
// feature to acknowledge that it may change in breaking ways.
#[cfg(all(feature = "mcp", not(feature = "experimental")))]
compile_error!("The mcp feature is experimental and requires the experimental feature");

pub mod authn;
pub mod config;
mod context;
mod email;
pub mod endpoints;
pub mod error;
pub mod mapper;
pub mod messenger;
pub mod permissions;
mod secrets;
mod util;

pub use context::{
    ApiContext, BasePermissions, CallerExtension, ExtensionError, GroupContext, LinkContext,
    LoginContext, MagicLinkContext, MagicLinkMessage, MagicLinkTarget, MappingContext,
    OAuthContext, OAuthError, PresetGroupConfig, PresetMapperConfig, UnauthenticatedCaller,
    UserContext, VApiStorage, VContext, VContextBuilder, VContextBuilderError, VContextError,
    VContextWithCaller, auth::SecretContext,
};
pub use util::response;

// Re-export ArcMap
pub use v_model::ArcMap;
