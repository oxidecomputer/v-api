// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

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
pub mod trace;
mod util;

pub use context::{
    ApiContext, ApiKeyRequest, BasePermissions, CallerExtension, ExtensionError, GroupContext,
    LinkContext, LoginContext, MagicLinkContext, MagicLinkMessage, MagicLinkTarget, MappingContext,
    OAuthContext, OAuthError, PresetGroupConfig, PresetMapperConfig, UnauthenticatedCaller,
    UserContext, VApiStorage, VContext, VContextBuilder, VContextBuilderError, VContextError,
    VContextWithCaller, auth::SecretContext,
};
pub use util::response;
pub use v_api_endpoint::endpoint;

// Re-export ArcMap
pub use v_model::ArcMap;
