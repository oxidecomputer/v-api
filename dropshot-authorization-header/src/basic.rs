// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use async_trait::async_trait;
use base64::{Engine, prelude::BASE64_STANDARD};
use dropshot::{
    ApiEndpointBodyContentType, ExtensionMode, ExtractorMetadata, HttpError, RequestContext,
    ServerContext, SharedExtractor,
};
use http::{HeaderMap, header::AUTHORIZATION};

/// Credentials for basic authentication
pub struct BasicAuth {
    username: Option<String>,
    password: Option<String>,
}

impl BasicAuth {
    pub fn new(username: String, password: String) -> Self {
        Self {
            username: Some(username),
            password: Some(password),
        }
    }

    pub fn username(&self) -> Option<&String> {
        self.username.as_ref()
    }

    pub fn password(&self) -> Option<&String> {
        self.password.as_ref()
    }
}

/// Read the basic credentials of an Authorization header. The scheme name is
/// case insensitive (RFC 9110 §11.1).
pub fn basic_from_headers(headers: &HeaderMap) -> BasicAuth {
    let contents = headers
        .get(AUTHORIZATION)
        .and_then(|header| {
            // If the value provided is not a readable string we throw it out
            header
                .to_str()
                .inspect_err(|err| {
                    tracing::info!(?err, "Failed to turn Authorization header into string");
                })
                .ok()
        })
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Basic"))
        .and_then(|(_, token)| {
            BASE64_STANDARD
                .decode(token)
                .inspect_err(|err| {
                    tracing::info!(?err, "Failed to decode basic auth header");
                })
                .ok()
        })
        .and_then(|decoded| {
            String::from_utf8(decoded)
                .inspect_err(|err| {
                    tracing::info!(
                        ?err,
                        "Failed to interpret decoded bytes from authorization header"
                    );
                })
                .ok()
        })
        .and_then(|parsed| {
            parsed
                .split_once(':')
                .map(|(username, password)| (username.to_string(), password.to_string()))
        });

    match contents {
        Some((username, password)) => BasicAuth::new(username, password),
        None => BasicAuth {
            username: None,
            password: None,
        },
    }
}

/// Extracting a basic token should never fail, it should always return
/// `Ok(BasicAuth)`. A BasicAuth struct will only contain a username and
/// password if both values can be constructed from the header values. This
/// extractor is not responsible for checking the value of the token.
#[async_trait]
impl SharedExtractor for BasicAuth {
    async fn from_request<Context: ServerContext>(
        rqctx: &RequestContext<Context>,
    ) -> Result<BasicAuth, HttpError> {
        Ok(basic_from_headers(rqctx.request.headers()))
    }

    fn metadata(_body_content_type: ApiEndpointBodyContentType) -> ExtractorMetadata {
        ExtractorMetadata {
            parameters: vec![],
            extension_mode: ExtensionMode::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue, header::AUTHORIZATION};

    use super::basic_from_headers;

    /// The authentication scheme name is case insensitive
    #[test]
    fn scheme_is_case_insensitive() {
        for value in [
            "Basic dXNlcjpwYXNz",
            "basic dXNlcjpwYXNz",
            "BASIC dXNlcjpwYXNz",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, HeaderValue::from_static(value));
            let auth = basic_from_headers(&headers);

            assert_eq!(
                (Some("user"), Some("pass")),
                (
                    auth.username().map(String::as_str),
                    auth.password().map(String::as_str)
                )
            );
        }
    }

    /// A header of another scheme holds no basic credentials
    #[test]
    fn other_schemes_have_no_credentials() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer token"));

        assert_eq!(None, basic_from_headers(&headers).username());
    }
}
