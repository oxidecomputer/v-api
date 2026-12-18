// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use url::Url;

/// The resource (RFC 8707) that an access token is issued for
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience {
    /// The REST API of the service
    Api,
    /// The MCP endpoint of the service
    #[cfg(feature = "mcp")]
    Mcp,
}

impl Audience {
    /// Get the URI that identifies the resource
    pub fn uri(&self, public_url: &str) -> String {
        match self {
            Self::Api => public_url.to_string(),
            #[cfg(feature = "mcp")]
            Self::Mcp => format!("{public_url}/mcp"),
        }
    }

    /// Get the audience that a resource URI identifies. An absent resource is
    /// assumed to be the REST API.
    pub fn for_resource(public_url: &str, resource: Option<&str>) -> Option<Self> {
        match resource.map(Url::parse) {
            None => Some(Self::Api),
            Some(Ok(resource)) if Self::Api.identifies(public_url, &resource) => Some(Self::Api),
            #[cfg(feature = "mcp")]
            Some(Ok(resource)) if Self::Mcp.identifies(public_url, &resource) => Some(Self::Mcp),
            Some(_) => None,
        }
    }

    /// Check whether the resource URI identifies the audience
    fn identifies(&self, public_url: &str, resource: &Url) -> bool {
        Url::parse(&self.uri(public_url)).is_ok_and(|uri| &uri == resource)
    }
}

#[cfg(test)]
mod tests {
    use super::Audience;

    /// Each audience is identified by its own resource URI, and an absent
    /// resource is the REST API.
    #[test]
    fn resources_identify_their_audience() {
        let public_url = "https://api.example.com";

        assert_eq!(
            Some(Audience::Api),
            Audience::for_resource(public_url, None)
        );
        assert_eq!(
            Some(Audience::Api),
            Audience::for_resource(public_url, Some("https://api.example.com"))
        );
        #[cfg(feature = "mcp")]
        assert_eq!(
            Some(Audience::Mcp),
            Audience::for_resource(public_url, Some("https://api.example.com/mcp"))
        );
        #[cfg(feature = "mcp")]
        assert_eq!(
            Some(Audience::Mcp),
            Audience::for_resource(public_url, Some("HTTPS://API.EXAMPLE.COM/mcp"))
        );
        assert_eq!(
            None,
            Audience::for_resource(public_url, Some("https://elsewhere.example.com/mcp"))
        );
        assert_eq!(
            None,
            Audience::for_resource(public_url, Some("https://api.example.com/MCP"))
        );
    }
}
