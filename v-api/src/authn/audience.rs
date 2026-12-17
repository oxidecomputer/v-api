// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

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

    /// Get the audience that a resource URI identifies. An absent resource is the REST API.
    pub fn for_resource(public_url: &str, resource: Option<&str>) -> Option<Self> {
        match resource {
            None => Some(Self::Api),
            Some(resource) if resource == Self::Api.uri(public_url) => Some(Self::Api),
            #[cfg(feature = "mcp")]
            Some(resource) if resource == Self::Mcp.uri(public_url) => Some(Self::Mcp),
            Some(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Audience;

    /// Each audience is identified by its own resource URI, and an absent resource is the REST
    /// API.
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
        assert_eq!(
            None,
            Audience::for_resource(public_url, Some("https://elsewhere.example.com/mcp"))
        );
    }
}
