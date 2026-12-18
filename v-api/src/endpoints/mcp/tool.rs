// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use async_trait::async_trait;
use dropshot::RequestContext;
use schemars::{
    JsonSchema,
    schema::{InstanceType, RootSchema, SingleOrVec},
    schema_for,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::value::RawValue;
use std::collections::BTreeMap;
use thiserror::Error;
use v_model::permissions::Caller;

use super::protocol::JsonObject;
use crate::context::ApiContext;

/// A server context that serves MCP tools
pub trait McpToolContext: ApiContext + Sized {
    /// Get the MCP server that the context exposes
    fn mcp_server(&self) -> &McpToolServer<Self>;
}

/// A tool that MCP clients can call
#[async_trait]
pub trait McpTool<C>: Send + Sync
where
    C: ApiContext,
{
    /// Arguments that the tool is called with
    type Arguments: DeserializeOwned + JsonSchema + Send;
    /// Value that a successful call produces. An output that serializes to a
    /// JSON object is also sent to clients as structured content.
    type Output: Serialize + JsonSchema;

    /// Name that clients call the tool by
    fn name(&self) -> &str;

    /// Description of the tool that is shown to the model
    fn description(&self) -> &str;

    /// Call the tool on behalf of the caller
    async fn call(
        &self,
        rqctx: &RequestContext<C>,
        caller: &Caller<C::AppPermissions>,
        arguments: Self::Arguments,
    ) -> Result<Self::Output, McpToolError>;
}

/// Error that a tool call reports back to the model
#[derive(Debug, Error)]
#[error("{0}")]
pub struct McpToolError(pub String);

/// Error that prevents a tool from being served
#[derive(Debug, Error)]
pub enum McpToolServerError {
    /// MCP clients call tools with a JSON object, so the arguments of every
    /// tool must be one
    #[error("The arguments of tool {0} are not a JSON object")]
    ArgumentsNotAnObject(String),
}

/// Description of the Mcp tool server and what tools are available for a
/// model to use
pub struct McpToolServer<C> {
    name: String,
    version: String,
    tools: BTreeMap<String, RegisteredTool<C>>,
}

/// A served tool along with the schema of its arguments
struct RegisteredTool<C> {
    input_schema: RootSchema,
    tool: Box<dyn ServedTool<C>>,
}

impl<C> McpToolServer<C>
where
    C: ApiContext,
{
    /// Create a server with no tools
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            tools: BTreeMap::new(),
        }
    }

    /// Make a tool available to mcp callers. A tool with the same name is replaced.
    pub fn tool<T>(mut self, tool: T) -> Result<Self, McpToolServerError>
    where
        T: McpTool<C> + 'static,
    {
        let input_schema = object_schema::<T::Arguments>()
            .ok_or_else(|| McpToolServerError::ArgumentsNotAnObject(tool.name().to_string()))?;
        self.tools.insert(
            tool.name().to_string(),
            RegisteredTool {
                input_schema,
                tool: Box::new(tool),
            },
        );
        Ok(self)
    }

    /// Get the name and version that identify the server to clients
    pub(crate) fn info(&self) -> ServerInfo<'_> {
        ServerInfo {
            name: &self.name,
            version: &self.version,
        }
    }

    /// Get the definitions of the tools that the server serves
    pub(crate) fn definitions(&self) -> Vec<ToolDefinition<'_>> {
        self.tools
            .values()
            .map(|registered| registered.tool.definition(&registered.input_schema))
            .collect()
    }

    /// Get a registered tool
    pub(crate) fn get(&self, name: &str) -> Option<&dyn ServedTool<C>> {
        self.tools
            .get(name)
            .map(|registered| registered.tool.as_ref())
    }
}

/// The name and version that identify a server to clients
#[derive(Debug, Serialize)]
pub(crate) struct ServerInfo<'a> {
    name: &'a str,
    version: &'a str,
}

/// The definition that clients discover a tool by
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ToolDefinition<'a> {
    name: &'a str,
    description: &'a str,
    input_schema: &'a RootSchema,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_schema: Option<RootSchema>,
}

/// The output of a successful tool call
#[derive(Debug)]
pub(crate) enum ToolOutput {
    /// An output that clients receive only as text
    Text(String),
    /// An output that is a JSON object described by the tool's output schema
    Structured(Box<RawValue>),
}

/// Get the schema of a type that serializes to a JSON object
fn object_schema<T>() -> Option<RootSchema>
where
    T: JsonSchema,
{
    let schema = schema_for!(T);
    (schema.schema.instance_type == Some(SingleOrVec::Single(Box::new(InstanceType::Object))))
        .then_some(schema)
}

/// A tool whose arguments and output are JSON values
#[async_trait]
pub(crate) trait ServedTool<C>: Send + Sync
where
    C: ApiContext,
{
    /// Get the definition that clients discover the tool by
    fn definition<'a>(&'a self, input_schema: &'a RootSchema) -> ToolDefinition<'a>;

    /// Call the tool on behalf of the caller
    async fn call(
        &self,
        rqctx: &RequestContext<C>,
        caller: &Caller<C::AppPermissions>,
        arguments: Option<JsonObject>,
    ) -> Result<ToolOutput, McpToolError>;
}

#[async_trait]
impl<C, T> ServedTool<C> for T
where
    C: ApiContext,
    T: McpTool<C>,
{
    fn definition<'a>(&'a self, input_schema: &'a RootSchema) -> ToolDefinition<'a> {
        ToolDefinition {
            name: self.name(),
            description: self.description(),
            input_schema,
            output_schema: object_schema::<T::Output>(),
        }
    }

    async fn call(
        &self,
        rqctx: &RequestContext<C>,
        caller: &Caller<C::AppPermissions>,
        arguments: Option<JsonObject>,
    ) -> Result<ToolOutput, McpToolError> {
        let arguments = serde_json::from_str(arguments.as_ref().map_or("{}", JsonObject::get))
            .map_err(|err| McpToolError(format!("Invalid arguments: {err}")))?;
        let output = McpTool::call(self, rqctx, caller, arguments).await?;
        let json = serde_json::value::to_raw_value(&output)
            .map_err(|err| McpToolError(format!("Failed to serialize the tool output: {err}")))?;
        Ok(match object_schema::<T::Output>() {
            Some(_) => ToolOutput::Structured(json),
            None => ToolOutput::Text(json.get().to_string()),
        })
    }
}
