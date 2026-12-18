// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use chrono::{DateTime, Utc};
use dropshot::{
    ClientErrorStatusCode, HttpError, HttpResponseCreated, HttpResponseOk, RequestContext,
};
use newtype_uuid::TypedUuid;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::instrument;
use v_model::{
    Mapper, MapperId, NewMapper,
    permissions::{AsScope, Permission, PermissionStorage},
    schema_ext::MapperKind,
    storage::AccessGroupFilter,
};

use crate::{
    context::{ApiContext, VContextWithCaller, mapping::AddMapperError},
    mapper::IdentityResolverError,
    permissions::{VAppPermission, VPermission},
    response::{bad_request, client_error, internal_error},
};

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListMappersQuery {
    /// Include depleted and expired mappers in the returned results
    include_depleted: Option<bool>,
}

#[instrument(skip(rqctx), err(Debug))]
pub async fn get_mappers_op<T>(
    rqctx: &RequestContext<T>,
    query: ListMappersQuery,
) -> Result<HttpResponseOk<Vec<Mapper>>, HttpError>
where
    T: ApiContext,
    T::AppPermissions: Permission + From<VPermission> + AsScope + PermissionStorage,
{
    let ctx = rqctx.v_ctx();
    let caller = ctx.get_caller(rqctx).await?;

    Ok(HttpResponseOk(
        ctx.mapping
            .get_mappers(&caller, query.include_depleted.unwrap_or(false))
            .await?,
    ))
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct CreateMapper {
    name: String,
    rule: Value,
    max_activations: Option<i32>,
    /// The mapper does not activate at or after this time
    expires_at: Option<DateTime<Utc>>,
}

#[instrument(skip(rqctx, body), err(Debug))]
pub async fn create_mapper_op<T>(
    rqctx: &RequestContext<T>,
    body: CreateMapper,
) -> Result<HttpResponseCreated<Mapper>, HttpError>
where
    T: ApiContext,
    T::AppPermissions: VAppPermission,
{
    if body
        .expires_at
        .is_some_and(|expires_at| expires_at <= Utc::now())
    {
        return Err(bad_request("Expiration must be in the future"));
    }

    let (ctx, caller) = rqctx.as_ctx().await?;
    let visible_groups = ctx
        .group
        .list_groups(&caller, AccessGroupFilter::default())
        .await?;
    let mapper = ctx
        .mapping
        .add_mapper(
            &caller,
            &visible_groups,
            &NewMapper {
                id: TypedUuid::new_v4(),
                name: body.name,
                rule: body.rule,
                activations: body.max_activations.map(|_| 0),
                max_activations: body.max_activations,
                expires_at: body.expires_at,
                kind: MapperKind::Rule,
                group_id: None,
            },
        )
        .await
        .map_err(|err| match err {
            AddMapperError::InvalidRule => bad_request("Invalid rule payload"),
            err @ AddMapperError::UnsupportedProvider(_) => bad_request(err),
            AddMapperError::Identity(err @ IdentityResolverError::NotFound(_)) => bad_request(err),
            AddMapperError::Identity(err) => internal_error(err),
            AddMapperError::Resource(err) => err.into(),
        })?;

    Ok(HttpResponseCreated(mapper))
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct MapperPath {
    mapper_id: TypedUuid<MapperId>,
}

#[instrument(skip(rqctx), err(Debug))]
pub async fn delete_mapper_op<T>(
    rqctx: &RequestContext<T>,
    path: MapperPath,
) -> Result<HttpResponseOk<Mapper>, HttpError>
where
    T: ApiContext,
    T::AppPermissions: Permission + From<VPermission> + AsScope + PermissionStorage,
{
    let (ctx, caller) = rqctx.as_ctx().await?;

    // Preset mappers cannot be deleted via the API — they are managed
    // via service configuration.
    if ctx.mapping.is_preset(&path.mapper_id) {
        return Err(client_error(
            ClientErrorStatusCode::CONFLICT,
            "Preset mappers are managed via service configuration and cannot be deleted at runtime",
        ));
    }

    Ok(HttpResponseOk(
        ctx.mapping.remove_mapper(&caller, &path.mapper_id).await?,
    ))
}
