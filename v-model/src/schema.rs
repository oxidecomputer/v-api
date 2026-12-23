// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

pub mod sql_types {
    #[derive(diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "attempt_state"))]
    pub struct AttemptState;

    #[derive(diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "mlink_attempt_state"))]
    pub struct MlinkAttemptState;

    #[derive(diesel::sql_types::SqlType)]
    #[diesel(postgres_type(name = "principal_kind"))]
    pub struct PrincipalKind;
}

diesel::table! {
    access_groups (id) {
        id -> Uuid,
        name -> Varchar,
        permissions -> Jsonb,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
        deleted_at -> Nullable<Timestamptz>,
        generation -> Int8,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::PrincipalKind;

    api_key (id) {
        id -> Uuid,
        api_user_id -> Uuid,
        key_signature -> Text,
        permissions -> Nullable<Jsonb>,
        expires_at -> Timestamptz,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
        deleted_at -> Nullable<Timestamptz>,
        issuer_id -> Nullable<Uuid>,
        issuer_kind -> Nullable<PrincipalKind>,
    }
}

diesel::table! {
    api_user (id) {
        id -> Uuid,
        permissions -> Jsonb,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
        deleted_at -> Nullable<Timestamptz>,
        groups -> Array<Nullable<Uuid>>,
        generation -> Int8,
    }
}

diesel::table! {
    api_user_access_token (id) {
        id -> Uuid,
        api_user_id -> Uuid,
        revoked_at -> Nullable<Timestamptz>,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
    }
}

diesel::table! {
    api_user_contact_email (id) {
        id -> Uuid,
        api_user_id -> Uuid,
        email -> Varchar,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
        deleted_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    api_user_provider (id) {
        id -> Uuid,
        api_user_id -> Uuid,
        provider -> Varchar,
        provider_id -> Varchar,
        emails -> Array<Nullable<Text>>,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
        deleted_at -> Nullable<Timestamptz>,
        display_names -> Array<Nullable<Text>>,
    }
}

diesel::table! {
    link_request (id) {
        id -> Uuid,
        source_provider_id -> Uuid,
        source_api_user_id -> Uuid,
        target_api_user_id -> Uuid,
        secret_signature -> Varchar,
        created_at -> Timestamptz,
        expires_at -> Timestamptz,
        completed_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::AttemptState;

    login_attempt (id) {
        id -> Uuid,
        attempt_state -> AttemptState,
        client_id -> Uuid,
        redirect_uri -> Nullable<Varchar>,
        state -> Nullable<Varchar>,
        pkce_challenge -> Nullable<Varchar>,
        pkce_challenge_method -> Nullable<Varchar>,
        authz_code -> Nullable<Varchar>,
        expires_at -> Nullable<Timestamptz>,
        error -> Nullable<Varchar>,
        scope -> Varchar,
        provider -> Varchar,
        provider_pkce_verifier -> Nullable<Varchar>,
        provider_authz_code -> Nullable<Varchar>,
        provider_error -> Nullable<Varchar>,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
        grant_type -> Varchar,
        device_code -> Nullable<Varchar>,
        provider_device_code -> Nullable<Varchar>,
    }
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::MlinkAttemptState;

    magic_link_attempt (id) {
        id -> Uuid,
        attempt_state -> MlinkAttemptState,
        magic_link_client_id -> Uuid,
        medium -> Varchar,
        channel -> Varchar,
        recipient -> Varchar,
        redirect_uri -> Varchar,
        scope -> Varchar,
        nonce_signature -> Varchar,
        expiration -> Timestamptz,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
    }
}

diesel::table! {
    magic_link_client (id) {
        id -> Uuid,
        created_at -> Timestamptz,
        deleted_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    magic_link_client_redirect_uri (id) {
        id -> Uuid,
        magic_link_client_id -> Uuid,
        redirect_uri -> Varchar,
        created_at -> Timestamptz,
        deleted_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    magic_link_client_secret (id) {
        id -> Uuid,
        magic_link_client_id -> Uuid,
        secret_signature -> Varchar,
        created_at -> Timestamptz,
        deleted_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    mapper_event (id) {
        id -> Uuid,
        mapper_id -> Uuid,
        mapper_name -> Varchar,
        user_id -> Uuid,
        rule -> Jsonb,
        source -> Varchar,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    mapper (id) {
        id -> Uuid,
        name -> Varchar,
        rule -> Jsonb,
        activations -> Nullable<Int4>,
        max_activations -> Nullable<Int4>,
        depleted_at -> Nullable<Timestamptz>,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
        deleted_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    oauth_client (id) {
        id -> Uuid,
        created_at -> Timestamptz,
        deleted_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    oauth_client_assertion (oauth_client_id, jti) {
        oauth_client_id -> Uuid,
        jti -> Varchar,
        expires_at -> Timestamptz,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    oauth_client_key (id) {
        id -> Uuid,
        oauth_client_id -> Uuid,
        thumbprint -> Varchar,
        jwk -> Jsonb,
        created_at -> Timestamptz,
        deleted_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    oauth_client_redirect_uri (id) {
        id -> Uuid,
        oauth_client_id -> Uuid,
        redirect_uri -> Varchar,
        created_at -> Timestamptz,
        deleted_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    oauth_client_secret (id) {
        id -> Uuid,
        oauth_client_id -> Uuid,
        secret_signature -> Varchar,
        created_at -> Timestamptz,
        deleted_at -> Nullable<Timestamptz>,
    }
}

diesel::table! {
    service_account (id) {
        id -> Uuid,
        permissions -> Jsonb,
        generation -> Int8,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
    }
}

diesel::table! {
    service_account_token (id) {
        id -> Uuid,
        oauth_client_id -> Uuid,
        expires_at -> Timestamptz,
        revoked_at -> Nullable<Timestamptz>,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
    }
}

#[cfg(feature = "sagas")]
diesel::table! {
    sagas (saga_id) {
        saga_id -> Uuid,
        name -> Varchar,
        dag -> Jsonb,
        state -> Varchar,
        current_node_id -> Nullable<Uuid>,
        node_claimed_at -> Nullable<Timestamptz>,
        created_at -> Timestamptz,
        updated_at -> Timestamptz,
    }
}
#[cfg(feature = "sagas")]
diesel::table! {
    saga_events (id) {
        id -> BigInt,
        saga_id -> Uuid,
        node_id -> BigInt,
        event_type -> Varchar,
        event_data -> Jsonb,
        created_at -> Timestamptz,
    }
}

diesel::joinable!(api_key -> api_user (api_user_id));
diesel::joinable!(api_user_access_token -> api_user (api_user_id));
diesel::joinable!(api_user_contact_email -> api_user (api_user_id));
diesel::joinable!(api_user_provider -> api_user (api_user_id));
diesel::joinable!(magic_link_attempt -> magic_link_client (magic_link_client_id));
diesel::joinable!(magic_link_client_redirect_uri -> magic_link_client (magic_link_client_id));
diesel::joinable!(magic_link_client_secret -> magic_link_client (magic_link_client_id));
diesel::joinable!(oauth_client_assertion -> oauth_client (oauth_client_id));
diesel::joinable!(oauth_client_key -> oauth_client (oauth_client_id));
diesel::joinable!(oauth_client_redirect_uri -> oauth_client (oauth_client_id));
diesel::joinable!(oauth_client_secret -> oauth_client (oauth_client_id));
diesel::joinable!(service_account -> oauth_client (id));
diesel::joinable!(service_account_token -> oauth_client (oauth_client_id));

#[cfg(feature = "sagas")]
diesel::joinable!(saga_events -> sagas (saga_id));

diesel::allow_tables_to_appear_in_same_query!(
    access_groups,
    api_key,
    api_user,
    api_user_access_token,
    api_user_contact_email,
    api_user_provider,
    link_request,
    login_attempt,
    magic_link_attempt,
    magic_link_client,
    magic_link_client_redirect_uri,
    magic_link_client_secret,
    mapper,
    mapper_event,
    oauth_client,
    oauth_client_assertion,
    oauth_client_key,
    oauth_client_redirect_uri,
    oauth_client_secret,
    service_account,
    service_account_token,
);
