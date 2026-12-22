// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Serves an endpoint backed by a real `VContext` over Postgres and checks that the storage span
//! is recorded inside the context span, which is recorded inside the request span.
//!
//! TEST_DATABASE must be a connection string that does not name a database, for example
//! `postgres://<user>:<pass>@localhost`.

use diesel::{Connection, PgConnection, RunQueryDsl, sql_query};
use dropshot::{
    ApiDescription, ConfigDropshot, ConfigLogging, ConfigLoggingLevel, HttpError, HttpResponseOk,
    RequestContext, ServerBuilder,
};
use newtype_uuid::TypedUuid;
use rsa::{
    PrivateKey, PublicKey,
    pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding},
};
use std::sync::{Arc, Mutex};
use tracing::{Subscriber, span::Id};
use tracing_subscriber::{Layer, layer::Context, prelude::*, registry::LookupSpan};
use uuid::Uuid;
use v_api::{VContext, VContextBuilder, config::ResolvedAsymmetricKey, permissions::VPermission};
use v_model::migrations::run_migrations_quiet;

/// A database that is created and migrated for a single test and dropped afterwards.
struct TestDb {
    base: String,
    name: String,
}

impl TestDb {
    fn new() -> Self {
        let db = Self {
            base: std::env::var("TEST_DATABASE").expect("TEST_DATABASE must be set"),
            name: format!("v_api_span_nesting_{}", Uuid::new_v4().simple()),
        };
        sql_query(format!("CREATE DATABASE {}", db.name))
            .execute(&mut db.admin())
            .expect("Failed to create the test database");
        run_migrations_quiet(&db.url());

        db
    }

    fn url(&self) -> String {
        format!("{}/{}", self.base, self.name)
    }

    // The builtin postgres database always exists, so it is used to create and drop others.
    fn admin(&self) -> PgConnection {
        PgConnection::establish(&format!("{}/postgres", self.base))
            .expect("Failed to connect to the postgres database")
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        sql_query(format!("DROP DATABASE {} WITH (FORCE)", self.name))
            .execute(&mut self.admin())
            .expect("Failed to drop the test database");
    }
}

/// A layer that keeps the names of every closed span along with the names of its ancestors.
/// Each entry starts with the closed span and ends with its root.
#[derive(Clone, Default)]
struct ClosedSpans(Arc<Mutex<Vec<Vec<&'static str>>>>);

impl<S> Layer<S> for ClosedSpans
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(&id) {
            let scope = span.scope().map(|span| span.name()).collect();
            self.0.lock().unwrap().push(scope);
        }
    }
}

struct ServerContext {
    v_ctx: VContext<VPermission>,
}

#[v_api::endpoint {
    method = GET,
    path = "/login-attempt",
}]
async fn get_login_attempt(
    rqctx: RequestContext<ServerContext>,
) -> Result<HttpResponseOk<bool>, HttpError> {
    let attempt = rqctx
        .context()
        .v_ctx
        .login
        .get_login_attempt(&TypedUuid::new_v4())
        .await
        .map_err(|err| HttpError::for_internal_error(err.to_string()))?;

    Ok(HttpResponseOk(attempt.is_some()))
}

fn keys() -> Vec<ResolvedAsymmetricKey> {
    let private = PrivateKey::new(&mut rand::rng(), 2048).expect("Failed to generate a key");
    let public = PublicKey::from(&private);
    let kid = "span-nesting".to_string();

    vec![
        ResolvedAsymmetricKey::LocalSigner {
            kid: kid.clone(),
            private: private
                .to_pkcs8_pem(LineEnding::LF)
                .expect("Failed to encode the private key")
                .to_string()
                .into(),
        },
        ResolvedAsymmetricKey::LocalVerifier {
            kid,
            public: public
                .to_public_key_pem(LineEnding::LF)
                .expect("Failed to encode the public key")
                .into(),
        },
    ]
}

#[tokio::test]
async fn test_storage_spans_nest_inside_context_and_request_spans() {
    let spans = ClosedSpans::default();
    tracing_subscriber::registry().with(spans.clone()).init();

    let db = TestDb::new();
    let builder = VContextBuilder::<VPermission>::new()
        .with_public_url("https://span-nesting.test".to_string())
        .with_storage_url(db.url())
        .with_keys(keys());
    #[cfg(feature = "sagas")]
    let builder = builder.with_saga_backend(TypedUuid::new_v4(), None);
    let v_ctx = builder.build().await.expect("Failed to build the context");

    let mut api = ApiDescription::new();
    api.register(get_login_attempt)
        .expect("Failed to register the endpoint");
    let log = ConfigLogging::StderrTerminal {
        level: ConfigLoggingLevel::Error,
    }
    .to_logger("span-nesting")
    .expect("Failed to create a logger");
    let server = ServerBuilder::new(api, ServerContext { v_ctx }, log)
        .config(ConfigDropshot {
            bind_address: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        })
        .start()
        .expect("Failed to start the server");

    let found = reqwest::get(format!("http://{}/login-attempt", server.local_addr()))
        .await
        .expect("Failed to call the endpoint")
        .json::<bool>()
        .await
        .expect("Failed to read the response");
    assert!(!found);

    server.close().await.expect("Failed to stop the server");

    let closed = spans.0.lock().unwrap().clone();
    let storage = closed
        .iter()
        .find(|scope| scope.first() == Some(&"LoginAttemptStore::get"))
        .unwrap_or_else(|| panic!("No storage span was closed: {closed:#?}"));
    assert_eq!(
        storage,
        &vec![
            "LoginAttemptStore::get",
            "LoginContext::get_login_attempt",
            "request",
        ]
    );
}
