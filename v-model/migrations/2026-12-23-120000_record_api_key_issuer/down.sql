ALTER TABLE api_key
    DROP CONSTRAINT api_key_issuer_complete,
    DROP COLUMN issuer_kind,
    DROP COLUMN issuer_id;

DROP TYPE PRINCIPAL_KIND;
