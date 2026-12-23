-- Record the principal that issued each API key. The issuer of existing keys was never recorded,
-- so both columns stay empty for them.
CREATE TYPE PRINCIPAL_KIND AS ENUM('user', 'service_account');

ALTER TABLE api_key
    ADD COLUMN issuer_id UUID,
    ADD COLUMN issuer_kind PRINCIPAL_KIND,
    ADD CONSTRAINT api_key_issuer_complete CHECK ((issuer_id IS NULL) = (issuer_kind IS NULL));
