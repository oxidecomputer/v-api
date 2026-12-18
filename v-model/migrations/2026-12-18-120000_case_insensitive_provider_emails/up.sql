-- Lowercases each email so that provider lookups by email ignore case
CREATE FUNCTION lower_emails(emails TEXT[]) RETURNS TEXT[]
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
    AS $$ SELECT COALESCE(array_agg(lower(email)), '{}') FROM unnest(emails) AS email $$;

CREATE INDEX api_user_provider_lower_emails_idx ON api_user_provider USING GIN (lower_emails(emails));
