-- Supports looking up providers whose ids are emails, such as magic links, ignoring case
CREATE INDEX api_user_provider_lower_provider_id_idx ON api_user_provider (provider, lower(provider_id));
