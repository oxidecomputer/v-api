-- The resource (RFC 8707) that a login attempt requested an access token for
ALTER TABLE login_attempt ADD COLUMN resource VARCHAR;
