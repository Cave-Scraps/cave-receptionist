INSERT INTO oauth_clients (
    client_id,
    client_secret_hash,
    redirect_uri,
    tenant_id,
    app_id,
    enabled,
    created_at,
    updated_at
)
VALUES (
    'freestep-core',
    '$2a$10$yQ1QfdMxv.3dg4Q/aeDkhO4RJgyQ05V2NuikJe3cn0GRW9GWwwjjy',
    'http://localhost:6001/api/customer/callback',
    'default',
    'freestep',
    TRUE,
    CURRENT_TIMESTAMP,
    CURRENT_TIMESTAMP
)
ON CONFLICT (client_id) DO NOTHING;
