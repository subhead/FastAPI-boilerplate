# Single Sign-On

The API supports OAuth login through `fastapi-sso`. Password login remains available at `/api/v1/login`. Operators choose which providers to enable through environment configuration.

## Enable SSO

Set SSO environment variables in `src/.env`:

```env
SSO_ENABLED=True
SSO_ENABLED_PROVIDERS=["google","github"]
SSO_CALLBACK_BASE_URL=https://api.example.com/api/v1
SSO_GOOGLE_CLIENT_ID=your-google-client-id
SSO_GOOGLE_CLIENT_SECRET=your-google-client-secret
SSO_GITHUB_CLIENT_ID=your-github-client-id
SSO_GITHUB_CLIENT_SECRET=your-github-client-secret
```

`SSO_CALLBACK_BASE_URL` must be the public `/api/v1` URL for the API. Provider redirect URIs use this pattern:

```text
{SSO_CALLBACK_BASE_URL}/sso/{provider}/callback
```

Example Google callback:

```text
https://api.example.com/api/v1/sso/google/callback
```

## Routes

- `GET /api/v1/sso/{provider}/login` redirects the user to the provider.
- `GET /api/v1/sso/{provider}/callback` processes the provider callback and returns the normal token response.

Successful callbacks return:

```json
{
  "access_token": "...",
  "token_type": "bearer"
}
```

The callback also sets the same HTTP-only `refresh_token` cookie used by password login.

## Supported Providers

Provider availability depends on the installed `fastapi-sso` version. The registry loads providers that can be imported at startup.

Expected provider keys include:

- `google`
- `microsoft`
- `facebook`
- `spotify`
- `fitbit`
- `github`
- `notion`
- `twitter`
- `kakao`
- `naver`
- `gitlab`
- `line`
- `linkedin`
- `yandex`
- `seznam`
- `discord`
- `bitbucket`
- `soundcloud`
- `apple`
- `tidal`

## Account Linking

SSO links accounts by email. If the provider returns an email that already belongs to a non-deleted user, the API signs in that user. If no user exists, the API creates one with a generated username and an unusable random password hash.

Providers that do not return an email are rejected because email is required for account linking.

## Security

- Callback processing uses `async with sso:` to support the concurrency fix in `fastapi-sso>=0.16.0`.
- SSO users are created with the same JWT access token and refresh cookie behavior as password users.
- New SSO users default to non-superuser.
