# Authendiation

Local JWT + JWKS auth service to replicate core Hifrds auth behavior for testing.

## What it provides

- RS256 access token issuance
- RS256 refresh token issuance
- JWKS endpoint at /.well-known/jwks.json
- Access token verification endpoint
- Refresh token rotation endpoint
- Hifrds-like local endpoints for onboarding flow
- Local Turnstile bypass mode for development
- Seeded local database with company/user for testing

## Quick start

1. Install dependencies:
   npm install
2. Copy env file:
   cp .env.example .env
3. Start server:
   npm run start

Server runs on http://localhost:3020 by default.

## Endpoints

- GET /health
- GET /.well-known/jwks.json
- POST /auth/login
- POST /auth/refresh
- GET /auth/verify
- POST /local/seed-admin
- GET /local/db
- POST /api/v16/sendOTPAdminUser
- POST /api/v16/verifyOTPAdminUser
- POST /api/v16/userWorkspaces
- POST /api/v16/getUserInfoWorkSpace
- POST /api/v16/createWorkspace
- POST /api/v16/refresh

### POST /auth/login request body

{
  "user_id": 1001,
  "company_id": 91001,
  "user_type": "Owner",
  "user_status": "Active"
}

### POST /auth/refresh request body

{
  "refreshToken": "<token>"
}

### GET /auth/verify headers

Authorization: Bearer <access token>

## Notes

- Keys are generated on server start for local testing.
- Restarting server rotates keys and invalidates old tokens.
- This replicates token validation style (issuer, kid, RS256, JWKS), not OTP or Turnstile behavior.

## Local testing defaults

- Company: `yogasimman`
- Owner email: `ryogasimman@gmail.com`
- Local OTP bypass code: `77777`

By default `TURNSTILE_MODE=bypass` for local testing. If you set `TURNSTILE_MODE=enforce`, requests must include `cloudFareToken` and optionally match `TURNSTILE_EXPECTED_TOKEN`.
