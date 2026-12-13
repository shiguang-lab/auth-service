# Plasmic unified identity

The product uses `plasmic-studio.shiguanglab.com` and `plasmic-canvas.shiguanglab.com`.
Add both to `ALLOWED_RETURN_ORIGINS` and grant `plasmic:access` through IAM policy.
The gateway authorizes the product with audience `plasmic-api`; Studio validates
RS256 `sg-identity+jwt` assertions and references users by `sub` in business tables.

Register `plasmicapp` with the exact redirect URI
`https://shiguanglab.com/auth/apps/plasmicapp/callback`, scopes
`web:session offline_access`, audience `plasmicapp`, webAppUrl
`https://plasmic-studio.shiguanglab.com/`, and entitlement `plasmic:access`.
Set `sessionPolicy` to `{"type":"device","idleTimeoutSeconds":2592000}`.
Only this registration enables the device policy; other client registrations and
the global browser TTLs remain unchanged. New consent creates an independent
device grant with a 30-day inactivity deadline. Desktop encrypts its rotating
refresh credential using the OS credential store, then uses it on demand to
restore short-lived IAM cookies through one-use web-session tickets. Background
cookie checks do not renew the device grant. Device logout revokes the device
without deleting the browser's upstream SSO session.

The private identity API uses the service `IDENTITY_API_TOKEN` bearer credential:

- POST `/v1/identity/users/batch-get`: `{ids: string[]}`, max 200; returns canonical
  `id`, `loginName`, `displayName`, `email`, `emailVerified`, `state`, and optional
  `avatarUrl`.
- POST `/v1/identity/users/by-email`: `{email: string}`; returns `{user: {id}}` only for
  an exact verified active primary email, otherwise `{user: null}`. This resolves
  business invitations and never performs product sign-in.
- POST `/v1/identity/users/query`: `{query: string, limit?: number}`; bounded active
  user search for product administration. It uses the existing directory search
  implementation and validation/rate limits. Points service credentials do not
  authorize these generic endpoints.

Studio session/logout routes are exact gateway routes to auth-service with the
shared cookie and gateway credential forwarded. Browser writes retain IAM origin
validation; product APIs check the Studio/canvas origin independently.
