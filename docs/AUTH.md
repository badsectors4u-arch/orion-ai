# Login flow (2FA is mandatory for every user)

1. `POST /api/auth/login` (organization, email, username, password)
   - 2FA already set up -> `{mfa_required, mfa_token, methods}`
   - no 2FA yet        -> `{mfa_enrollment_required, enroll_token}`
   Neither token is a session; the API rejects them everywhere except the 2FA endpoints.
2. Second factor -> real `access_token`:
   - authenticator app: `POST /api/auth/mfa/totp {code}`
   - FaceID / Windows Hello / security key (WebAuthn): `POST /api/auth/mfa/webauthn/begin`, then `/complete`
   - recovery code: `POST /api/auth/mfa/recovery {code}`
3. First-time enrollment (with the enroll token): `/api/mfa/totp/begin` + `/confirm`, or
   `/api/mfa/webauthn/register/begin` + `/complete`. The first enrollment returns 8 one-time
   recovery codes (shown once) and the session token.

Lost phone/device: an Admin calls `POST /api/users/{id}/reset-mfa`; the user enrolls again at next login.

WebAuthn notes: the server stores only a public key (never a face or fingerprint). Browsers require
HTTPS except on localhost, and `WEBAUTHN_RP_ID` must be the hostname users open Orion at (not an IP).
Rotating `SECRET_KEY` invalidates enrolled authenticator apps.
