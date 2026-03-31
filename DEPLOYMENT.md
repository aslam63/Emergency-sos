# Railway Deployment

This app is already configured for Railway through `railway.toml` and `nixpacks.toml`.

## Before you deploy

Set these Railway variables:

- `SESSION_SECRET`
- `ADMIN_EMAIL`
- `ADMIN_PASSWORD`
- `TWILIO_ACCOUNT_SID`
- `TWILIO_AUTH_TOKEN`
- `TWILIO_PHONE_NUMBER`

Optional variables:

- `APP_BASE_URL`
  Leave this empty on Railway if you want the app to use `RAILWAY_PUBLIC_DOMAIN` automatically.
- `DB_PATH`
  Leave this empty if you attach a Railway volume and want the app to use `RAILWAY_VOLUME_MOUNT_PATH/sos.db`.

## Recommended Railway setup

1. Create a new Railway project from this repo.
2. Attach a volume to the service so the SQLite database survives redeploys.
3. Set the environment variables listed above.
4. Generate a public domain for the service.
5. Deploy.

## Verify after deploy

Open:

- `/`
- `/login.html`
- `/health`

The `/health` route should return JSON showing:

- `"ok": true`
- the detected `appBaseUrl`
- the active `dbPath`

## Notes

- In production, cookies are marked `secure`, so the app should be served over HTTPS.
- If SMS still does not send after deploy, verify your Twilio sender, recipient permissions, and trial-account restrictions.
