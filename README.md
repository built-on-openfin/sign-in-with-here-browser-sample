# Sign in with HERE Enterprise Browser

Sample web app that signs users in with their HERE Enterprise Browser account using OpenID Connect.

The server is a confidential client. It reads the client secret from `.env`, sends the user to HERE with a full-page redirect, exchanges the authorization code, and checks the ID token. It then calls UserInfo with the access token. The page shows the granted scopes and the UserInfo claims. The secret and the access token stay on the server.

Node.js 18 or later. No packages to install.

## Register the app

Each HERE organization registers the app itself. Send that organization's admin:

- App name, for example `Sign in with HERE sample`
- Redirect URI: `http://localhost:8765/callback`
- Confidential client, because this app has a backend
- Refresh tokens are not required

The admin turns on sign-in and sends back the issuer URL, client ID, and client secret. The secret is shown once. Ask for its expiry date. The default is 90 days.

## Configure

```bash
cp .env.example .env
```

Set `ISSUER`, `CLIENT_ID`, and `CLIENT_SECRET`. `ISSUER` is the organization URL, such as `https://acme.is.here.io`, with no path and no trailing slash.

`REDIRECT_URI` must match the registered URI exactly. If you change `PORT`, change the port in `REDIRECT_URI` and register that URI too.

`SCOPES` defaults to `openid profile email`. Add `offline_access` only when the admin has enabled refresh tokens. If you ask for a scope the app is not allowed, sign-in fails with `invalid_scope`. This sample does not store or refresh tokens.

Do not commit `.env`.

## Run

```bash
npm run run
```

Open [http://localhost:8765](http://localhost:8765) in HERE Enterprise Browser. Sign in. If that browser is already signed in to HERE, you come straight back here. The page lists the scopes and the claims returned by UserInfo.

Sign out ends this app's session only. It does not sign the user out of HERE.

The session is kept in memory. Restarting the server signs the user out of the sample.

## What the server sends

On every sign-in it sends `state`, a `nonce`, and a PKCE S256 challenge, then exchanges the code with `client_secret_post` and the same code verifier. HERE rejects an authorize request that leaves out `state` or PKCE.

The ID token is checked locally: ES256 against the issuer's JWKS, then `iss`, `aud`, `exp`, and `nonce`. The server then sends the access token as `Authorization: Bearer` to the UserInfo endpoint from discovery. Sign-in fails if that `sub` does not match the ID token. The app keeps its own session. The ID token is not that session, and the access token is not stored.

Use `sub` as the user id. Do not match users on email. HERE does not verify email addresses.
