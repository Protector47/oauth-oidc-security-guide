# 06. Mobile and native apps

Controls: OA-38 to OA-40. Background: RFC 8252 (OAuth 2.0 for Native Apps).

Native apps are public clients (OA-15). They use authorization code with PKCE S256, no client secret, and refresh token rotation.

## Use the system browser (OA-38)

| Platform | Use | Do not use |
| --- | --- | --- |
| iOS | ASWebAuthenticationSession | WKWebView, SFSafariViewController for new code |
| Android | Custom Tabs (via AppAuth) | WebView |
| Desktop | Default browser + loopback redirect | Embedded browser controls |
| CLI | Device grant, or browser + loopback | Asking for the password |

With an embedded webview the app controls the login page. It can read what the user types and inject script. Passkeys and password managers mostly do not work there, and many IdPs block webviews. AppAuth for iOS and Android handles the browser, PKCE, and redirect handling. Use it or the IdP's SDK built on the same pattern.

## Redirect URIs (OA-39)

In order of preference:

1. Claimed https links: Universal Links on iOS, verified App Links on Android. The OS checks your domain's association file, so another app cannot claim the URI.
2. Reverse domain custom scheme: `com.example.orders:/oauth2redirect`. Another app can register the same scheme, which is why PKCE is mandatory.
3. Loopback for desktop: `http://127.0.0.1:{port}/callback` with a random port. Not `localhost`.

Association files:

```bash
curl -s https://orders.example.com/.well-known/apple-app-site-association | jq .
curl -s https://orders.example.com/.well-known/assetlinks.json | jq .
```

The linter flags non reverse domain custom schemes on native clients (OAL015) and `localhost` loopback redirects (OAL003).

## Token storage (OA-40)

| Item | iOS | Android |
| --- | --- | --- |
| Refresh token | Keychain, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` | Encrypted storage with a Keystore backed key |
| Access token | Memory | Memory |
| DPoP private key | Secure Enclave key | Keystore, StrongBox where present |

Exclude token storage from backups. Do not write tokens to logs, crash reports, or analytics. Clear storage on logout and call the revocation endpoint.

## Things that do not belong in the app

- Client secrets, API keys for your backend, signing keys. If a call needs a secret, your backend makes it.
- Debug flags that switch the issuer or turn off TLS validation in release builds.
- Long lived access tokens to avoid building refresh logic.

## Review questions

- Is login in the system browser on every platform?
- What redirect URI does each platform use? Are association files in place?
- Where are refresh tokens stored? Are they excluded from backups?
- Is there any secret in the shipped binary? Check the release build, not the source.
