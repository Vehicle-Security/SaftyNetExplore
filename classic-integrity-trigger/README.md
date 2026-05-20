# Classic Integrity Trigger

Minimal APK for exercising the Play Integrity classic API from a foreground app.

## What it does

- Calls `IntegrityManager.requestIntegrityToken(IntegrityTokenRequest)` with a fresh URL-safe Base64 nonce on every request.
- Uses one button only. It never auto-detects or loops in the background.
- Optionally sets `cloudProjectNumber` for apps distributed outside Google Play.
- Optionally POSTs the token to a decode backend and refreshes the BASIC / DEVICE / STRONG verdict display.
- Shows token length and preview in the UI, and stores the full token under the app-private `files/classic-integrity/` directory.

Classic requests recompute the integrity verdict for each request, so this is the request type to use when you want a fresh DroidGuard / Play Integrity run for every sample. The returned token must be decoded and verified on a secure backend or through Google's server-side decode API. The APK does not put service-account credentials or Play Console decryption keys on-device.

## Build

From this repository root, using a local Gradle installation:

```powershell
gradle -p .\classic-integrity-trigger assembleDebug
```

Output APK:

```text
classic-integrity-trigger/app/build/outputs/apk/debug/app-debug.apk
```

## Install and run

```powershell
adb install -r .\classic-integrity-trigger\app\build\outputs\apk\debug\app-debug.apk
adb shell monkey -p dev.codex.integrityclassic 1
```

If the app is not distributed through Google Play, enter the linked Google Cloud project number before requesting a token.

To show BASIC / DEVICE / STRONG in the app, enter a backend URL. The app sends:

```json
{
  "packageName": "dev.codex.integrityclassic",
  "nonce": "base64url-nonce",
  "integrityToken": "token-from-play-integrity"
}
```

The backend can return either Google's `decodeIntegrityToken` response directly:

```json
{
  "tokenPayloadExternal": {
    "deviceIntegrity": {
      "deviceRecognitionVerdict": [
        "MEETS_BASIC_INTEGRITY",
        "MEETS_DEVICE_INTEGRITY",
        "MEETS_STRONG_INTEGRITY"
      ]
    }
  }
}
```

or the same payload wrapped as `{ "payload": ... }`. The app marks:

- `BASIC` pass when `MEETS_BASIC_INTEGRITY` is present.
- `DEVICE` pass when `MEETS_DEVICE_INTEGRITY` is present.
- `STRONG` pass when `MEETS_STRONG_INTEGRITY` is present.

For local testing from a phone, use the computer's LAN IP, not `localhost`, for example `http://192.168.1.10:8080/decode`.

## Pull saved tokens

```powershell
adb shell run-as dev.codex.integrityclassic ls files/classic-integrity
adb exec-out run-as dev.codex.integrityclassic cat files/classic-integrity/<token-file>.txt > token.txt
```

## Notes

- Play Store and Google Play services must be present and working on the device.
- Play Integrity API must be enabled and linked for the package/signing identity you are testing.
- The debug package id is `dev.codex.integrityclassic`; for production-style tests, use the package name and signing key configured in Play Console.
- Do not cache or reuse classic tokens for verdict decisions; bind each request to a fresh nonce and verify the token server side.
