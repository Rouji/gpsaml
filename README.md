# gpsaml — GlobalProtect + SAML (Keycloak) VPN client for Android

Kotlin app on top of the **OpenConnect native engine** (built from
openconnect master, OpenSSL backend, JNI). The native library does the
GlobalProtect protocol, TLS renegotiation, DTLS, and the packet pump;
this app does the SAML login delegation and hands the resulting cookies
to it. Portal defaults to `vpn.example.com`.

## Why not patch the OpenConnect app?

The Android OpenConnect app on Google Play has no public source; the
public `cernekee/ics-openconnect` is from 2017. The maintained path is
openconnect's own `jni.c` + `java/src/.../LibOpenConnect.java`, which
this app uses. The only change to openconnect is
`native/openconnect-saml-passwd.patch`: some gateways require a `passwd`
field (plus portal cookies) alongside the SAML cookie, so the prelogin
form gets those fields pre-filled (`SAMLPASS`, the gpclient Linux value).

## Flow

1. `POST /global-protect/prelogin.esp` (`clientos=Linux`,
   `default-browser=4` for external browser) → `<saml-auth-method>` POST
   + base64 `<saml-request>` to `https://idp.example.com/realms/all/protocol/saml`.
2. The login is opened in the default browser (Firefox — passkeys work
   there). An Intent cannot POST, so a one-shot `127.0.0.1` page
   auto-submits the IdP form. Embedded WebViews cannot do WebAuthn for
   this RP (no Digital Asset Links association; `FOR_BROWSER` needs a
   signature-level permission), so the browser path is the passkey path;
   the WebView login remains as a password-only fallback.
3. PAN's post-auth page redirects to
   `https://applink.gpcloudservice.com/globalprotectcallback/<base64>`
   (the same App Link the official app registers). `SamlCallbackActivity`
   parses the SAML result (`saml-auth-status`, `saml-username`,
   `prelogin-cookie` / `portal-userauthcookie`).
4. Portal `getconfig.esp` (Kotlin, `GpHttp`) refreshes
   `portal-userauthcookie` — a direct gateway login with only the SAML
   cookie is rejected.
5. Native `LibOpenConnect` does gateway prelogin + login with the full
   credential set, then CSTP + DTLS and the tun pump.

## Native build

`native/build.sh` cross-builds OpenSSL 3.4.1, libxml2, and openconnect
(arm64-v8a, NDK r30) and installs
`app/src/main/jniLibs/arm64-v8a/libopenconnect.so`. The `.so` is checked
in via the build; rerun the script after changing the patch or NDK.

## App build

```
export ANDROID_HOME=$HOME/Android/Sdk JAVA_HOME=/opt/android-studio/jbr
./gradlew :app:assembleDebug :app:testDebugUnitTest
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

## Verified

* Phone (Pixel 9 Pro XL): full flow — prelogin → Firefox passkey login
  → applink callback → getconfig → native gateway login → tunnel up
  (`tun0` 10.100.2.219, DNS via tunnel, network validated).
* Unit tests: prelogin, SAML HTML/`globalprotectcallback`, getconfig,
  form params, portal-host normalization.

## Known limits

* arm64-v8a only (add ABIs by rerunning the native build per-arch).
* Release builds are debug-signed (no release keystore in this PoC);
  swap in a real signingConfig for distribution.
* Portals requiring CSC/HIP posture checks fail with a clear error
  (getconfig sends `csc-support=no`).
