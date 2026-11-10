# Debug Browser (Android)

Android WebView browser with URL/search field, back/forward controls, and debugging panels.

- **Consola:** captures JavaScript console messages, levels, sources and line numbers; filter, clear, export/share.
- **Red:** records requested URLs, methods and whether the request is for the main document or another resource. WebView's basic callback does not expose complete DevTools network details or reliable HTTP status for normal page requests.
- **DOM:** tap an element in the page, then inspect its basic selector, HTML snippet, text and computed CSS.
- **Datos:** view localStorage/sessionStorage and clear those stores plus cookies accessible for the current URL.
- **Rendimiento:** shows basic Navigation Timing metrics exposed by the page.

This is an Android Studio source project, not a built APK. A proprietary commercial-license template is included as `LICENSE-COMERCIAL.txt`; it must be completed and legally reviewed before distribution. The template is not a signed commercial agreement, and it does not provide in-app activation, subscriptions, or payment handling.

## Build
- Android Studio with Android Gradle Plugin 8.5.2 and JDK 17.
- Open this folder in Android Studio, let Gradle sync, then Run on an emulator/device (min Android 6.0 / API 23).

## Notes
- This is a prototype, not a hardened general-purpose browser and not a full Chrome DevTools Protocol inspector. WebView console/network callbacks expose less information than desktop DevTools.
- JavaScript and DOM storage are enabled for normal browsing. Data inspection operates in the current page's origin. Cookie clearing only handles cookies returned for the current URL and may not remove cookies with other path/domain scopes.
- Build/run has not been verified in this environment (Android SDK/Gradle are unavailable). Add bookmarks, tabs, private mode, download handling, permissions/security UX, and proper search-engine settings before production use.

## GitHub Actions y releases

- Cada `push` a `main`, pull request hacia `main` o ejecución manual compila `app-debug.apk` y lo publica como artefacto temporal.
- Para publicar una actualización, crea y sube un tag con formato `vMAJOR.MINOR.PATCH`, por ejemplo: `git tag v1.0.0 && git push origin v1.0.0`.
- El workflow de release compila el APK y crea una GitHub Release con notas automáticas y el archivo adjunto.
- Las releases se publican únicamente desde tags `v*`; los pushes normales no crean releases.
