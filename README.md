# Debug Browser (Android)

Android WebView browser with URL/search field, back/forward controls, and debugging panels.

- **Consola:** captures JavaScript console messages, levels, sources and line numbers; filter, clear, export/share.
- **Red:** records requested URLs, methods and whether the request is for the main document or another resource. WebView's basic callback does not expose complete DevTools network details or reliable HTTP status for normal page requests.
- **DOM:** tap an element in the page, then inspect its basic selector, HTML snippet, text and computed CSS.
- **Datos:** view localStorage/sessionStorage and clear those stores plus cookies accessible for the current URL.
- **Rendimiento:** shows basic Navigation Timing metrics exposed by the page.
- **VPN:** controla las apps oficiales de túnel sin incrustar una VPN en BrowserDebug. Tailscale (`com.tailscale.ipn`): detecta si está instalado, muestra si hay una IP `100.64.0.0/10` activa y conecta/desconecta con sus broadcasts documentados `CONNECT_VPN`/`DISCONNECT_VPN` a `IPNReceiver` (requiere haber iniciado sesión y aceptado el permiso VPN al menos una vez). Cloudflare Zero Trust: abre o instala Cloudflare One Agent (`com.cloudflare.cloudflareoneagent`, el cliente Zero Trust actual; el inicio de sesión Zero Trust en la app 1.1.1.1 ya no se admite) y 1.1.1.1 con WARP básico como alternativa. El manifiesto declara solo esos tres paquetes en `<queries>` (Android 11+), sin `QUERY_ALL_PACKAGES`.
- **Regresión v1.1, corregida en v1.3:** la optimización de v1.1 reutilizaba una única vista Lottie por animación y los paneles dejaron de responder (solo quedaba la consola). Desde v1.3 cada repintado crea una vista nueva, como en v1.0, y lo que se cachea es la composición Lottie ya parseada; además la animación está protegida con `try/catch` para que un fallo suyo nunca deje el panel en blanco. Se mantienen el repintado agrupado (120 ms) y el límite de 100 filas.
- **JS y bundles:** evalúa expresiones JavaScript en la página actual (el resultado se muestra en un diálogo; los errores de evaluación también) y analiza los bundles JS cargados con Resource Timing: número de bundles, peso total transferido, los 5 más lentos y la lista completa (URL, KB y ms, máx. 50). También muestra los errores JS recientes recogidos en la consola (máx. 20). El análisis se descarta al navegar a otra página.
- **Probar payload XSS (dentro de JS y bundles):** resuelve expresiones XSS en la página actual: los payloads HTML se inyectan en un contenedor de prueba oculto (`#browserdebug-xss-test`) y los que empiezan por `javascript:` se evalúan como expresión. Durante la prueba, los diálogos `alert`/`confirm`/`prompt` se capturan en vez de mostrarse; el resultado dice si el payload ejecutó JavaScript (VULNERABLE, con el texto del diálogo), si quedó inyectado sin ejecutarse o si no dejó rastro. Incluye el ejemplo clásico `<img src=x onerror=alert('XSS')>`. Solo actúa en la página que el usuario cargó, a petición explícita.
- **Generar payloads desde bundles (v1.5, dentro de JS y bundles):** a partir de los bundles escaneados, detecta librerías conocidas por su nombre en la URL (jQuery, AngularJS, Vue, lodash/Underscore, React) y propone payloads que abusan de cada una, más payloads genéricos basados en eventos (img onerror, svg onload, details ontoggle, iframe srcdoc, mXSS con math, URL `javascript:`). Máx. 8 payloads, sin duplicados; cada uno es un botón que lo carga en el probador y lo ejecuta directamente. Requiere haber analizado antes los bundles de la página; los payloads se descartan al navegar o al re-analizar.
- **Sumideros en el contenido (v1.6, dentro de JS y bundles):** descarga el código de los bundles (máx. 5, hasta 200 KB cada uno, con timeouts) y busca sumideros peligrosos por texto: `innerHTML`, `outerHTML`, `document.write`/`writeln`, `eval(`, `Function(`, `insertAdjacentHTML`, `.html(`, `dangerouslySetInnerHTML` y `v-html`, con su conteo por bundle. Los sumideros encontrados alimentan el generador de payloads (van primeros en la lista). El conteo es por aparición del texto y puede incluir falsos positivos; el payload es el que confirma si hay ejecución real.
- **DNS (v1.6, pestaña propia en la barra del inspector):** muestra el dominio y host de la página actual y los hosts de los bundles escaneados, cada uno como fila desplegable (▶/▼) con sus IPs resueltas. La resolución usa el DNS del teléfono (`InetAddress`) en un hilo aparte y se conserva entre repintados; se limpia al navegar. Sin resolver, una fila indica que aún no se ha resuelto o que el host no resolvió.
- **Barra superior visible (v1.8):** Android 15+ impone edge-to-edge (targetSdk 35) y la barra de direcciones (‹ › URL Ir) quedaba dibujada bajo la barra de estado, sin poder tocarla ni leerla. Ahora el raíz aplica el inset de las barras del sistema como padding, arriba y abajo, así la barra queda debajo de la barra de estado y los botones inferiores por encima de la barra de navegación.
- **Repetidor y Decodificador estilo Burp (v1.9, pestaña «Repetidor»):** el Repetidor edita una petición (método, URL, cabeceras una por línea y cuerpo) y la reenvía directo desde el teléfono con `HttpURLConnection` en hilo aparte; muestra el estado HTTP, el tiempo, los bytes, la URL final tras redirecciones, las cabeceras de respuesta y el cuerpo (primeros 4000 caracteres). Añade automáticamente las cookies de la sesión del WebView y su User-Agent salvo que se cambien en las cabeceras; para POST/PUT/PATCH/DELETE con cuerpo pone `Content-Type: application/x-www-form-urlencoded` si no se indicó otro. Debajo, las 8 peticiones más recientes del registro de red como botones que cargan método y URL. El Decodificador convierte un texto entre Base64, URL, entidades HTML y hexadecimal (codificar y decodificar), y su resultado se puede copiar al cuerpo del Repetidor con un botón. Desde v2.0 el Repetidor tiene además llenado automático: probar con el canario o con el payload XSS actual como parámetro `q`, o enviar el payload como cuerpo (cambia el método a POST si no admite cuerpo).
- **Escaneo automático y autollenado (v2.0, secciones nuevas en OWASP):** «Escaneo automático» encadena con un toque descubrir entradas, enviar el canario a cada una (máx. 8), probar payloads en las que reflejan (máx. 4, elegidos según el contexto detectado: atributo, script, CSS o etiqueta), sondear caracteres, revisar CSP y cookies, y probar el WAF; muestra el paso en curso, se puede detener, y al final resume puntos probados, reflejados y con ejecución XSS, con hallazgos por severidad ([ALTO] XSS ejecutado, [MEDIO] reflejo o CSP/cookies débiles, [INFO] WAF). Si un paso no responde en 12 s, un vigilante lo salta y sigue. «Autollenado de formularios» rellena todos los formularios de la página con el canario o con datos de prueba realistas según el tipo de campo (email, contraseña, teléfono, fecha, URL, nombre…), y puede llenar y enviar el primer formulario con el canario.
- **OWASP (v1.7, pestaña propia con secciones desplegables ▶/▼):** pruebas XSS estilo OWASP en un solo lugar.
  - **Cobertura:** descubre los puntos de entrada de la página (formularios, parámetros GET, cuerpos POST, cabeceras User-Agent y Referer, cookies y campos JSON/XML) y muestra el porcentaje probado por categoría y el total, con barra. Cada punto tiene un botón «Probar» que envía el canario y registra si se refleja. También cubre los puntos de salida (sumideros analizados en bundles y en los scripts de la página, con cuántos tienen payload generado) y la variedad de contextos HTML/JS (pruebas de payload por contexto: entre etiquetas, atributo, comentario, script y CSS, con cuántas ejecutaron). La cobertura es por página (origen + ruta) y se limpia al navegar.
  - **Canario · puntos de reflejo:** identificador único (por defecto `testxss9988`, editable) que se envía por URL (parámetro `q`), formulario (con envío), User-Agent, Referer o cookie. Tras la carga, busca la cadena en el HTML/DOM y dice exactamente dónde aterriza: entre etiquetas, dentro de un atributo, dentro de un comentario, dentro de un `<script>` o dentro de un `<style>`, con fragmentos de ejemplo.
  - **Caracteres críticos:** envía el canario junto con `"'<>()/;:` y comprueba, sobre el HTML serializado del DOM, qué caracteres regresan intactos, cuáles se convierten en entidades HTML (ej. `<` → `&lt;`) y cuáles desaparecen.
  - **Filtros y WAF:** envía `<script>` en un parámetro URL y observa la respuesta: 403 Forbidden o corte de conexión confirma un WAF o una regla de bloqueo activo; si la página carga sin más, lo dice sin afirmar que no haya WAF.
  - **Content-Security-Policy:** lee las cabeceras de respuesta de la URL actual (petición propia de la app) y señala si no hay CSP o si contiene configuraciones débiles (`unsafe-inline`, `unsafe-eval`, `data:` en script-src, comodines `*`, falta de script-src/default-src), e indica si hay una CSP en modo report-only.
  - **Cookies · HttpOnly:** parsea las cabeceras `Set-Cookie` de la respuesta y muestra por cookie si tiene HttpOnly, Secure y SameSite, con el conteo de cuántas tienen HttpOnly; las que no lo tienen pueden ser robadas con `document.cookie` si hay un XSS exitoso.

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

## Frames de ejecución mediante CDP

Los builds `debug` habilitan `WebView.setWebContentsDebuggingEnabled(true)` y permiten conectar Chrome DevTools al WebView real. Los builds de producción mantienen esta función desactivada.

1. Instala el APK debug en un dispositivo o emulador y conecta ADB.
2. Obtén el PID de la app:
   `adb shell pidof com.zapia.debugbrowser`
3. Expón el socket CDP del WebView:
   `adb forward tcp:9222 localabstract:webview_devtools_remote_<PID>`
4. Abre `chrome://inspect/#devices` en Chrome y configura `localhost:9222` si no aparece automáticamente.
5. Abre la página de BrowserDebug desde la lista de targets. En **Sources** podrás usar breakpoints y ver `callFrames`, scopes, variables, pausa, continuar, step over y step into.

El protocolo CDP permanece fuera de la APK release: la app no abre puertos de red para depuración y no añade un permiso de Internet adicional para esta función. Para incrustar un panel CDP dentro de la propia app habría que crear un cliente WebSocket/LocalSocket específico y mantenerlo por versión de Android System WebView; Chrome DevTools es el cliente soportado y más estable.

## Portada y vistas del inspector

La aplicación inicia con `SplashActivity`, que reproduce `app/src/main/res/raw/browserdebug_startup.mp4` y abre BrowserDebug al terminar o al tocar la pantalla. El vídeo adjunto es de 3 segundos, 720×1280, H.264 y sin pista de audio.

El inspector utiliza vistas independientes: Consola, Solicitudes, Detalle, Bloqueo, Red simulada, Caché, Cookies, Sockets, Seguridad, Exportar, Timeline, DOM, Datos, CDP, Rendimiento, VPN, JS y bundles, DNS, OWASP y Repetidor. Cada vista tiene su propio estado e indicadores; la correlación futura se hará solo con identificadores CDP como `requestId`, `loaderId`, `frameId` y marcas de tiempo.
