package com.zapia.debugbrowser;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Color;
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
    private int wafErrSeq;
    private int wafNetSeq;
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
    private String scanStatus;
    private java.util.ArrayList<String> scanFindings = new java.util.ArrayList<>();
    private int scanReflected;
    private int scanVuln;
    private java.util.LinkedHashMap<String, String> coverageContexts = new java.util.LinkedHashMap<>();
    private String autofillResults;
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
                // Pruebas OWASP que esperan a que la página cargue (canario,
                // sonda de caracteres o WAF): se completan 1,2 s después.
                if (coveragePendingTest != null) {
                    final String pending = coveragePendingTest;
                    final String kind = coveragePendingKind;
                    webView.postDelayed(() -> {
                        if (coveragePendingTest == null || !coveragePendingTest.equals(pending)) return;
                        coveragePendingTest = null;
                        coveragePendingKind = null;
                        if ("waf".equals(kind)) completeWafCheck(pending);
                        else if ("probe".equals(kind)) analyzeProbeChars(pending);
                        else if ("scanpayload".equals(kind)) completeScanPayload(pending);
                        else completeCanarySearch(pending);
                    }, 1200);
                }
                String key = pageCoverageKey();
                if (coveragePendingTest == null && key != null && coveragePageKey != null && !coveragePageKey.equals(key)) clearCoverageState();
                if (key != null) coveragePageKey = key;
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
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL); root.setBackgroundColor(Color.rgb(20, 23, 29));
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
        LinearLayout tools = new LinearLayout(this); tools.setGravity(Gravity.CENTER_VERTICAL); tools.setPadding(dp(3), 0, dp(3), 0); tools.setBackgroundColor(Color.rgb(15,17,21));
        addTool(tools, "CONSOLA", "Consola"); addTool(tools, "RED", "Solicitudes"); addTool(tools, "DETAIL", "Detalle"); addTool(tools, "BLOCK", "Bloqueo");
        addTool(tools, "THROTTLE", "Red simulada"); addTool(tools, "CACHE", "Caché"); addTool(tools, "COOKIES", "Cookies"); addTool(tools, "SOCKETS", "Sockets");
        addTool(tools, "SECURITY", "Seguridad"); addTool(tools, "EXPORT", "Exportar"); addTool(tools, "TIMELINE", "Timeline"); addTool(tools, "DOM", "DOM");
        addTool(tools, "DATOS", "Datos"); addTool(tools, "CDP", "CDP"); addTool(tools, "PERF", "Rendimiento"); addTool(tools, "VPN", "VPN"); addTool(tools, "JS", "JS y bundles"); addTool(tools, "DNS", "DNS"); addTool(tools, "OWASP", "OWASP"); addTool(tools, "REPETIDOR", "Repetidor");
        HorizontalScrollView toolScroll = new HorizontalScrollView(this); toolScroll.setHorizontalScrollBarEnabled(false); toolScroll.addView(tools); root.addView(toolScroll, new LinearLayout.LayoutParams(-1, dp(42)));

        LinearLayout panel = new LinearLayout(this); panel.setOrientation(LinearLayout.VERTICAL); panel.setBackgroundColor(Color.rgb(15,17,21));
        LinearLayout header = new LinearLayout(this); header.setGravity(Gravity.CENTER_VERTICAL); header.setPadding(dp(8), dp(2), dp(5), dp(2));
        TextView title = new TextView(this); title.setText("Inspector"); title.setTextColor(Color.WHITE); title.setTextSize(13);
        status = new TextView(this); status.setText("Listo"); status.setTextColor(Color.LTGRAY); status.setTextSize(11); status.setGravity(Gravity.RIGHT | Gravity.CENTER_VERTICAL);
        header.addView(title, new LinearLayout.LayoutParams(0, dp(32), 1)); header.addView(status, new LinearLayout.LayoutParams(dp(100), dp(32))); panel.addView(header);
        filterInput = new EditText(this); filterInput.setSingleLine(true); filterInput.setTextColor(Color.WHITE); filterInput.setHintTextColor(Color.LTGRAY); filterInput.setHint("Filtrar registros"); filterInput.setTextSize(12); filterInput.setPadding(dp(8), 0, dp(8), 0); filterInput.setBackgroundColor(Color.rgb(43,48,58));
        filterInput.addTextChangedListener(new android.text.TextWatcher() { public void beforeTextChanged(CharSequence s,int st,int c,int a){} public void onTextChanged(CharSequence s,int st,int before,int count){ requestRender(); } public void afterTextChanged(android.text.Editable e){} });
        panel.addView(filterInput, new LinearLayout.LayoutParams(-1, dp(36)));
        ScrollView scroll = new ScrollView(this); panelContent = new LinearLayout(this); panelContent.setOrientation(LinearLayout.VERTICAL); panelContent.setPadding(dp(8), dp(3), dp(8), dp(8)); scroll.addView(panelContent); panel.addView(scroll, new LinearLayout.LayoutParams(-1, dp(150)));
        LinearLayout actions = new LinearLayout(this); actions.setGravity(Gravity.RIGHT);
        Button clear = button("Borrar"); clear.setTextSize(11); clear.setOnClickListener(v -> clearRecords());
        Button export = button("Exportar"); export.setTextSize(11); export.setOnClickListener(v -> exportRecords());
        actions.addView(clear, new LinearLayout.LayoutParams(dp(72), dp(34))); actions.addView(export, new LinearLayout.LayoutParams(dp(80), dp(34))); panel.addView(actions);
        root.addView(panel); setContentView(root); root.requestApplyInsets(); renderNow();
    }

    private void addTool(LinearLayout row, String key, String label) {
        Button b = button(label); b.setTextSize(10); b.setOnClickListener(v -> { activePanel = key; filterInput.setVisibility(key.equals("CONSOLA") || key.equals("RED") ? View.VISIBLE : View.GONE); renderNow(); });
        row.addView(b, new LinearLayout.LayoutParams(dp(92), dp(38)));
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
        xssTestResult = null;
        xssTestActive = false;
        clearCoverageState();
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

    private void renderPanel() {
        if (panelContent == null) return;
        panelContent.removeAllViews();
        if (activePanel.equals("DOM")) {
            addPanelText("Inspector DOM/CSS: toca un elemento de la página para examinarlo.", Color.LTGRAY);
            Button inspect = button("Inspeccionar elemento tocado"); inspect.setOnClickListener(v -> inspectTouchedElement()); panelContent.addView(inspect);
        } else if (activePanel.equals("DATOS")) {
            addPanelText("Almacenamiento del dominio actual", Color.LTGRAY);
            Button inspect = button("Ver localStorage y sessionStorage"); inspect.setOnClickListener(v -> inspectStorage()); panelContent.addView(inspect);
            Button clear = button("Borrar almacenamiento y cookies de este sitio"); clear.setOnClickListener(v -> clearSiteData()); panelContent.addView(clear);
        } else if (activePanel.equals("CDP")) {
            addPanelText(BuildConfig.DEBUG ? "CDP disponible en modo debug: conecta Chrome DevTools para ver frames, scopes y breakpoints." : "CDP está desactivado en esta compilación de producción.", Color.LTGRAY);
            Button instructions = button("Ver instrucciones de conexión CDP"); instructions.setOnClickListener(v -> showCdpInstructions()); panelContent.addView(instructions);
        } else if (activePanel.equals("PERF")) {
            showToolView("Rendimiento", "LISTO", "Métricas Navigation Timing de la página actual.", "Carga", "DOMContentLoaded", "Transferencia");
            Button details = button("Ver métricas detalladas"); details.setOnClickListener(v -> showPerformance()); panelContent.addView(details);
        } else if (activePanel.equals("VPN")) {
            showVpnPanel();
        } else if (activePanel.equals("JS")) {
            showJsPanel();
        } else if (activePanel.equals("DNS")) {
            showDnsPanel();
        } else if (activePanel.equals("OWASP")) {
            showOwaspPanel();
        } else if (activePanel.equals("REPETIDOR")) {
            showRepeaterPanel();
        } else if (activePanel.equals("RED")) {
            showToolView("Solicitudes", BuildConfig.DEBUG ? "CAPTURANDO" : "LIMITADO", "Vista independiente de Network CDP: requestId, método, URL, status, tipo y timing.", "0 solicitudes", "0 errores", "0 B");
            renderCdpNetworkRecords();
        } else if (activePanel.equals("DETAIL")) {
            showToolView("Detalle de solicitud", "SELECCIONA", "Selecciona una solicitud para consultar headers, payload, response, timing e initiator.", "Headers", "Payload", "Response");
        } else if (activePanel.equals("BLOCK")) {
            showToolView("Bloqueo e interceptación", "INACTIVO", "Reglas aisladas de bloqueo, redirección, respuesta simulada y fallo controlado.", "0 reglas", "0 bloqueadas", "0 reemplazos");
            Button rules = button("Administrar reglas"); rules.setOnClickListener(v -> showResult("Reglas de bloqueo", "Aún no hay reglas configuradas.")); panelContent.addView(rules);
        } else if (activePanel.equals("THROTTLE")) {
            showToolView("Simulación de red", "NORMAL", "Perfil independiente de latencia, subida, descarga y modo offline.", "Latencia: 0 ms", "Descarga: ilimitada", "Offline: no");
        } else if (activePanel.equals("CACHE")) {
            showToolView("Caché y Service Workers", "HABILITADA", "Controles aislados para caché, recarga limpia, IndexedDB y Service Workers.", "Cache: activa", "Service Workers: pendiente", "IndexedDB: pendiente");
        } else if (activePanel.equals("COOKIES")) {
            showToolView("Cookies y headers", "DOMINIO ACTUAL", "Vista protegida de cookies, atributos, headers temporales y datos sensibles ocultos.", "Cookies: pendiente", "Secure: pendiente", "HttpOnly: oculto");
        } else if (activePanel.equals("SOCKETS")) {
            showToolView("WebSockets y SSE", "SIN CONEXIONES", "Conexiones, frames, mensajes SSE, reconexiones y códigos de cierre.", "0 WebSockets", "0 frames", "0 SSE");
        } else if (activePanel.equals("SECURITY")) {
            showToolView("Seguridad TLS", "PENDIENTE CDP", "TLS, certificados, mixed content, HTTP bloqueado y redirecciones HTTPS.", "TLS: pendiente", "Certificado: pendiente", "Mixed content: pendiente");
        } else if (activePanel.equals("EXPORT")) {
            showToolView("Exportación", "LISTO", "Exporta datos sin mezclar fuentes: HAR, JSON, CSV, cURL o respuesta individual.", "HAR", "JSON", "cURL");
            Button export = button("Preparar exportación"); export.setOnClickListener(v -> exportRecords()); panelContent.addView(export);
        } else if (activePanel.equals("TIMELINE")) {
            showToolView("Timeline de red", "SIN DATOS", "Vista temporal correlacionada por requestId, loaderId, frameId y timestamp.", "0 solicitudes", "0 ms", "0 B");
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
            addPanelText("Eventos CDP Network · " + cdpNetworkRecords.size(), Color.rgb(105, 205, 255));
            int shown = 0;
            for (int i = cdpNetworkRecords.size() - 1; i >= 0 && shown < MAX_RENDERED_ROWS; i--) {
                addPanelText(cdpNetworkRecords.get(i), Color.rgb(215, 220, 230));
                shown++;
            }
            if (cdpNetworkRecords.size() > MAX_RENDERED_ROWS) addPanelText("Mostrando los " + MAX_RENDERED_ROWS + " eventos más recientes.", Color.LTGRAY);
        }
    }

    private void showToolView(String title, String state, String description, String metricOne, String metricTwo, String metricThree) {
        addPanelText(title + "   •   " + state, Color.rgb(105, 205, 255));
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

    private void showCdpInstructions() {
        String text = BuildConfig.DEBUG
                ? "1. Instala este APK debug y conecta ADB.\n\n"
                + "2. PID: adb shell pidof com.zapia.debugbrowser\n\n"
                + "3. Socket: adb forward tcp:9222 localabstract:webview_devtools_remote_<PID>\n\n"
                + "4. Abre chrome://inspect/#devices en Chrome.\n\n"
                + "5. En Sources encontrarás callFrames, scopes, breakpoints, pausa, continuar y step-over/step-into."
                : "Esta función solo está disponible en builds debug.";
        showResult("Chrome DevTools Protocol", text);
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
        addPanelText("VPN y Zero Trust", Color.rgb(105, 205, 255));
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
        addPanelText("JavaScript y bundles", Color.rgb(105, 205, 255));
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
            addPanelButton((i + 1) + " · " + jsPayloadLabels.get(i), v -> { xssPayload = value; xssTestContext = context; testXssPayload(); });
        }
        if (jsBundlesJson != null && jsPayloadValues.isEmpty()) addPanelText("Aún no se han generado payloads para estos bundles.", Color.LTGRAY);

        addPanelText("Sumideros en el contenido", Color.WHITE);
        addPanelText("Descarga el código de los bundles (máx. 5, hasta 200 KB cada uno) y busca sumideros peligrosos: innerHTML, document.write, eval, Function, insertAdjacentHTML, .html() y más. Los sumideros encontrados generan payloads en la lista de arriba.", Color.LTGRAY);
        addPanelButton(jsSinkAnalyzing ? "Analizando sumideros…" : "Analizar sumideros en bundles", v -> analyzeBundleSinks());
        if (jsSinkResults != null) addPanelText(jsSinkResults, Color.rgb(215, 220, 230));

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
        if (jsPayloadValues.size() >= 10 || jsPayloadValues.contains(value)) return;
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
        addPanelText("DNS · dominio y host", Color.rgb(105, 205, 255));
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
        addPanelText("OWASP · pruebas XSS", Color.rgb(105, 205, 255));
        addPanelText("Escaneo automático, cobertura, canarios, autollenado, caracteres críticos, WAF, CSP y cookies. Toca cada sección para desplegarla.", Color.LTGRAY);
        owaspSection("SCAN", "Escaneo automático");
        if (owaspExpanded.contains("SCAN")) showScanSection();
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
        addPanelText(coverageBar(tested, total), Color.rgb(105, 205, 255));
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
            if (result.startsWith("Canario encontrado")) { scanReflected++; addScanFinding("[MEDIO] Dato reflejado en " + target); }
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
            if (result.contains(": intacto")) addScanFinding("[MEDIO] Caracteres críticos regresan intactos (ver Caracteres)");
            advanceScanForStep(scanCurrentId);
        }
        if (activePanel.equals("OWASP")) renderNow();
    }

    private void showWafSection() {
        addPanelText("Envía <script> en un parámetro URL. Si la respuesta es 403 Forbidden o la conexión se reinicia, hay un WAF o una regla de bloqueo activo.", Color.LTGRAY);
        addPanelButton(wafChecking ? "Probando WAF…" : "Probar WAF con <script> en la URL", v -> testWaf());
        if (lastHttpErrorSeq > 0) addPanelText("Último error HTTP en el marco principal: " + lastHttpErrorCode + " en " + shortUrl(lastHttpErrorUrl), Color.rgb(215, 220, 230));
        if (lastNetworkError != null) addPanelText("Último error de red en el marco principal: " + lastNetworkError, Color.rgb(215, 220, 230));
        if (wafResults != null) addPanelText(wafResults, Color.rgb(215, 220, 230));
    }

    private void testWaf() {
        if (wafChecking) return;
        wafChecking = true;
        wafErrSeq = lastHttpErrorSeq;
        wafNetSeq = lastNetworkErrorSeq;
        armPendingTest("waf:script", "waf");
        wafResults = "Probando <script> en la URL…";
        renderNow();
        String js = "(function(){var u = new URL(location.href); u.searchParams.set('q', '<script>alert(1)</script>'); location.href = u.toString();})()";
        webView.evaluateJavascript(js, null);
        webView.postDelayed(() -> {
            if (wafChecking && coveragePendingTest != null && "waf".equals(coveragePendingKind)) {
                String pending = coveragePendingTest;
                coveragePendingTest = null;
                coveragePendingKind = null;
                completeWafCheck(pending);
            }
        }, 4000);
    }

    private void completeWafCheck(String key) {
        if (!wafChecking) return;
        wafChecking = false;
        String result;
        if (lastHttpErrorSeq > wafErrSeq && lastHttpErrorCode == 403) result = "WAF o bloqueo activo: la petición devolvió 403 Forbidden al enviar <script>.";
        else if (lastHttpErrorSeq > wafErrSeq && lastHttpErrorCode >= 400) result = "La petición devolvió HTTP " + lastHttpErrorCode + " al enviar <script> (no es 403, pero la aplicación rechazó la petición).";
        else if (lastNetworkErrorSeq > wafNetSeq) result = "Conexión interrumpida al enviar <script> (" + lastNetworkError + "): posible WAF o bloqueo a nivel de red.";
        else result = "Sin bloqueo detectado: la página cargó con <script> en la URL (sin 403 ni corte de conexión). Eso no prueba que no haya WAF: puede filtrar sin bloquear.";
        wafResults = result;
        coverageResults.put(key, result);
        coveragePendingPageKey = null;
        if (scanRunning) {
            addScanFinding((lastHttpErrorSeq > wafErrSeq && lastHttpErrorCode == 403) ? "[INFO] WAF activo (403 al enviar <script>)" : "[INFO] Sin bloqueo WAF detectado");
            advanceScanForStep(scanCurrentId);
        }
        if (activePanel.equals("OWASP")) renderNow();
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
        renderNow();
        final String target = url;
        new Thread(() -> {
            String csp = null;
            String cspReportOnly = null;
            java.util.ArrayList<String> setCookies = new java.util.ArrayList<>();
            String error = null;
            java.net.HttpURLConnection conn = null;
            try {
                conn = (java.net.HttpURLConnection) new java.net.URL(target).openConnection();
                conn.setConnectTimeout(8000);
                conn.setReadTimeout(10000);
                conn.setRequestProperty("User-Agent", webView.getSettings().getUserAgentString());
                conn.setInstanceFollowRedirects(true);
                conn.connect();
                java.util.Map<String, java.util.List<String>> headers = conn.getHeaderFields();
                if (headers != null) {
                    for (java.util.Map.Entry<String, java.util.List<String>> e : headers.entrySet()) {
                        if (e.getKey() == null) continue;
                        String k = e.getKey().toLowerCase(java.util.Locale.ROOT);
                        if (k.equals("content-security-policy") && !e.getValue().isEmpty()) csp = e.getValue().get(0);
                        else if (k.equals("content-security-policy-report-only") && !e.getValue().isEmpty()) cspReportOnly = e.getValue().get(0);
                        else if (k.equals("set-cookie")) setCookies.addAll(e.getValue());
                    }
                }
                try { java.io.InputStream in = conn.getInputStream(); byte[] b = new byte[4096]; while (in.read(b) != -1) { } in.close(); } catch (Exception ignored) { }
            } catch (Exception e) {
                error = e.getMessage();
            } finally {
                if (conn != null) conn.disconnect();
            }
            final String cspFinal = csp;
            final String cspRoFinal = cspReportOnly;
            final java.util.ArrayList<String> cookiesFinal = setCookies;
            final String errorFinal = error;
            runOnUiThread(() -> {
                cspAnalyzing = false;
                cspResults = buildCspResult(cspFinal, cspRoFinal, errorFinal);
                cookieResults = buildCookieResult(cookiesFinal, errorFinal);
                if (scanRunning) {
                    if (cspResults != null && (cspResults.contains("Sin CSP") || cspResults.contains("unsafe-inline") || cspResults.contains("unsafe-eval"))) addScanFinding("[MEDIO] CSP débil o ausente (ver sección CSP)");
                    if (cookieResults != null && cookieResults.contains("HttpOnly: NO")) addScanFinding("[MEDIO] Hay cookies sin HttpOnly (ver sección Cookies)");
                    advanceScanForStep(scanCurrentId);
                }
                if (activePanel.equals("OWASP")) renderNow();
            });
        }).start();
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
        addPanelText("Repetidor · estilo Burp", Color.rgb(105, 205, 255));
        addPanelText("Edita una petición y reenvíala. Sale directa desde el teléfono, con las cookies de la sesión del WebView y su User-Agent, salvo que los cambies en las cabeceras.", Color.LTGRAY);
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
        renderNow();
        final String fMethod = method;
        final String fUrl = url;
        final String fHeaders = repeaterHeaders == null ? "" : repeaterHeaders;
        final String fBody = repeaterBody == null ? "" : repeaterBody;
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
                if (!hasHeader(headers, "User-Agent")) headers.put("User-Agent", webView.getSettings().getUserAgentString());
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
        if (scanStatus != null) addPanelText(scanStatus, Color.WHITE);
        if (!scanFindings.isEmpty()) {
            StringBuilder out = new StringBuilder("Hallazgos:\n");
            for (String f : scanFindings) out.append("• ").append(f).append("\n");
            addPanelText(out.toString(), Color.rgb(215, 220, 230));
        }
    }

    private void startScan() {
        if (scanRunning) return;
        if (webView.getUrl() == null) { Toast.makeText(this, "Carga una página primero", Toast.LENGTH_SHORT).show(); return; }
        scanRunning = true;
        scanAwaitingDiscover = true;
        scanFindings.clear();
        scanSteps.clear();
        scanStepIndex = 0;
        scanStepId = 0;
        scanReflected = 0;
        scanVuln = 0;
        scanSteps.add("discover");
        scanStatus = "Escaneo iniciado…";
        renderNow();
        runNextScanStep();
    }

    private void stopScan() {
        scanRunning = false;
        coveragePendingTest = null;
        coveragePendingKind = null;
        xssTestActive = false;
        scanStatus = "Escaneo detenido por el usuario en el paso " + scanStepIndex + "/" + scanSteps.size() + ".";
        if (activePanel.equals("OWASP")) renderNow();
    }

    private void addScanFinding(String finding) {
        if (scanFindings.size() >= 20) return;
        scanFindings.add(finding);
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
        if ("atributo".equals(ctx)) return "javascript:alert(document.domain)";
        if ("script".equals(ctx)) return "';alert(document.domain);//";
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
        if (vuln) { scanVuln++; addScanFinding("[ALTO] XSS ejecutado en " + key); }
        xssAlertText = null;
        if (scanRunning) advanceScanForStep(scanCurrentId);
        else if (activePanel.equals("OWASP")) renderNow();
    }

    private void finishScan() {
        scanRunning = false;
        StringBuilder out = new StringBuilder();
        out.append("Escaneo terminado. Puntos probados: ").append(coverageTested.size())
           .append("  •  Reflejados: ").append(scanReflected)
           .append("  •  Con ejecución XSS: ").append(scanVuln).append("\n");
        if (scanFindings.isEmpty()) out.append("Sin hallazgos de ejecución. Los puntos reflejados están en Cobertura para probar otros payloads a mano.");
        scanStatus = out.toString();
        if (activePanel.equals("OWASP")) renderNow();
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
    private void showPerformance() {
        webView.evaluateJavascript("JSON.stringify((function(){var n=performance.getEntriesByType('navigation')[0];return n?{url:location.href,loadMs:Math.round(n.loadEventEnd),domContentLoadedMs:Math.round(n.domContentLoadedEventEnd),transferBytes:n.transferSize}: {url:location.href,loadMs:Math.round(performance.now())}})())", value -> showResult("Rendimiento de página", unquote(value)));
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
        synchronized (records) { for (String record : records) out.append(record).append("\n\n"); }
        Intent intent = new Intent(Intent.ACTION_SEND); intent.setType("text/plain"); intent.putExtra(Intent.EXTRA_SUBJECT, "Debug Browser - " + activePanel); intent.putExtra(Intent.EXTRA_TEXT, out.toString()); startActivity(Intent.createChooser(intent, "Exportar registros"));
    }
    private Button button(String text) { Button b=new Button(this); b.setText(text); b.setTextColor(Color.WHITE); b.setAllCaps(false); b.setPadding(0,0,0,0); return b; }
    private int dp(int value) { return (int)(value*getResources().getDisplayMetrics().density+0.5f); }
    @Override public void onBackPressed() { if (webView != null && webView.canGoBack()) webView.goBack(); else super.onBackPressed(); }
    @Override protected void onDestroy() { uiHandler.removeCallbacks(renderRunnable); renderPending = false; if (cdpNetworkClient != null) cdpNetworkClient.stop(); if (webView != null) webView.destroy(); super.onDestroy(); }
}
