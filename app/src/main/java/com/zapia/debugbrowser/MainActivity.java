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
                }
                return response;
            }
            @Override public void onPageFinished(WebView view, String url) {
                address.setText(url);
                status.setText("Listo");
                addConsole("INFO", "Página cargada: " + url, "browser");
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
        addTool(tools, "DATOS", "Datos"); addTool(tools, "CDP", "CDP"); addTool(tools, "PERF", "Rendimiento"); addTool(tools, "VPN", "VPN"); addTool(tools, "JS", "JS y bundles"); addTool(tools, "DNS", "DNS");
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
        root.addView(panel); setContentView(root); renderNow();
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
            addPanelButton((i + 1) + " · " + jsPayloadLabels.get(i), v -> { xssPayload = value; testXssPayload(); });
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
        xssTestActive = true;
        xssAlertText = null;
        xssTestResult = "Probando payload…";
        renderNow();
        if (payload.toLowerCase(java.util.Locale.ROOT).startsWith("javascript:")) {
            String code = payload.substring("javascript:".length());
            String js = "(function(){try{var r = (" + code + ");"
                    + "return (r === undefined ? 'undefined' : (typeof r === 'object' ? JSON.stringify(r) : String(r)));"
                    + "}catch(e){return 'Error: ' + e;}})()";
            webView.evaluateJavascript(js, value -> { xssTestResult = "Resultado del payload javascript:: " + unquote(value); xssTestActive = false; renderNow(); });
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
            if (inject.startsWith("Error")) { xssTestResult = "No se pudo inyectar el payload: " + inject; xssTestActive = false; renderNow(); return; }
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
        xssTestActive = false;
        renderNow();
    }

    // Generar payloads a base de los bundles escaneados: detecta librerías
    // conocidas por su nombre en la URL del bundle y propone payloads que
    // abusan de cada una, más payloads genéricos basados en eventos (los
    // que sí se ejecutan al inyectarse con innerHTML). Máx. 8, sin
    // duplicados; cada botón carga el payload y lo prueba directamente.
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
        java.util.ArrayList<String> urls = bundleUrls();
        for (String[] finding : jsSinkFindings) addPayload(finding[1], finding[2]);
        addPayloadIfLibrary(urls, "jquery", "jQuery: usa el global $", "<img src=x onerror=\"jQuery('body').append('<svg onload=alert(document.domain)>')\">");
        addPayloadIfLibrary(urls, "angular", "AngularJS: escape con constructor", "{{constructor.constructor('alert(document.domain)')()}}");
        addPayloadIfLibrary(urls, "vue", "Vue: interpolación con constructor", "{{constructor.constructor('alert(document.domain)')()}}");
        addPayloadIfLibrary(urls, "lodash", "lodash: _.template ejecuta JS", "<img src=x onerror=\"_.template('<%=alert(document.domain)%>')()\">");
        addPayloadIfLibrary(urls, "underscore", "Underscore: _.template ejecuta JS", "<img src=x onerror=\"_.template('<%=alert(document.domain)%>')()\">");
        addPayloadIfLibrary(urls, "react", "React: escapa por defecto, prueba evento", "<img src=x onerror=alert(document.domain)>");
        addPayload("Genérico: img onerror", "<img src=x onerror=alert(document.domain)>");
        addPayload("Genérico: svg onload", "<svg onload=alert(document.domain)>");
        addPayload("Genérico: details ontoggle", "<details open ontoggle=alert(document.domain)>");
        addPayload("Genérico: iframe srcdoc", "<iframe srcdoc=\"<script>alert(document.domain)</script>\">");
        addPayload("Genérico: mXSS con math", "<math><mtext><script>alert(document.domain)</script></mtext></math>");
        addPayload("Genérico: URL javascript:", "javascript:alert(document.domain)");
        renderNow();
    }

    private void addPayload(String label, String value) {
        if (jsPayloadValues.size() >= 8 || jsPayloadValues.contains(value)) return;
        jsPayloadLabels.add(label);
        jsPayloadValues.add(value);
    }

    private void addPayloadIfLibrary(java.util.ArrayList<String> urls, String needle, String label, String value) {
        for (String url : urls) if (url.toLowerCase(java.util.Locale.ROOT).contains(needle)) { addPayload(label, value); return; }
    }

    // Sumideros peligrosos en el contenido de los bundles: {nombre, texto
    // a buscar, prefijo de la etiqueta del payload, payload}. El conteo es
    // por aparición del texto y puede incluir falsos positivos (por
    // ejemplo, eval( dentro de un nombre más largo); el resultado lo dice
    // tal cual y el payload decide si hay ejecución real.
    private static final String[][] JS_SINKS = {
        {"innerHTML", "innerHTML", "Sumidero innerHTML en ", "<img src=x onerror=alert(document.domain)>"},
        {"outerHTML", "outerHTML", "Sumidero outerHTML en ", "<img src=x onerror=alert(document.domain)>"},
        {"document.write", "document.write", "Sumidero document.write en ", "<script>alert(document.domain)</script>"},
        {"document.writeln", "document.writeln", "Sumidero document.writeln en ", "<script>alert(document.domain)</script>"},
        {"eval(", "eval(", "Sumidero eval() en ", "javascript:alert(document.domain)"},
        {"Function(", "Function(", "Sumidero Function() en ", "javascript:alert(document.domain)"},
        {"insertAdjacentHTML", "insertAdjacentHTML", "Sumidero insertAdjacentHTML en ", "<img src=x onerror=alert(document.domain)>"},
        {".html(", ".html(", "Sumidero jQuery .html() en ", "<img src=x onerror=\"jQuery('body').append('<svg onload=alert(document.domain)>')\">"},
        {"dangerouslySetInnerHTML", "dangerouslySetInnerHTML", "Sumidero dangerouslySetInnerHTML en ", "<img src=x onerror=alert(document.domain)>"},
        {"v-html", "v-html", "Sumidero Vue v-html en ", "<img src=x onerror=alert(document.domain)>"},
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
                        found.add(new String[]{shortName, sink[2] + shortName, sink[3]});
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
