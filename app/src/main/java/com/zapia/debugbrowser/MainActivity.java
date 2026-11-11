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
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.webkit.CookieManager;
import android.webkit.ConsoleMessage;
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

import java.util.ArrayList;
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
    private LottieAnimationView loadingLottie;
    private LottieAnimationView emptyLottie;
    private float lastTouchX, lastTouchY;
    private CdpNetworkClient cdpNetworkClient;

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
        addTool(tools, "DATOS", "Datos"); addTool(tools, "CDP", "CDP"); addTool(tools, "PERF", "Rendimiento");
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
        if (loadingLottie != null) loadingLottie.pauseAnimation();
        if (emptyLottie != null) emptyLottie.pauseAnimation();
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
        if (state.equals("CAPTURANDO") || state.equals("PENDIENTE CDP") || state.equals("NORMAL")) {
            LottieAnimationView animation = cachedLottie(R.raw.browserdebug_loading);
            panelContent.addView(animation, new LinearLayout.LayoutParams(-1, dp(68)));
            animation.playAnimation();
        } else if (state.equals("SIN DATOS") || state.equals("SIN CONEXIONES") || state.equals("SELECCIONA")) {
            LottieAnimationView animation = cachedLottie(R.raw.browserdebug_empty_state);
            panelContent.addView(animation, new LinearLayout.LayoutParams(-1, dp(82)));
            animation.playAnimation();
        }
        addPanelText("────────────────────────\n" + metricOne + "\n" + metricTwo + "\n" + metricThree, Color.rgb(215, 220, 230));
    }

    /**
     * Reutiliza una única vista por animación: setAnimation() parsea el JSON
     * en el hilo principal (el de loading pesa 526 KB), así que hacerlo en
     * cada repintado del panel era el mayor causante del congelamiento.
     */
    private LottieAnimationView cachedLottie(int rawResource) {
        LottieAnimationView cached = rawResource == R.raw.browserdebug_loading ? loadingLottie : emptyLottie;
        if (cached == null) {
            cached = new LottieAnimationView(this);
            cached.setAnimation(rawResource);
            cached.setRepeatCount(-1);
            cached.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
            cached.setBackgroundColor(Color.TRANSPARENT);
            if (rawResource == R.raw.browserdebug_loading) loadingLottie = cached; else emptyLottie = cached;
        }
        if (cached.getParent() instanceof ViewGroup) ((ViewGroup) cached.getParent()).removeView(cached);
        return cached;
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
    @Override protected void onDestroy() { uiHandler.removeCallbacks(renderRunnable); renderPending = false; if (loadingLottie != null) loadingLottie.cancelAnimation(); if (emptyLottie != null) emptyLottie.cancelAnimation(); if (cdpNetworkClient != null) cdpNetworkClient.stop(); if (webView != null) webView.destroy(); super.onDestroy(); }
}
