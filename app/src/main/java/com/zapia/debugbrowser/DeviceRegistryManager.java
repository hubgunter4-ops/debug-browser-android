package com.zapia.debugbrowser;

import android.app.AppOpsManager;
import android.app.usage.UsageEvents;
import android.app.usage.UsageStatsManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.Process;
import android.provider.Settings;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

// Orquestador del "Registro del dispositivo" (v1.1.0).
//
// Qué hace: es la única pieza que la UI y el resto de la app necesitan
// tocar. start() registra el receptor de broadcasts, arranca el hilo de
// trabajo y toma la primera instantánea; cada intervalo vuelve a
// recolectar (DeviceEventCollector) y a leer el uso de apps en primer y
// segundo plano (UsageStats). stop() lo apaga todo limpiamente. También
// expone las lecturas y exportaciones del store para las tarjetas y la
// auditoría: recent / count / exportCsv / exportJson / verifyChain.
//
// Qué NO hace: no crea su propio almacén ni redefine el contrato — usa
// EXACTAMENTE DeviceEventStore (new, insert, audit, snapshotPermissions
// vía el colector, recent, count, clearModule, clearAll, exportCsv,
// exportJson, verifyChain). No hay red, no hay root, no hay dependencias
// nuevas ni AndroidX: solo framework y java.*.
//
// Permisos especiales (se piden al usuario, no se conceden solos):
// - Acceso a datos de uso (PACKAGE_USAGE_STATS): sin él no hay eventos de
//   primer/segundo plano; se registra un evento "sin_permiso" y el resto
//   sigue. Se activa en Ajustes > Seguridad > Acceso a datos de uso.
// - Acceso a notificaciones: sin él no hay eventos de notificaciones; lo
//   cubre DeviceEventReceiver.DeviceNotificationListener.
// - QUERY_ALL_PACKAGES (API 30+): sin él getInstalledPackages() puede
//   devolver solo un subconjunto y los contadores de apps salen parciales.
//
// Limitación conocida del contrato del store: insert() estampa la hora
// actual, sin parámetro de timestamp. Los eventos de uso de apps que se
// leen a posteriori (una app pasó a primer plano hace 2 horas) llevan su
// hora real dentro del detalle como "evento_ts=..."; la fila queda con la
// hora de lectura. Es un compromiso documentado, no un dato inventado.
public class DeviceRegistryManager {

    // Módulos con tarjeta propia en la UI, en el orden en que se muestran.
    public static final String MODULE_SENSORS = "sensores";
    public static final String MODULE_BATTERY = "bateria";
    public static final String MODULE_NETWORK = "red";
    public static final String MODULE_NOTIFICATIONS = "notificaciones";
    public static final String MODULE_SYSTEM = "sistema";
    public static final String MODULE_APPS = "apps";
    public static final String MODULE_BROADCASTS = "broadcasts";
    public static final String MODULE_SETTINGS = "ajustes";
    public static final String MODULE_FILES = "archivos";
    public static final String MODULE_APP_NETWORK = "red_por_app";
    public static final String MODULE_APP_USAGE = "uso_apps";
    // La auditoría vive en su propio módulo, "auditoria" (lo escribe
    // DeviceEventStore.audit); no es una tarjeta de contenido.
    public static final String MODULE_AUDIT = "auditoria";

    public static final String[] MODULES = new String[]{
            MODULE_SENSORS, MODULE_BATTERY, MODULE_NETWORK,
            MODULE_NOTIFICATIONS, MODULE_SYSTEM, MODULE_APPS,
            MODULE_BROADCASTS, MODULE_SETTINGS, MODULE_FILES,
            MODULE_APP_NETWORK, MODULE_APP_USAGE
    };

    public static final long DEFAULT_INTERVAL_MS = 15 * 60 * 1000; // 15 min
    public static final long MIN_INTERVAL_MS = 60 * 1000; // 1 min

    // Primera lectura de uso: últimas 24 h. Después, solo desde la última
    // lectura, para no repetir eventos. Máximo de filas de transición por
    // ciclo; el resto se resume en una sola fila.
    private static final long FIRST_USAGE_WINDOW_MS = 24 * 60 * 60 * 1000;
    private static final int MAX_USAGE_EVENT_ROWS = 100;

    // Aviso al hilo principal cuando termina una recolección.
    public interface OnRegistryChangedListener {
        void onCollectionFinished(int inserted);
        void onRegistryError(String message);
    }

    private final Context appContext;
    private final DeviceEventStore store;
    private final DeviceEventCollector collector;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    private DeviceEventReceiver receiver;
    private HandlerThread workerThread;
    private Handler workerHandler;
    private OnRegistryChangedListener listener;
    private long intervalMs = DEFAULT_INTERVAL_MS;
    private long lastUsageQueryEnd = 0;
    private boolean running = false;

    private final Runnable collectRunnable = new Runnable() {
        @Override
        public void run() {
            if (!running) return;
            collectInternal();
            scheduleNext();
        }
    };

    public DeviceRegistryManager(Context context) {
        this.appContext = context.getApplicationContext();
        this.store = new DeviceEventStore(appContext);
        this.collector = new DeviceEventCollector(appContext);
    }

    public void setListener(OnRegistryChangedListener listener) {
        this.listener = listener;
    }

    public synchronized boolean isRunning() {
        return running;
    }

    public synchronized long getIntervalMs() {
        return intervalMs;
    }

    // Cambia el intervalo (mínimo 1 min). Si el registro está activo, el
    // siguiente ciclo ya usa el nuevo valor.
    public synchronized void setIntervalMs(long intervalMs) {
        this.intervalMs = Math.max(MIN_INTERVAL_MS, intervalMs);
        if (running && workerHandler != null) {
            workerHandler.removeCallbacks(collectRunnable);
            scheduleNext();
        }
    }

    // Arranca el registro: receptor de broadcasts + hilo de trabajo +
    // primera instantánea. Idempotente: llamar dos veces no duplica nada.
    public synchronized void start() {
        if (running) return;
        workerThread = new HandlerThread("device-registry");
        workerThread.start();
        workerHandler = new Handler(workerThread.getLooper());
        receiver = new DeviceEventReceiver();
        try {
            registerReceiverCompat(receiver, buildGeneralFilter());
            registerReceiverCompat(receiver, buildPackageFilter());
        } catch (Exception e) {
            store.audit("inicio_receptor", "error: " + e.getClass().getSimpleName());
            notifyError("No se pudo registrar el receptor: " + e.getMessage());
        }
        running = true;
        store.audit("inicio", "ok;intervalo_ms=" + intervalMs);
        workerHandler.post(new Runnable() {
            @Override
            public void run() {
                collectInternal();
                scheduleNext();
            }
        });
    }

    // Para el registro: quita el receptor y apaga el hilo de trabajo.
    // Los eventos ya guardados no se tocan.
    public synchronized void stop() {
        if (!running) return;
        running = false;
        if (workerHandler != null) workerHandler.removeCallbacks(collectRunnable);
        if (receiver != null) {
            try {
                appContext.unregisterReceiver(receiver);
            } catch (IllegalArgumentException ignored) {
                // Receptor ya no registrado.
            }
            receiver = null;
        }
        if (workerThread != null) {
            workerThread.quitSafely();
            workerThread = null;
            workerHandler = null;
        }
        store.audit("parada", "ok");
    }

    // Recolección inmediata en el hilo de trabajo (no bloquea la UI).
    public void collectNow() {
        if (!running || workerHandler == null) {
            // Sin registro activo: una sola pasada en un hilo aparte.
            new Thread(new Runnable() {
                @Override
                public void run() {
                    collectInternal();
                }
            }, "device-registry-once").start();
            return;
        }
        workerHandler.post(new Runnable() {
            @Override
            public void run() {
                collectInternal();
            }
        });
    }

    // ---- Lecturas y exportación (pasan directas al store) ----

    public List<DeviceEventStore.Event> recent(String module, int limit) {
        return store.recent(module, limit);
    }

    public int count(String module) {
        return store.count(module);
    }

    public String exportCsv(String module) {
        return store.exportCsv(module);
    }

    public String exportJson(String module) {
        return store.exportJson(module);
    }

    // Recomputa la cadena de hashes; false si algún evento fue alterado.
    public boolean verifyChain() {
        return store.verifyChain();
    }

    // Borra solo un módulo y lo deja auditado. Devuelve filas borradas.
    public int clearModule(String module) {
        int deleted = store.clearModule(module);
        store.audit("borrar_modulo", "modulo=" + module + ";filas=" + deleted);
        return deleted;
    }

    // Borra todos los eventos (la instantánea de permisos no se toca: es
    // la línea base de comparación, no un evento). Queda auditado.
    public int clearAll() {
        int deleted = store.clearAll();
        store.audit("borrar_todo", "filas=" + deleted);
        return deleted;
    }

    // ---- Permisos especiales ----

    // Acceso a datos de uso: necesario para primer/segundo plano.
    public boolean isUsageStatsAllowed() {
        try {
            AppOpsManager appOps =
                    (AppOpsManager) appContext.getSystemService(Context.APP_OPS_SERVICE);
            if (appOps == null) return false;
            int mode = appOps.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS,
                    Process.myUid(), appContext.getPackageName());
            return mode == AppOpsManager.MODE_ALLOWED;
        } catch (Exception e) {
            return false;
        }
    }

    // Acceso a notificaciones: necesario para el listener de notificaciones.
    public static boolean isNotificationListenerEnabled(Context context) {
        try {
            String enabled = Settings.Secure.getString(
                    context.getContentResolver(), "enabled_notification_listeners");
            if (enabled == null || enabled.isEmpty()) return false;
            String component = context.getPackageName() + "/"
                    + DeviceEventReceiver.DeviceNotificationListener.class.getName();
            return enabled.contains(component);
        } catch (Exception e) {
            return false;
        }
    }

    // ---- Trabajo interno (siempre en el hilo de trabajo) ----

    private void scheduleNext() {
        if (workerHandler == null) return;
        workerHandler.removeCallbacks(collectRunnable);
        workerHandler.postDelayed(collectRunnable, intervalMs);
    }

    private void collectInternal() {
        try {
            // collectAll() ya aplica la guarda por módulo de cada
            // instantánea; collectAppUsage() aplica la suya (ver abajo).
            int inserted = collector.collectAll();
            inserted += collectAppUsage();
            store.audit("recoleccion", "insertados=" + inserted);
            notifyFinished(inserted);
        } catch (Throwable t) {
            // Throwable, no Exception: un módulo no debe matar nunca el
            // ciclo periódico (scheduleNext se llama después de esto).
            store.audit("recoleccion", "error: " + t.getClass().getSimpleName());
            notifyError("Error en la recolección: " + t.getMessage());
        }
    }

    // Uso de apps en primer y segundo plano con UsageEvents: una fila por
    // transición (máximo MAX_USAGE_EVENT_ROWS por ciclo) más un resumen.
    // Cada fila lleva la hora real del evento en el detalle (ver la
    // limitación documentada en la cabecera: el store estampa la hora de
    // lectura). Nunca se registra qué hizo el usuario dentro de la app,
    // solo que pasó a primer o segundo plano y cuándo.
    private int collectAppUsage() {
        // Guarda de módulo: con "uso_apps" apagado no se escribe ni una
        // fila (tampoco "sin_permiso", "sin_servicio" ni "error").
        if (!DeviceRecorderService.isModuleEnabled(appContext, MODULE_APP_USAGE)) return 0;
        if (!isUsageStatsAllowed()) {
            try {
                store.insert(MODULE_APP_USAGE, "sin_permiso",
                        "activa Acceso a datos de uso en Ajustes para ver primer y segundo plano");
            } catch (Exception ignored) {
                // Sin store no hay nada que registrar.
            }
            return 1;
        }
        try {
            UsageStatsManager usageStats =
                    (UsageStatsManager) appContext.getSystemService(Context.USAGE_STATS_SERVICE);
            if (usageStats == null) {
                store.insert(MODULE_APP_USAGE, "sin_servicio",
                        "UsageStatsManager no disponible");
                return 1;
            }
            long now = System.currentTimeMillis();
            long start = lastUsageQueryEnd == 0
                    ? now - FIRST_USAGE_WINDOW_MS : lastUsageQueryEnd;
            UsageEvents events = usageStats.queryEvents(start, now);
            int inserted = 0;
            int foreground = 0;
            int background = 0;
            int skipped = 0;
            Map<String, int[]> perPackage = new HashMap<String, int[]>();
            UsageEvents.Event event = new UsageEvents.Event();
            while (events.hasNextEvent()) {
                events.getNextEvent(event);
                int type = event.getEventType();
                if (type != UsageEvents.Event.MOVE_TO_FOREGROUND
                        && type != UsageEvents.Event.MOVE_TO_BACKGROUND) {
                    continue;
                }
                String pkg = event.getPackageName();
                int[] counts = perPackage.get(pkg);
                if (counts == null) {
                    counts = new int[]{0, 0};
                    perPackage.put(pkg, counts);
                }
                boolean isForeground = type == UsageEvents.Event.MOVE_TO_FOREGROUND;
                if (isForeground) {
                    counts[0]++;
                    foreground++;
                } else {
                    counts[1]++;
                    background++;
                }
                if (inserted < MAX_USAGE_EVENT_ROWS) {
                    inserted += insertQuietly(MODULE_APP_USAGE,
                            isForeground ? "primer_plano" : "segundo_plano",
                            "pkg=" + pkg + ";evento_ts=" + formatTs(event.getTimeStamp()));
                } else {
                    skipped++;
                }
            }
            lastUsageQueryEnd = now;
            inserted += insertQuietly(MODULE_APP_USAGE, "resumen",
                    "apps_activas=" + perPackage.size()
                    + ";a_primer_plano=" + foreground
                    + ";a_segundo_plano=" + background
                    + ";omitidas_por_limite=" + skipped
                    + ";ventana_min=" + ((now - start) / 60000));
            return inserted;
        } catch (Exception e) {
            try {
                store.insert(MODULE_APP_USAGE, "error",
                        "excepcion=" + e.getClass().getSimpleName());
            } catch (Exception ignored) {
                // Sin store no hay nada que registrar.
            }
            return 1;
        }
    }

    private int insertQuietly(String module, String type, String detail) {
        try {
            store.insert(module, type, detail);
            return 1;
        } catch (Exception ignored) {
            return 0;
        }
    }

    private void notifyFinished(final int inserted) {
        if (listener == null) return;
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                if (listener != null) listener.onCollectionFinished(inserted);
            }
        });
    }

    private void notifyError(final String message) {
        if (listener == null) return;
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                if (listener != null) listener.onRegistryError(message);
            }
        });
    }

    // En API 33+ el registro dinámico exige declarar si el receptor es
    // exportado. Estos broadcasts solo los emite el sistema, así que
    // NOT_EXPORTED es lo correcto; en API < 33 se usa la forma clásica.
    private void registerReceiverCompat(DeviceEventReceiver receiver, IntentFilter filter) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            appContext.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            appContext.registerReceiver(receiver, filter);
        }
    }

    // Broadcasts generales (sin datos). Los de paquete van aparte porque
    // llevan el esquema "package" y un filtro con esquema no casa con
    // intents sin datos.
    private static IntentFilter buildGeneralFilter() {
        IntentFilter filter = new IntentFilter();
        filter.addAction(Intent.ACTION_BATTERY_CHANGED);
        filter.addAction(Intent.ACTION_POWER_CONNECTED);
        filter.addAction(Intent.ACTION_POWER_DISCONNECTED);
        filter.addAction(Intent.ACTION_BATTERY_LOW);
        filter.addAction(Intent.ACTION_BATTERY_OKAY);
        filter.addAction(ConnectivityManager.CONNECTIVITY_ACTION);
        filter.addAction(WifiManager.NETWORK_STATE_CHANGED_ACTION);
        filter.addAction(WifiManager.WIFI_STATE_CHANGED_ACTION);
        filter.addAction(BluetoothAdapter.ACTION_STATE_CHANGED);
        filter.addAction(BluetoothAdapter.ACTION_CONNECTION_STATE_CHANGED);
        filter.addAction(Intent.ACTION_SCREEN_ON);
        filter.addAction(Intent.ACTION_SCREEN_OFF);
        filter.addAction(Intent.ACTION_USER_PRESENT);
        filter.addAction(Intent.ACTION_BOOT_COMPLETED);
        filter.addAction(Intent.ACTION_SHUTDOWN);
        filter.addAction(Intent.ACTION_TIMEZONE_CHANGED);
        filter.addAction(Intent.ACTION_AIRPLANE_MODE_CHANGED);
        filter.addAction(Intent.ACTION_HEADSET_PLUG);
        filter.addAction(Intent.ACTION_LOCALE_CHANGED);
        filter.addAction(Intent.ACTION_DATE_CHANGED);
        filter.addAction(Intent.ACTION_TIME_CHANGED);
        filter.addAction(Intent.ACTION_TIME_SET);
        filter.addAction(Intent.ACTION_MY_PACKAGE_REPLACED);
        return filter;
    }

    private static IntentFilter buildPackageFilter() {
        IntentFilter filter = new IntentFilter();
        filter.addAction(Intent.ACTION_PACKAGE_ADDED);
        filter.addAction(Intent.ACTION_PACKAGE_REMOVED);
        filter.addAction(Intent.ACTION_PACKAGE_REPLACED);
        filter.addDataScheme("package");
        return filter;
    }

    private static String formatTs(long ts) {
        return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date(ts));
    }

    // Solo para pruebas: lista de módulos con tarjeta propia.
    public static List<String> moduleList() {
        List<String> list = new ArrayList<String>();
        for (String module : MODULES) list.add(module);
        return list;
    }
}
