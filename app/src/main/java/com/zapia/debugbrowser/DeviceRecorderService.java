package com.zapia.debugbrowser;

import android.Manifest;
import android.app.AppOpsManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.database.ContentObserver;
import android.database.Cursor;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.net.Uri;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Process;
import android.provider.MediaStore;
import android.provider.Settings;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

// Servicio en primer plano del "Registro del dispositivo" (v1.1.0).
//
// Qué hace: es el corazón del registro continuo. Mientras vive, mantiene
// activo el DeviceRegistryManager (polling + receptor de broadcasts),
// registra la ubicación GPS, escanea el WiFi cercano cada 60 s y observa
// MediaStore (solo nombre de archivo nuevo, nunca contenido).
//
// Qué NO hace, a propósito:
// - Sin root, sin red: nada sale del teléfono; todo queda en el
//   DeviceEventStore local (el mismo almacén que usa el manager).
// - Sin contenido de otras apps: nunca BSSID/MAC, nunca título ni texto
//   de notificaciones, nunca contenido de archivos. El GPS solo se lee si
//   el usuario ya concedió el permiso de ubicación; este servicio no pide
//   ningún permiso.
// - No crea su propio almacén: usa EXACTAMENTE el contrato de
//   DeviceEventStore (new, insert). Cada inserción va en try/catch: ningún
//   fallo de un colector tumba el servicio.
//
// Arranque/parada: el panel usa startRecording/stopRecording. La
// notificación persistente lleva la acción "Detener". El pref maestro
// "device_rec_on" (SharedPreferences "browserdebug") queda en true
// mientras el servicio vive para que DeviceBootReceiver lo reanude tras
// un reinicio; los prefs por módulo ("device_rec_<modulo>", por defecto
// true: los módulos van activados y el toggle sirve para apagarlos) los
// lee y escribe el panel con setModuleEnabled/isModuleEnabled.
public class DeviceRecorderService extends Service {

    public static final String ACTION_START = "com.zapia.debugbrowser.device.START";
    public static final String ACTION_STOP = "com.zapia.debugbrowser.device.STOP";

    private static final String CHANNEL_ID = "device_recorder";
    private static final String PREFS = "browserdebug";
    private static final String PREF_MASTER = "device_rec_on";
    private static final int NOTIFICATION_ID = 1;

    private static final long MANAGER_INTERVAL_MS = 60 * 1000;
    private static final long WIFI_SCAN_INTERVAL_MS = 60 * 1000;
    private static final long LOCATION_MIN_TIME_MS = 10 * 1000;
    private static final int MAX_SCAN_RESULTS = 30;

    private static volatile boolean running = false;

    private DeviceRegistryManager manager;
    private DeviceEventStore store;
    private Handler handler;
    private LocationManager locationManager;
    private WifiManager wifiManager;
    private BroadcastReceiver wifiScanReceiver;
    private final List<ContentObserver> mediaObservers = new ArrayList<ContentObserver>();

    // ---- API estática (la usa el panel tal cual) ----

    public static void startRecording(Context ctx) {
        Context appContext = ctx.getApplicationContext();
        Intent intent = new Intent(appContext, DeviceRecorderService.class);
        intent.setAction(ACTION_START);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            appContext.startForegroundService(intent);
        } else {
            appContext.startService(intent);
        }
    }

    public static void stopRecording(Context ctx) {
        Context appContext = ctx.getApplicationContext();
        Intent intent = new Intent(appContext, DeviceRecorderService.class);
        intent.setAction(ACTION_STOP);
        appContext.startService(intent);
    }

    public static boolean isRunning() {
        return running;
    }

    public static String prefKey(String module) {
        return "device_rec_" + module;
    }

    public static void setModuleEnabled(Context ctx, String module, boolean on) {
        try {
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                    .edit().putBoolean(prefKey(module), on).apply();
        } catch (Exception ignored) {
            // Sin prefs no hay nada que guardar.
        }
    }

    public static boolean isModuleEnabled(Context ctx, String module) {
        try {
            return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                    .getBoolean(prefKey(module), true);
        } catch (Exception ignored) {
            return true;
        }
    }

    // Acceso a notificaciones: el componente DeviceNotificationListener
    // debe aparecer en la lista del sistema "enabled_notification_listeners".
    public static boolean isNotificationListenerEnabled(Context ctx) {
        try {
            String enabled = Settings.Secure.getString(
                    ctx.getContentResolver(), "enabled_notification_listeners");
            if (enabled == null || enabled.isEmpty()) return false;
            String component = ctx.getPackageName() + "/"
                    + DeviceEventReceiver.DeviceNotificationListener.class.getName();
            return enabled.contains(component);
        } catch (Exception ignored) {
            return false;
        }
    }

    // Acceso a datos de uso (primer/segundo plano): AppOps
    // OPSTR_GET_USAGE_STATS en MODE_ALLOWED.
    public static boolean isUsageAccessGranted(Context ctx) {
        try {
            AppOpsManager appOps =
                    (AppOpsManager) ctx.getSystemService(Context.APP_OPS_SERVICE);
            if (appOps == null) return false;
            int mode = appOps.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS,
                    Process.myUid(), ctx.getPackageName());
            return mode == AppOpsManager.MODE_ALLOWED;
        } catch (Exception ignored) {
            return false;
        }
    }

    // ---- Ciclo de vida del servicio ----

    @Override
    public void onCreate() {
        super.onCreate();
        running = true;
        setMasterPref(true);
        handler = new Handler(Looper.getMainLooper());
        store = new DeviceEventStore(getApplicationContext());
        createNotificationChannel();
        startForegroundCompat(buildNotification());
        manager = new DeviceRegistryManager(this);
        try {
            manager.setIntervalMs(MANAGER_INTERVAL_MS);
        } catch (Exception ignored) {
            // El manager ya trae su intervalo por defecto (15 min).
        }
        try {
            manager.start();
        } catch (Exception ignored) {
            // Sin manager no hay polling, pero el resto de colectores sigue.
        }
        startLocationUpdates();
        registerWifiScanReceiver();
        if (handler != null) {
            handler.postDelayed(wifiScanRunnable, WIFI_SCAN_INTERVAL_MS);
        }
        registerMediaObservers();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopSelf();
            return START_STICKY;
        }
        // ACTION_START o intent nulo (reinicio por START_STICKY): onCreate
        // ya arrancó todo; si el servicio ya corría no hay nada que duplicar.
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        try {
            if (handler != null) handler.removeCallbacks(wifiScanRunnable);
        } catch (Exception ignored) {
            // Limpieza best-effort.
        }
        unregisterWifiScanReceiver();
        unregisterMediaObservers();
        stopLocationUpdates();
        try {
            if (manager != null) manager.stop();
        } catch (Exception ignored) {
            // Limpieza best-effort.
        }
        manager = null;
        try {
            if (store != null) store.close();
        } catch (Exception ignored) {
            // Limpieza best-effort.
        }
        store = null;
        setMasterPref(false);
        running = false;
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    // ---- Notificación persistente ----

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return;
        try {
            NotificationManager nm =
                    (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm == null) return;
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID, "Registro del dispositivo",
                    NotificationManager.IMPORTANCE_LOW);
            channel.setDescription("Registro continuo del dispositivo en primer plano");
            nm.createNotificationChannel(channel);
        } catch (Exception ignored) {
            // Sin canal no hay notificación en API 26+; startForeground lo notará.
        }
    }

    private Notification buildNotification() {
        Intent stopIntent = new Intent(this, DeviceRecorderService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPending = PendingIntent.getService(this, 0, stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            builder = new Notification.Builder(this, CHANNEL_ID);
        } else {
            builder = new Notification.Builder(this);
        }
        return builder
                .setContentTitle("Registro del dispositivo")
                .setContentText("Registro del dispositivo activo · "
                        + DeviceRegistryManager.MODULES.length + " módulos")
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setOngoing(true)
                .addAction(android.R.drawable.ic_menu_close_clear_cancel,
                        "Detener", stopPending)
                .build();
    }

    // El manifiesto declara foregroundServiceType="location|dataSync", así
    // que en API 29+ se pasa el tipo; si fallara (manifiesto distinto) se
    // cae a la forma de 2 args en vez de tumbar el servicio.
    private void startForegroundCompat(Notification notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                startForeground(NOTIFICATION_ID, notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION
                                | ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
                return;
            } catch (Exception ignored) {
                // Cae a la forma de 2 args.
            }
        }
        startForeground(NOTIFICATION_ID, notification);
    }

    // ---- GPS: solo con permiso ya concedido, nunca se pide nada ----

    private final LocationListener locationListener = new LocationListener() {
        @Override
        public void onLocationChanged(Location location) {
            if (location == null) return;
            insertQuietly(DeviceRegistryManager.MODULE_SENSORS, "gps",
                    String.format(Locale.US, "lat=%.6f lon=%.6f acc=%.0fm prov=%s",
                            location.getLatitude(), location.getLongitude(),
                            location.getAccuracy(), location.getProvider()));
        }

        @Override
        public void onStatusChanged(String provider, int status, Bundle extras) {
            // Sin uso; solo compatibilidad con API 23-28.
        }

        @Override
        public void onProviderEnabled(String provider) {
            // Sin uso.
        }

        @Override
        public void onProviderDisabled(String provider) {
            // Sin uso.
        }
    };

    private void startLocationUpdates() {
        // Guarda de módulo: sin "sensores" no se registra el listener GPS.
        if (!isModuleEnabled(this, DeviceRegistryManager.MODULE_SENSORS)) return;
        try {
            locationManager =
                    (LocationManager) getSystemService(Context.LOCATION_SERVICE);
            if (locationManager == null) return;
            boolean fine = checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                    == PackageManager.PERMISSION_GRANTED;
            boolean coarse = checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION)
                    == PackageManager.PERMISSION_GRANTED;
            if (!fine && !coarse) return;
            if (fine) {
                try {
                    locationManager.requestLocationUpdates(
                            LocationManager.GPS_PROVIDER,
                            LOCATION_MIN_TIME_MS, 0, locationListener);
                } catch (Exception ignored) {
                    // Proveedor GPS no disponible en este dispositivo.
                }
            }
            try {
                locationManager.requestLocationUpdates(
                        LocationManager.NETWORK_PROVIDER,
                        LOCATION_MIN_TIME_MS, 0, locationListener);
            } catch (Exception ignored) {
                // Proveedor de red no disponible en este dispositivo.
            }
        } catch (Exception ignored) {
            // Sin ubicación no pasa nada; el resto sigue.
        }
    }

    private void stopLocationUpdates() {
        try {
            if (locationManager != null) {
                locationManager.removeUpdates(locationListener);
            }
        } catch (Exception ignored) {
            // Limpieza best-effort.
        }
        locationManager = null;
    }

    // ---- WiFi: escaneo periódico + resultados (sin BSSID/MAC) ----

    private final Runnable wifiScanRunnable = new Runnable() {
        @Override
        public void run() {
            requestWifiScan();
            if (running && handler != null) {
                handler.postDelayed(this, WIFI_SCAN_INTERVAL_MS);
            }
        }
    };

    private void requestWifiScan() {
        // Guarda de módulo: sin "red" no se piden escaneos.
        if (!isModuleEnabled(this, DeviceRegistryManager.MODULE_NETWORK)) return;
        try {
            if (wifiManager != null) wifiManager.startScan();
        } catch (Exception ignored) {
            // Sin permiso de ubicación, sin ubicación activada o con el
            // escaneo limitado por el sistema: no pasa nada.
        }
    }

    private void registerWifiScanReceiver() {
        // Guarda de módulo: sin "red" no se registra el receptor de escaneo.
        if (!isModuleEnabled(this, DeviceRegistryManager.MODULE_NETWORK)) return;
        try {
            wifiManager = (WifiManager) getApplicationContext()
                    .getSystemService(Context.WIFI_SERVICE);
            wifiScanReceiver = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    if (intent == null
                            || !WifiManager.SCAN_RESULTS_AVAILABLE_ACTION
                                    .equals(intent.getAction())) {
                        return;
                    }
                    try {
                        if (wifiManager == null) return;
                        List<ScanResult> results = wifiManager.getScanResults();
                        if (results == null) return;
                        int count = Math.min(MAX_SCAN_RESULTS, results.size());
                        for (int i = 0; i < count; i++) {
                            ScanResult result = results.get(i);
                            if (result == null) continue;
                            String ssid = (result.SSID == null || result.SSID.isEmpty())
                                    ? "<oculta>" : result.SSID;
                            insertQuietly(DeviceRegistryManager.MODULE_NETWORK, "wifi_scan",
                                    "ssid=" + ssid
                                    + " nivel=" + result.level + "dBm"
                                    + " frec=" + result.frequency + "MHz"
                                    + " canal=" + wifiChannel(result.frequency));
                        }
                    } catch (Exception ignored) {
                        // Un escaneo fallido no tumba el servicio.
                    }
                }
            };
            IntentFilter filter =
                    new IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(wifiScanReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
            } else {
                registerReceiver(wifiScanReceiver, filter);
            }
        } catch (Exception ignored) {
            wifiScanReceiver = null;
        }
    }

    private void unregisterWifiScanReceiver() {
        if (wifiScanReceiver != null) {
            try {
                unregisterReceiver(wifiScanReceiver);
            } catch (IllegalArgumentException ignored) {
                // Receptor ya no registrado.
            }
            wifiScanReceiver = null;
        }
    }

    // Canal WiFi a partir de la frecuencia: 2,4 GHz (frec-2407)/5,
    // 5 GHz (frec-5000)/5; -1 si la frecuencia no encaja en ninguna banda.
    private static int wifiChannel(int freqMhz) {
        if (freqMhz >= 2400 && freqMhz < 3000) return (freqMhz - 2407) / 5;
        if (freqMhz >= 5000) return (freqMhz - 5000) / 5;
        return -1;
    }

    // ---- MediaStore: solo nombre del archivo nuevo, nunca contenido ----

    private void registerMediaObservers() {
        // Guarda de módulo: sin "archivos" no se registra ningún observador.
        if (!isModuleEnabled(this, DeviceRegistryManager.MODULE_FILES)) return;
        if (!hasMediaReadPermission()) return;
        try {
            registerMediaObserver(
                    MediaStore.Images.Media.EXTERNAL_CONTENT_URI, "imagen");
            registerMediaObserver(
                    MediaStore.Video.Media.EXTERNAL_CONTENT_URI, "video");
            registerMediaObserver(
                    MediaStore.Audio.Media.EXTERNAL_CONTENT_URI, "audio");
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                registerMediaObserver(
                        MediaStore.Downloads.EXTERNAL_CONTENT_URI, "descarga");
            }
        } catch (Exception ignored) {
            // Sin observadores no pasa nada; el resto sigue.
        }
    }

    private void registerMediaObserver(Uri uri, String type) {
        ContentObserver observer = mediaObserverFor(type);
        getContentResolver().registerContentObserver(uri, false, observer);
        mediaObservers.add(observer);
    }

    private ContentObserver mediaObserverFor(final String type) {
        return new ContentObserver(new Handler(Looper.getMainLooper())) {
            @Override
            public void onChange(boolean selfChange, Uri uri) {
                onMediaChanged(type, uri);
            }

            @Override
            public void onChange(boolean selfChange) {
                // Sin uri no se puede resolver el nombre; no se registra nada.
            }
        };
    }

    private void onMediaChanged(String type, Uri uri) {
        if (uri == null) return;
        Cursor cursor = null;
        try {
            cursor = getContentResolver().query(uri,
                    new String[]{MediaStore.MediaColumns.DISPLAY_NAME},
                    null, null, null);
            if (cursor != null && cursor.moveToFirst()) {
                String name = cursor.getString(0);
                if (name != null && !name.isEmpty()) {
                    insertQuietly(DeviceRegistryManager.MODULE_FILES, "mediastore",
                            type + ": " + name);
                }
            }
        } catch (Exception ignored) {
            // Una uri que ya no existe o sin permiso: no se registra nada.
        } finally {
            if (cursor != null) cursor.close();
        }
    }

    private void unregisterMediaObservers() {
        try {
            for (ContentObserver observer : mediaObservers) {
                try {
                    getContentResolver().unregisterContentObserver(observer);
                } catch (Exception ignored) {
                    // Limpieza best-effort.
                }
            }
        } catch (Exception ignored) {
            // Limpieza best-effort.
        }
        mediaObservers.clear();
    }

    // Permiso de lectura de medios (igual que DeviceEventCollector):
    // en API 33+ basta uno de los READ_MEDIA_*; por debajo,
    // READ_EXTERNAL_STORAGE.
    private boolean hasMediaReadPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return checkSelfPermission(Manifest.permission.READ_MEDIA_IMAGES)
                    == PackageManager.PERMISSION_GRANTED
                    || checkSelfPermission(Manifest.permission.READ_MEDIA_VIDEO)
                    == PackageManager.PERMISSION_GRANTED
                    || checkSelfPermission(Manifest.permission.READ_MEDIA_AUDIO)
                    == PackageManager.PERMISSION_GRANTED;
        }
        return checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE)
                == PackageManager.PERMISSION_GRANTED;
    }

    // ---- Utilidades internas ----

    private void insertQuietly(String module, String type, String detail) {
        // Guarda de módulo en cada inserción: cubre GPS, escaneo WiFi y
        // MediaStore si el toggle cambia con el servicio en marcha.
        if (!isModuleEnabled(this, module)) return;
        try {
            if (store != null) store.insert(module, type, detail);
        } catch (Exception ignored) {
            // Ninguna inserción tumba el servicio.
        }
    }

    private void setMasterPref(boolean on) {
        try {
            getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                    .edit().putBoolean(PREF_MASTER, on).apply();
        } catch (Exception ignored) {
            // Sin prefs no hay nada que guardar.
        }
    }
}
