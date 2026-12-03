package com.zapia.debugbrowser;

import android.bluetooth.BluetoothAdapter;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.NetworkInfo;
import android.net.wifi.WifiManager;
import android.os.BatteryManager;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

// Receptor de eventos del sistema para el "Registro del dispositivo" (v1.1.0).
//
// Qué hace: escucha los broadcasts del sistema y escribe un evento por
// cada cambio en DeviceEventStore con store.insert(modulo, tipo, detalle).
// Lo registra DeviceRegistryManager mientras el registro está activo (y,
// para BOOT_COMPLETED, también puede declararse en el manifiesto).
//
// Qué NO hace, a propósito:
// - Sin root, sin red, sin contenido de otras apps: solo estados y nombres
//   de paquetes. No se guarda texto de notificaciones, ni SSID de redes
//   ajenas, ni direcciones MAC, ni contenido de archivos.
// - No crea su propio almacén: usa EXACTAMENTE el contrato de
//   DeviceEventStore. Las inserciones van por un hilo único en segundo
//   plano para no bloquear el hilo principal en onReceive().
//
// Módulo de cada evento: el módulo semántico (bateria, red, sistema,
// apps, ajustes) para que la línea de tiempo se pueda filtrar por tarjeta.
// Los broadcasts sin módulo propio van a "broadcasts" con el tipo
// "broadcast" y la acción corta en el detalle.
//
// Notificaciones: la clase anidada DeviceNotificationListener es un
// NotificationListenerService. Registra SOLO paquete, id, categoría, hora
// y si está en curso o es cancelable. NUNCA lee extras (título, texto,
// remitente): eso sería contenido de otras apps y está fuera del alcance.
// El usuario debe habilitarlo en Ajustes > Notificaciones > Acceso a
// notificaciones; sin eso no llega ningún evento de notificación.
// En el manifiesto se declara como:
//   <service android:name=".DeviceEventReceiver$DeviceNotificationListener"
//       android:permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE">
//     <intent-filter>
//       <action android:name="android.service.notification.NotificationListenerService" />
//     </intent-filter>
//   </service>
public class DeviceEventReceiver extends BroadcastReceiver {

    // Un solo hilo para todas las inserciones: SQLite del store ya es
    // synchronized, pero así onReceive() nunca espera a disco.
    private static final ExecutorService EXECUTOR = Executors.newSingleThreadExecutor();

    // Guarda de módulo: un módulo apagado no escribe ni una fila.
    // "notificaciones" exige además el pref maestro "device_rec_on":
    // el listener es un servicio aparte que vive aunque el registrador
    // esté parado, y no debe grabar fuera del registro activo.
    static void postInsert(final Context context, final String module,
                           final String type, final String detail) {
        if (!isModuleEnabled(context, module)) return;
        if ("notificaciones".equals(module) && !isMasterRecordingOn(context)) return;
        final Context appContext = context.getApplicationContext();
        EXECUTOR.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    new DeviceEventStore(appContext).insert(module, type, detail);
                } catch (Exception ignored) {
                    // El registro no debe tumbar nunca al receptor.
                }
            }
        });
    }

    static void postAudit(final Context context, final String action, final String result) {
        final Context appContext = context.getApplicationContext();
        EXECUTOR.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    new DeviceEventStore(appContext).audit(action, result);
                } catch (Exception ignored) {
                    // El registro no debe tumbar nunca al receptor.
                }
            }
        });
    }

    // Pref por módulo ("browserdebug", "device_rec_<modulo>"): la única
    // fuente de verdad es DeviceRecorderService.isModuleEnabled (por
    // defecto true: los módulos van activados y el toggle apaga).
    private static boolean isModuleEnabled(Context context, String module) {
        return DeviceRecorderService.isModuleEnabled(context, module);
    }

    // Pref maestro "device_rec_on": true solo mientras el servicio de
    // registro vive (lo pone DeviceRecorderService en onCreate/onDestroy).
    private static boolean isMasterRecordingOn(Context context) {
        try {
            SharedPreferences prefs = context.getSharedPreferences(
                    "browserdebug", Context.MODE_PRIVATE);
            return prefs.getBoolean("device_rec_on", false);
        } catch (Exception ignored) {
            return false;
        }
    }

    // Módulo semántico de cada acción que escucha onReceive (mismo
    // reparto que las ramas de abajo); lo demás va a "broadcasts".
    private static String moduleForAction(String action) {
        if (Intent.ACTION_BATTERY_CHANGED.equals(action)
                || Intent.ACTION_POWER_CONNECTED.equals(action)
                || Intent.ACTION_POWER_DISCONNECTED.equals(action)
                || Intent.ACTION_BATTERY_LOW.equals(action)
                || Intent.ACTION_BATTERY_OKAY.equals(action)) {
            return "bateria";
        }
        if (ConnectivityManager.CONNECTIVITY_ACTION.equals(action)
                || WifiManager.NETWORK_STATE_CHANGED_ACTION.equals(action)
                || WifiManager.WIFI_STATE_CHANGED_ACTION.equals(action)
                || BluetoothAdapter.ACTION_STATE_CHANGED.equals(action)
                || BluetoothAdapter.ACTION_CONNECTION_STATE_CHANGED.equals(action)
                || Intent.ACTION_AIRPLANE_MODE_CHANGED.equals(action)) {
            return "red";
        }
        if (Intent.ACTION_SCREEN_ON.equals(action)
                || Intent.ACTION_SCREEN_OFF.equals(action)
                || Intent.ACTION_USER_PRESENT.equals(action)
                || Intent.ACTION_BOOT_COMPLETED.equals(action)
                || Intent.ACTION_SHUTDOWN.equals(action)
                || Intent.ACTION_HEADSET_PLUG.equals(action)) {
            return "sistema";
        }
        if (Intent.ACTION_PACKAGE_ADDED.equals(action)
                || Intent.ACTION_PACKAGE_REMOVED.equals(action)
                || Intent.ACTION_PACKAGE_REPLACED.equals(action)
                || Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            return "apps";
        }
        if (Intent.ACTION_TIMEZONE_CHANGED.equals(action)
                || Intent.ACTION_LOCALE_CHANGED.equals(action)
                || Intent.ACTION_DATE_CHANGED.equals(action)
                || Intent.ACTION_TIME_CHANGED.equals(action)
                || Intent.ACTION_TIME_SET.equals(action)) {
            return "ajustes";
        }
        return "broadcasts";
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null || intent.getAction() == null) return;
        String action = intent.getAction();
        // Guarda de módulo: se resuelve el módulo semántico de la acción
        // y se descarta el evento antes de hacer ningún trabajo.
        if (!isModuleEnabled(context, moduleForAction(action))) return;

        if (Intent.ACTION_BATTERY_CHANGED.equals(action)) {
            int level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
            int scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
            int pct = (level >= 0 && scale > 0) ? (level * 100 / scale) : -1;
            postInsert(context, "bateria", "cambio",
                    "nivel_pct=" + pct
                    + ";estado=" + batteryStatusText(intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1))
                    + ";cargando_por=" + batteryPluggedText(intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1))
                    + ";temperatura_decimas_c=" + intent.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1));
            return;
        }
        if (Intent.ACTION_POWER_CONNECTED.equals(action)) {
            postInsert(context, "bateria", "corriente_conectada", "cargador=conectado");
            return;
        }
        if (Intent.ACTION_POWER_DISCONNECTED.equals(action)) {
            postInsert(context, "bateria", "corriente_desconectada", "cargador=desconectado");
            return;
        }
        if (Intent.ACTION_BATTERY_LOW.equals(action)) {
            postInsert(context, "bateria", "bateria_baja", "aviso=sistema");
            return;
        }
        if (Intent.ACTION_BATTERY_OKAY.equals(action)) {
            postInsert(context, "bateria", "bateria_ok", "aviso=sistema");
            return;
        }
        if (ConnectivityManager.CONNECTIVITY_ACTION.equals(action)) {
            boolean noConnectivity = intent.getBooleanExtra(
                    ConnectivityManager.EXTRA_NO_CONNECTIVITY, false);
            postInsert(context, "red", "conectividad",
                    "sin_conexion=" + (noConnectivity ? "si" : "no"));
            return;
        }
        if (WifiManager.NETWORK_STATE_CHANGED_ACTION.equals(action)) {
            NetworkInfo info = intent.getParcelableExtra(WifiManager.EXTRA_NETWORK_INFO);
            String state = info == null ? "desconocido" : String.valueOf(info.getState());
            postInsert(context, "red", "wifi_red", "estado=" + state);
            return;
        }
        if (WifiManager.WIFI_STATE_CHANGED_ACTION.equals(action)) {
            int state = intent.getIntExtra(WifiManager.EXTRA_WIFI_STATE, -1);
            postInsert(context, "red", "wifi_estado", "estado=" + wifiStateText(state));
            return;
        }
        if (BluetoothAdapter.ACTION_STATE_CHANGED.equals(action)) {
            int state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, -1);
            postInsert(context, "red", "bluetooth_estado",
                    "estado=" + bluetoothStateText(state));
            return;
        }
        if (BluetoothAdapter.ACTION_CONNECTION_STATE_CHANGED.equals(action)) {
            int state = intent.getIntExtra(BluetoothAdapter.EXTRA_CONNECTION_STATE, -1);
            postInsert(context, "red", "bluetooth_conexion",
                    "estado=" + bluetoothConnectionText(state));
            return;
        }
        if (Intent.ACTION_SCREEN_ON.equals(action)) {
            postInsert(context, "sistema", "pantalla_encendida", "pantalla=on");
            return;
        }
        if (Intent.ACTION_SCREEN_OFF.equals(action)) {
            postInsert(context, "sistema", "pantalla_apagada", "pantalla=off");
            return;
        }
        if (Intent.ACTION_USER_PRESENT.equals(action)) {
            postInsert(context, "sistema", "usuario_presente", "desbloqueo=usuario_presente");
            return;
        }
        if (Intent.ACTION_BOOT_COMPLETED.equals(action)) {
            postInsert(context, "sistema", "arranque", "evento=boot_completed");
            return;
        }
        if (Intent.ACTION_SHUTDOWN.equals(action)) {
            postInsert(context, "sistema", "apagado", "evento=shutdown");
            return;
        }
        if (Intent.ACTION_PACKAGE_ADDED.equals(action)
                || Intent.ACTION_PACKAGE_REMOVED.equals(action)
                || Intent.ACTION_PACKAGE_REPLACED.equals(action)) {
            String pkg = intent.getData() == null
                    ? "-" : intent.getData().getSchemeSpecificPart();
            boolean replacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false);
            String type;
            if (Intent.ACTION_PACKAGE_ADDED.equals(action)) {
                type = replacing ? "app_actualizada" : "app_instalada";
            } else if (Intent.ACTION_PACKAGE_REMOVED.equals(action)) {
                type = replacing ? "app_actualizada" : "app_eliminada";
            } else {
                type = "app_actualizada";
            }
            postInsert(context, "apps", type, "pkg=" + pkg);
            return;
        }
        if (Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            postInsert(context, "apps", "app_propia_actualizada",
                    "pkg=" + context.getPackageName());
            return;
        }
        if (Intent.ACTION_TIMEZONE_CHANGED.equals(action)) {
            postInsert(context, "ajustes", "zona_horaria",
                    "zona=" + intent.getStringExtra("time-zone"));
            return;
        }
        if (Intent.ACTION_AIRPLANE_MODE_CHANGED.equals(action)) {
            boolean on = intent.getBooleanExtra("state", false);
            postInsert(context, "red", on ? "modo_avion_on" : "modo_avion_off",
                    "modo_avion=" + (on ? "si" : "no"));
            return;
        }
        if (Intent.ACTION_HEADSET_PLUG.equals(action)) {
            int state = intent.getIntExtra("state", -1);
            postInsert(context, "sistema", "auriculares",
                    "conectados=" + (state == 1 ? "si" : "no"));
            return;
        }
        if (Intent.ACTION_LOCALE_CHANGED.equals(action)) {
            postInsert(context, "ajustes", "idioma",
                    "locale=" + Locale.getDefault().toString());
            return;
        }
        if (Intent.ACTION_DATE_CHANGED.equals(action)
                || Intent.ACTION_TIME_CHANGED.equals(action)) {
            postInsert(context, "ajustes", "hora_cambiada",
                    "evento=" + shortAction(action));
            return;
        }
        if (Intent.ACTION_TIME_SET.equals(action)) {
            postInsert(context, "ajustes", "hora_ajustada", "evento=time_set");
            return;
        }

        // Broadcast sin módulo propio: queda registrado tal cual.
        postInsert(context, "broadcasts", "broadcast", "accion=" + shortAction(action));
    }

    // ---- Textos cortos para los extras de estado ----

    private static String shortAction(String action) {
        if (action == null) return "-";
        String[] prefixes = new String[]{
                "android.intent.action.",
                "android.net.wifi.",
                "android.net.conn.",
                "android.bluetooth.adapter.action.",
                "android.bluetooth.device.action.",
                "android.net.wifi.action."
        };
        for (String prefix : prefixes) {
            if (action.startsWith(prefix)) return action.substring(prefix.length());
        }
        return action;
    }

    private static String batteryStatusText(int status) {
        switch (status) {
            case BatteryManager.BATTERY_STATUS_CHARGING: return "cargando";
            case BatteryManager.BATTERY_STATUS_DISCHARGING: return "descargando";
            case BatteryManager.BATTERY_STATUS_FULL: return "llena";
            case BatteryManager.BATTERY_STATUS_NOT_CHARGING: return "sin_cargar";
            case BatteryManager.BATTERY_STATUS_UNKNOWN: return "desconocido";
            default: return String.valueOf(status);
        }
    }

    private static String batteryPluggedText(int plugged) {
        switch (plugged) {
            case BatteryManager.BATTERY_PLUGGED_AC: return "ca";
            case BatteryManager.BATTERY_PLUGGED_USB: return "usb";
            case BatteryManager.BATTERY_PLUGGED_WIRELESS: return "inalambrica";
            default: return "ninguna";
        }
    }

    private static String wifiStateText(int state) {
        switch (state) {
            case WifiManager.WIFI_STATE_DISABLED: return "desactivado";
            case WifiManager.WIFI_STATE_ENABLED: return "activado";
            case WifiManager.WIFI_STATE_DISABLING: return "desactivando";
            case WifiManager.WIFI_STATE_ENABLING: return "activando";
            case WifiManager.WIFI_STATE_UNKNOWN: return "desconocido";
            default: return String.valueOf(state);
        }
    }

    private static String bluetoothStateText(int state) {
        switch (state) {
            case BluetoothAdapter.STATE_OFF: return "apagado";
            case BluetoothAdapter.STATE_ON: return "encendido";
            case BluetoothAdapter.STATE_TURNING_ON: return "encendiendo";
            case BluetoothAdapter.STATE_TURNING_OFF: return "apagando";
            default: return String.valueOf(state);
        }
    }

    private static String bluetoothConnectionText(int state) {
        switch (state) {
            case BluetoothAdapter.STATE_CONNECTED: return "conectado";
            case BluetoothAdapter.STATE_DISCONNECTED: return "desconectado";
            case BluetoothAdapter.STATE_CONNECTING: return "conectando";
            case BluetoothAdapter.STATE_DISCONNECTING: return "desconectando";
            default: return String.valueOf(state);
        }
    }

    // ---- Oyente de notificaciones: solo metadatos, nunca contenido ----

    // Registra publicación y eliminación de notificaciones con solo:
    // paquete, id, categoría, hora de publicación, en curso / cancelable
    // y motivo de eliminación. No se lee getExtras() ni título, texto,
    // remitente o acciones: eso es contenido de otras apps.
    public static class DeviceNotificationListener extends NotificationListenerService {

        @Override
        public void onListenerConnected() {
            postAudit(this, "notificaciones_listener", "conectado");
        }

        @Override
        public void onListenerDisconnected() {
            postAudit(this, "notificaciones_listener", "desconectado");
        }

        @Override
        public void onNotificationPosted(StatusBarNotification sbn) {
            if (sbn == null) return;
            // Guarda doble: solo graba con el registro activo y el módulo
            // "notificaciones" encendido (postInsert lo vuelve a comprobar).
            if (!isMasterRecordingOn(this)
                    || !isModuleEnabled(this, "notificaciones")) return;
            String category = "-";
            try {
                if (sbn.getNotification() != null && sbn.getNotification().category != null) {
                    category = sbn.getNotification().category;
                }
            } catch (Exception ignored) {
                // Categoría opcional.
            }
            postInsert(this, "notificaciones", "publicada",
                    "pkg=" + sbn.getPackageName()
                    + ";id=" + sbn.getId()
                    + ";categoria=" + category
                    + ";hora=" + formatTs(sbn.getPostTime())
                    + ";en_curso=" + (sbn.isOngoing() ? "si" : "no")
                    + ";cancelable=" + (sbn.isClearable() ? "si" : "no"));
        }

        @Override
        public void onNotificationRemoved(StatusBarNotification sbn) {
            if (sbn == null) return;
            if (!isMasterRecordingOn(this)
                    || !isModuleEnabled(this, "notificaciones")) return;
            postInsert(this, "notificaciones", "eliminada",
                    "pkg=" + sbn.getPackageName()
                    + ";id=" + sbn.getId()
                    + ";motivo=no_disponible_api23_25");
        }

        @Override
        public void onNotificationRemoved(StatusBarNotification sbn,
                                          RankingMap rankingMap, int reason) {
            if (sbn == null) return;
            if (!isMasterRecordingOn(this)
                    || !isModuleEnabled(this, "notificaciones")) return;
            postInsert(this, "notificaciones", "eliminada",
                    "pkg=" + sbn.getPackageName()
                    + ";id=" + sbn.getId()
                    + ";motivo=" + removalReasonText(reason));
        }

        private static String removalReasonText(int reason) {
            switch (reason) {
                case NotificationListenerService.REASON_CLICK: return "click";
                case NotificationListenerService.REASON_CANCEL: return "cancelada_usuario";
                case NotificationListenerService.REASON_CANCEL_ALL: return "canceladas_todas";
                case NotificationListenerService.REASON_ERROR: return "error";
                case NotificationListenerService.REASON_PACKAGE_CHANGED: return "paquete_cambiado";
                case NotificationListenerService.REASON_USER_STOPPED: return "detenida_usuario";
                case NotificationListenerService.REASON_PACKAGE_BANNED: return "paquete_bloqueado";
                case NotificationListenerService.REASON_APP_CANCEL: return "cancelada_app";
                case NotificationListenerService.REASON_APP_CANCEL_ALL: return "canceladas_todas_app";
                case NotificationListenerService.REASON_LISTENER_CANCEL: return "cancelada_listener";
                case NotificationListenerService.REASON_LISTENER_CANCEL_ALL: return "canceladas_todas_listener";
                case NotificationListenerService.REASON_GROUP_SUMMARY_CANCELED: return "grupo_resumen_cancelado";
                case NotificationListenerService.REASON_GROUP_OPTIMIZATION: return "optimizacion_grupo";
                case NotificationListenerService.REASON_PACKAGE_SUSPENDED: return "paquete_suspendido";
                case NotificationListenerService.REASON_PROFILE_TURNED_OFF: return "perfil_apagado";
                case NotificationListenerService.REASON_CHANNEL_BANNED: return "canal_bloqueado";
                case NotificationListenerService.REASON_SNOOZED: return "pospuesta";
                default: return "razon_" + reason;
            }
        }

        private static String formatTs(long ts) {
            return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date(ts));
        }
    }
}
