package com.zapia.debugbrowser;

import android.Manifest;
import android.app.ActivityManager;
import android.bluetooth.BluetoothAdapter;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.hardware.Sensor;
import android.hardware.SensorManager;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkInfo;
import android.net.TrafficStats;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Environment;
import android.os.StatFs;
import android.provider.MediaStore;
import android.provider.Settings;
import android.telephony.SignalStrength;
import android.telephony.TelephonyManager;

import java.io.BufferedReader;
import java.io.FileReader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

// Recolector de instantáneas del "Registro del dispositivo" (v1.1.0).
//
// Qué hace: toma una foto de cada módulo en el momento de la llamada y la
// escribe como eventos en DeviceEventStore con store.insert(modulo, tipo,
// detalle). Lo llama DeviceRegistryManager en cada ciclo y la UI puede
// llamar a un collect* concreto para refrescar una sola tarjeta.
//
// Qué NO hace, a propósito:
// - Sin root: solo APIs públicas del framework y lectura de /proc y
//   /sys (lo mismo que cualquier app puede leer de sí misma).
// - Sin red: nada sale del teléfono; no hay ninguna petición HTTP aquí.
// - Sin contenido de otras apps: solo contadores, estados y nombres de
//   paquetes. No se guardan textos de notificaciones, ni contenido de
//   archivos, ni coordenadas de ubicación (solo si los proveedores GPS/red
//   están activados), ni SSID de redes ajenas (solo la red WiFi actual,
//   que es la del propio usuario, para distinguir redes en el tiempo).
// - No crea su propio almacén: usa EXACTAMENTE el contrato de
//   DeviceEventStore (insert / audit / snapshotPermissions). Si un módulo
//   falla, se registra el fallo y los demás siguen; ningún collect* lanza
//   excepciones hacia fuera.
//
// Detalle de los eventos: pares clave=valor separados por "; ". Los
// detalles se truncan a MAX_DETAIL_CHARS para que una lista larga de
// sensores o permisos no infle la base de datos.
//
// Permisos: cada módulo se degrada solo si falta su permiso (inserta un
// evento tipo "sin_permiso" en vez de inventar datos). Ningún permiso es
// obligatorio para que el resto funcione.
public class DeviceEventCollector {

    // Módulos (los mismos que DeviceRegistryManager.MODULES).
    public static final String MODULE_SENSORS = "sensores";
    public static final String MODULE_BATTERY = "bateria";
    public static final String MODULE_NETWORK = "red";
    public static final String MODULE_NOTIFICATIONS = "notificaciones";
    public static final String MODULE_SYSTEM = "sistema";
    public static final String MODULE_APPS = "apps";
    public static final String MODULE_SETTINGS = "ajustes";
    public static final String MODULE_FILES = "archivos";
    public static final String MODULE_APP_NETWORK = "red_por_app";

    private static final int MAX_DETAIL_CHARS = 4000;
    // Cambios de permisos: por encima de este número se escribe un único
    // resumen en vez de una fila por app (la primera base puede ser de
    // cientos de apps y no aporta nada como 200 filas idénticas).
    private static final int MAX_PERMISSION_CHANGE_ROWS = 40;
    private static final int TOP_APP_NETWORK = 10;

    // Permisos peligrosos habituales (nombres cortos, sin el prefijo
    // "android.permission."). Solo se usan para contar cuántas apps tienen
    // al menos uno concedido; la instantánea completa la guarda el store.
    private static final Set<String> DANGEROUS_PERMS = new HashSet<String>();
    static {
        DANGEROUS_PERMS.add("CAMERA");
        DANGEROUS_PERMS.add("RECORD_AUDIO");
        DANGEROUS_PERMS.add("ACCESS_FINE_LOCATION");
        DANGEROUS_PERMS.add("ACCESS_COARSE_LOCATION");
        DANGEROUS_PERMS.add("READ_EXTERNAL_STORAGE");
        DANGEROUS_PERMS.add("WRITE_EXTERNAL_STORAGE");
        DANGEROUS_PERMS.add("READ_CONTACTS");
        DANGEROUS_PERMS.add("READ_CALL_LOG");
        DANGEROUS_PERMS.add("READ_SMS");
        DANGEROUS_PERMS.add("SEND_SMS");
        DANGEROUS_PERMS.add("READ_PHONE_STATE");
        DANGEROUS_PERMS.add("BODY_SENSORS");
        DANGEROUS_PERMS.add("POST_NOTIFICATIONS");
        DANGEROUS_PERMS.add("READ_MEDIA_IMAGES");
        DANGEROUS_PERMS.add("READ_MEDIA_VIDEO");
        DANGEROUS_PERMS.add("READ_MEDIA_AUDIO");
    }

    private final Context appContext;
    private final DeviceEventStore store;

    // Última muestra de tráfico por UID (uid -> {rxBytes, txBytes}) y de
    // tiempos de CPU de /proc/stat, para calcular deltas entre ciclos.
    private final Map<Integer, long[]> lastUidBytes = new HashMap<Integer, long[]>();
    private boolean appNetworkBaselined = false;
    private long[] lastCpuTimes = null;

    public DeviceEventCollector(Context context) {
        this.appContext = context.getApplicationContext();
        this.store = new DeviceEventStore(appContext);
    }

    // Ejecuta todos los módulos de instantánea. Devuelve cuántos eventos
    // se insertaron. Nunca lanza excepciones: cada módulo va envuelto para
    // que un fallo (incluso un Error de API ausente en el dispositivo) no
    // impida correr los demás ni tumbe el ciclo del manager.
    public int collectAll() {
        int inserted = 0;
        inserted += runStep(MODULE_SENSORS, new Step() {
            @Override public int run() { return collectSensors(); }
        });
        inserted += runStep(MODULE_BATTERY, new Step() {
            @Override public int run() { return collectBattery(); }
        });
        inserted += runStep(MODULE_NETWORK, new Step() {
            @Override public int run() { return collectNetwork(); }
        });
        inserted += runStep(MODULE_NOTIFICATIONS, new Step() {
            @Override public int run() { return collectNotificationsStatus(); }
        });
        inserted += runStep(MODULE_SYSTEM, new Step() {
            @Override public int run() { return collectSystem(); }
        });
        inserted += runStep(MODULE_APPS, new Step() {
            @Override public int run() { return collectApps(); }
        });
        inserted += runStep(MODULE_SETTINGS, new Step() {
            @Override public int run() { return collectSettings(); }
        });
        inserted += runStep(MODULE_FILES, new Step() {
            @Override public int run() { return collectFiles(); }
        });
        inserted += runStep(MODULE_APP_NETWORK, new Step() {
            @Override public int run() { return collectAppNetwork(); }
        });
        return inserted;
    }

    private interface Step {
        int run();
    }

    private int runStep(String module, Step step) {
        // Guarda de módulo: un módulo apagado no se recoge ni escribe
        // ni una fila (tampoco "sin_permiso" ni "error" de ese módulo).
        if (!DeviceRecorderService.isModuleEnabled(appContext, module)) return 0;
        try {
            return step.run();
        } catch (Throwable t) {
            return safeInsert(module, "error", "excepcion=" + t.getClass().getSimpleName());
        }
    }

    // ---- Sensores y ubicación (solo estado, nunca coordenadas) ----

    public int collectSensors() {
        try {
            SensorManager sensorManager =
                    (SensorManager) appContext.getSystemService(Context.SENSOR_SERVICE);
            if (sensorManager == null) {
                return safeInsert(MODULE_SENSORS, "sin_servicio",
                        "SensorManager no disponible");
            }
            List<Sensor> sensors = sensorManager.getSensorList(Sensor.TYPE_ALL);
            Map<String, Integer> byType = new HashMap<String, Integer>();
            for (Sensor sensor : sensors) {
                String name = sensorTypeName(sensor.getType());
                Integer count = byType.get(name);
                byType.put(name, count == null ? 1 : count + 1);
            }
            StringBuilder detail = new StringBuilder();
            detail.append("sensores=").append(sensors.size());
            List<String> types = new ArrayList<String>(byType.keySet());
            Collections.sort(types);
            for (String type : types) {
                detail.append(";").append(type).append("=").append(byType.get(type));
            }
            detail.append(";acelerometro=").append(bool(sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) != null));
            detail.append(";giroscopio=").append(bool(sensorManager.getDefaultSensor(Sensor.TYPE_GYROSCOPE) != null));
            detail.append(";magnetometro=").append(bool(sensorManager.getDefaultSensor(Sensor.TYPE_MAGNETIC_FIELD) != null));
            detail.append(";luz=").append(bool(sensorManager.getDefaultSensor(Sensor.TYPE_LIGHT) != null));
            detail.append(";proximidad=").append(bool(sensorManager.getDefaultSensor(Sensor.TYPE_PROXIMITY) != null));
            detail.append(";pasos=").append(bool(sensorManager.getDefaultSensor(Sensor.TYPE_STEP_COUNTER) != null));

            // Ubicación: solo qué proveedores están activados. Las
            // coordenadas no se leen ni se guardan nunca.
            try {
                LocationManager locationManager =
                        (LocationManager) appContext.getSystemService(Context.LOCATION_SERVICE);
                if (locationManager != null) {
                    List<String> providers = locationManager.getProviders(true);
                    detail.append(";proveedores_ubicacion=").append(providers.isEmpty() ? "ninguno" : join(providers, ","));
                    detail.append(";gps=").append(bool(locationManager.isProviderEnabled(LocationManager.GPS_PROVIDER)));
                    detail.append(";red=").append(bool(locationManager.isProviderEnabled(LocationManager.NETWORK_PROVIDER)));
                }
            } catch (Exception ignored) {
                detail.append(";ubicacion=no_disponible");
            }
            return safeInsert(MODULE_SENSORS, "snapshot", detail.toString());
        } catch (Exception e) {
            return safeInsert(MODULE_SENSORS, "error", "excepcion=" + e.getClass().getSimpleName());
        }
    }

    // ---- Batería ----

    public int collectBattery() {
        try {
            Intent battery = appContext.registerReceiver(null,
                    new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (battery == null) {
                return safeInsert(MODULE_BATTERY, "no_disponible",
                        "intent ACTION_BATTERY_CHANGED nulo");
            }
            int level = battery.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
            int scale = battery.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
            int pct = (level >= 0 && scale > 0) ? (level * 100 / scale) : -1;
            StringBuilder detail = new StringBuilder();
            detail.append("nivel_pct=").append(pct);
            detail.append(";estado=").append(batteryStatusText(battery.getIntExtra(BatteryManager.EXTRA_STATUS, -1)));
            detail.append(";salud=").append(batteryHealthText(battery.getIntExtra(BatteryManager.EXTRA_HEALTH, -1)));
            detail.append(";cargando_por=").append(batteryPluggedText(battery.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1)));
            detail.append(";temperatura_decimas_c=").append(battery.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1));
            detail.append(";voltaje_mv=").append(battery.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1));
            detail.append(";tecnologia=").append(battery.getStringExtra(BatteryManager.EXTRA_TECHNOLOGY));
            try {
                BatteryManager batteryManager =
                        (BatteryManager) appContext.getSystemService(Context.BATTERY_SERVICE);
                if (batteryManager != null) {
                    detail.append(";capacidad_pct=").append(
                            batteryManager.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY));
                    detail.append(";carga_uah=").append(
                            batteryManager.getIntProperty(BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER));
                    detail.append(";corriente_ua=").append(
                            batteryManager.getIntProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW));
                }
            } catch (Exception ignored) {
                // Propiedades opcionales; el intent ya trae lo esencial.
            }
            return safeInsert(MODULE_BATTERY, "snapshot", detail.toString());
        } catch (Exception e) {
            return safeInsert(MODULE_BATTERY, "error", "excepcion=" + e.getClass().getSimpleName());
        }
    }

    // ---- Red en el tiempo: WiFi / Bluetooth / señal ----

    public int collectNetwork() {
        try {
            StringBuilder detail = new StringBuilder();
            try {
                ConnectivityManager cm =
                        (ConnectivityManager) appContext.getSystemService(Context.CONNECTIVITY_SERVICE);
                if (cm != null) {
                    NetworkInfo active = cm.getActiveNetworkInfo();
                    detail.append("conectado=").append(bool(active != null && active.isConnected()));
                    if (active != null) {
                        detail.append(";tipo=").append(active.getTypeName());
                        detail.append(";subtipo=").append(active.getSubtypeName());
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                        Network network = cm.getActiveNetwork();
                        if (network != null) {
                            NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                            if (caps != null) {
                                detail.append(";transporte=");
                                boolean first = true;
                                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                                    detail.append("wifi");
                                    first = false;
                                }
                                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                                    if (!first) detail.append(",");
                                    detail.append("movil");
                                    first = false;
                                }
                                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                                    if (!first) detail.append(",");
                                    detail.append("ethernet");
                                    first = false;
                                }
                                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                                    if (!first) detail.append(",");
                                    detail.append("vpn");
                                }
                                detail.append(";medido=").append(bool(!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)));
                            }
                        }
                    }
                }
            } catch (Exception ignored) {
                detail.append("conectividad=no_disponible");
            }
            try {
                WifiManager wifi = (WifiManager) appContext.getApplicationContext()
                        .getSystemService(Context.WIFI_SERVICE);
                if (wifi != null) {
                    detail.append(";wifi_activado=").append(bool(wifi.isWifiEnabled()));
                    WifiInfo info = wifi.getConnectionInfo();
                    if (info != null && info.getNetworkId() >= 0) {
                        // SSID de la red propia actual: sirve para distinguir
                        // redes en el tiempo. Sin permiso de ubicación puede
                        // llegar como "<unknown ssid>".
                        detail.append(";ssid=").append(info.getSSID());
                        detail.append(";rssi_dbm=").append(info.getRssi());
                        detail.append(";velocidad_mbps=").append(info.getLinkSpeed());
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                            detail.append(";frecuencia_mhz=").append(info.getFrequency());
                        }
                    }
                }
            } catch (Exception ignored) {
                detail.append(";wifi=no_disponible");
            }
            try {
                BluetoothAdapter bt = BluetoothAdapter.getDefaultAdapter();
                if (bt == null) {
                    detail.append(";bluetooth=sin_adaptador");
                } else {
                    detail.append(";bluetooth=").append(bluetoothStateText(bt.getState()));
                    detail.append(";bluetooth_activado=").append(bool(bt.isEnabled()));
                    try {
                        detail.append(";dispositivos_vinculados=").append(bt.getBondedDevices().size());
                    } catch (Exception ignored) {
                        // En API 31+ leer vinculados exige BLUETOOTH_CONNECT.
                    }
                }
            } catch (Exception ignored) {
                detail.append(";bluetooth=no_disponible");
            }
            try {
                if (appContext.checkSelfPermission(Manifest.permission.READ_PHONE_STATE)
                        == PackageManager.PERMISSION_GRANTED) {
                    TelephonyManager tm =
                            (TelephonyManager) appContext.getSystemService(Context.TELEPHONY_SERVICE);
                    if (tm != null) {
                        detail.append(";operador=").append(tm.getNetworkOperatorName());
                        // getSignalStrength() es API 28; en API 23-27 no
                        // existe y lanzaría NoSuchMethodError.
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                            try {
                                SignalStrength strength = tm.getSignalStrength();
                                if (strength != null) {
                                    detail.append(";senial_nivel=").append(strength.getLevel());
                                }
                            } catch (Exception ignored) {
                                // Señal no disponible en este dispositivo/API.
                            }
                        } else {
                            detail.append(";senial=no_disponible_api_menor_28");
                        }
                    }
                } else {
                    detail.append(";senial=sin_permiso_READ_PHONE_STATE");
                }
            } catch (Exception ignored) {
                detail.append(";telefonia=no_disponible");
            }
            return safeInsert(MODULE_NETWORK, "snapshot", detail.toString());
        } catch (Exception e) {
            return safeInsert(MODULE_NETWORK, "error", "excepcion=" + e.getClass().getSimpleName());
        }
    }

    // ---- Notificaciones: solo si el listener está activo ----

    // No lee notificaciones: solo registra si el servicio oyente
    // (DeviceEventReceiver.DeviceNotificationListener) está habilitado por
    // el usuario. Los eventos de publicación/eliminación los escribe el
    // propio listener, sin título ni texto, solo paquete y categoría.
    public int collectNotificationsStatus() {
        try {
            boolean enabled = DeviceRegistryManager.isNotificationListenerEnabled(appContext);
            return safeInsert(MODULE_NOTIFICATIONS, "estado_listener",
                    "activo=" + bool(enabled)
                    + ";nota=" + (enabled ? "los eventos los registra el listener"
                            : "activalo en Ajustes > Notificaciones > Acceso a notificaciones"));
        } catch (Exception e) {
            return safeInsert(MODULE_NOTIFICATIONS, "error", "excepcion=" + e.getClass().getSimpleName());
        }
    }

    // ---- Sistema: CPU / memoria / temperatura / build ----

    public int collectSystem() {
        try {
            StringBuilder detail = new StringBuilder();
            detail.append("marca=").append(Build.MANUFACTURER);
            detail.append(";modelo=").append(Build.MODEL);
            detail.append(";dispositivo=").append(Build.DEVICE);
            detail.append(";android=").append(Build.VERSION.RELEASE);
            detail.append(";sdk=").append(Build.VERSION.SDK_INT);
            detail.append(";parche_seguridad=").append(Build.VERSION.SECURITY_PATCH);
            detail.append(";abi=").append(join(Build.SUPPORTED_ABIS, ","));
            detail.append(";tiempo_encendido_min=").append(
                    android.os.SystemClock.elapsedRealtime() / 60000);
            try {
                ActivityManager am =
                        (ActivityManager) appContext.getSystemService(Context.ACTIVITY_SERVICE);
                if (am != null) {
                    ActivityManager.MemoryInfo mi = new ActivityManager.MemoryInfo();
                    am.getMemoryInfo(mi);
                    detail.append(";mem_total_mb=").append(mi.totalMem / 1048576);
                    detail.append(";mem_disponible_mb=").append(mi.availMem / 1048576);
                    detail.append(";mem_baja=").append(bool(mi.lowMemory));
                }
            } catch (Exception ignored) {
                // Memoria opcional.
            }
            String cpu = readCpuUsagePct();
            if (cpu != null) detail.append(";cpu_uso_pct=").append(cpu);
            String meminfo = readMeminfo();
            if (meminfo != null) detail.append(";").append(meminfo);
            String thermal = readThermalZoneTemp();
            if (thermal != null) detail.append(";temperatura_thermal_c=").append(thermal);
            return safeInsert(MODULE_SYSTEM, "snapshot", detail.toString());
        } catch (Exception e) {
            return safeInsert(MODULE_SYSTEM, "error", "excepcion=" + e.getClass().getSimpleName());
        }
    }

    // ---- Apps instaladas y permisos (instantánea con diff) ----

    public int collectApps() {
        try {
            PackageManager pm = appContext.getPackageManager();
            List<PackageInfo> packages =
                    pm.getInstalledPackages(PackageManager.GET_PERMISSIONS);
            int userApps = 0;
            int systemApps = 0;
            int withDangerous = 0;
            Map<String, String> granted = new HashMap<String, String>();
            for (PackageInfo info : packages) {
                boolean isSystem = (info.applicationInfo != null)
                        && ((info.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0);
                if (isSystem) {
                    systemApps++;
                } else {
                    userApps++;
                }
                Set<String> grantedSet = new TreeSet<String>();
                if (info.requestedPermissions != null && info.requestedPermissionsFlags != null) {
                    for (int i = 0; i < info.requestedPermissions.length; i++) {
                        if (i < info.requestedPermissionsFlags.length
                                && (info.requestedPermissionsFlags[i]
                                        & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) {
                            grantedSet.add(shortPerm(info.requestedPermissions[i]));
                        }
                    }
                }
                // El store exige valores "unidos por coma y ordenados":
                // TreeSet ya los ordena.
                granted.put(info.packageName, join(grantedSet, ","));
                for (String perm : grantedSet) {
                    if (DANGEROUS_PERMS.contains(perm)) {
                        withDangerous++;
                        break;
                    }
                }
            }
            int inserted = safeInsert(MODULE_APPS, "snapshot",
                    "apps=" + packages.size()
                    + ";usuario=" + userApps
                    + ";sistema=" + systemApps
                    + ";con_permisos_peligrosos=" + withDangerous);
            // Diff contra la instantánea anterior; el store persiste la
            // nueva base en la misma transacción.
            List<String> changes = store.snapshotPermissions(granted);
            if (changes == null) changes = new ArrayList<String>();
            if (changes.size() > MAX_PERMISSION_CHANGE_ROWS) {
                inserted += safeInsert(MODULE_APPS, "permisos_base",
                        "apps=" + granted.size() + ";cambios=" + changes.size()
                        + ";nota=base inicial o cambio masivo, ver snapshotPermissions");
            } else {
                for (String change : changes) {
                    inserted += safeInsert(MODULE_APPS, "permiso_cambio", change);
                }
            }
            return inserted;
        } catch (Exception e) {
            return safeInsert(MODULE_APPS, "error", "excepcion=" + e.getClass().getSimpleName());
        }
    }

    // ---- Ajustes del sistema (solo valores de estado, no personales) ----

    public int collectSettings() {
        try {
            StringBuilder detail = new StringBuilder();
            detail.append("modo_avion=").append(globalInt(Settings.Global.AIRPLANE_MODE_ON));
            detail.append(";wifi=").append(globalInt(Settings.Global.WIFI_ON));
            detail.append(";bluetooth=").append(globalInt(Settings.Global.BLUETOOTH_ON));
            detail.append(";adb=").append(globalInt(Settings.Global.ADB_ENABLED));
            detail.append(";opciones_desarrollo=").append(globalInt(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED));
            detail.append(";roaming_datos=").append(globalInt(Settings.Global.DATA_ROAMING));
            detail.append(";hora_automatica=").append(globalInt(Settings.Global.AUTO_TIME));
            detail.append(";zona_automatica=").append(globalInt(Settings.Global.AUTO_TIME_ZONE));
            detail.append(";origenes_desconocidos=").append(secureInt(Settings.Secure.INSTALL_NON_MARKET_APPS));
            detail.append(";modo_ubicacion=").append(secureInt(Settings.Secure.LOCATION_MODE));
            detail.append(";brillo_auto=").append(systemInt(Settings.System.SCREEN_BRIGHTNESS_MODE));
            detail.append(";pantalla_apagado_ms=").append(systemInt(Settings.System.SCREEN_OFF_TIMEOUT));
            detail.append(";zona_horaria=").append(readSettingString(Settings.System.TIMEZONE));
            return safeInsert(MODULE_SETTINGS, "snapshot", detail.toString());
        } catch (Exception e) {
            return safeInsert(MODULE_SETTINGS, "error", "excepcion=" + e.getClass().getSimpleName());
        }
    }

    // ---- Archivos y MediaStore: solo contadores, nunca contenido ----

    public int collectFiles() {
        try {
            if (!hasMediaReadPermission()) {
                return safeInsert(MODULE_FILES, "sin_permiso",
                        "sin permiso de lectura de medios; los contadores serian parciales");
            }
            StringBuilder detail = new StringBuilder();
            detail.append("imagenes=").append(countMedia(MediaStore.Images.Media.EXTERNAL_CONTENT_URI));
            detail.append(";videos=").append(countMedia(MediaStore.Video.Media.EXTERNAL_CONTENT_URI));
            detail.append(";audios=").append(countMedia(MediaStore.Audio.Media.EXTERNAL_CONTENT_URI));
            try {
                StatFs internal = new StatFs(Environment.getDataDirectory().getPath());
                detail.append(";interno_total_mb=").append(internal.getTotalBytes() / 1048576);
                detail.append(";interno_libre_mb=").append(internal.getAvailableBytes() / 1048576);
                StatFs external = new StatFs(Environment.getExternalStorageDirectory().getPath());
                detail.append(";externo_total_mb=").append(external.getTotalBytes() / 1048576);
                detail.append(";externo_libre_mb=").append(external.getAvailableBytes() / 1048576);
                detail.append(";externo_estado=").append(Environment.getExternalStorageState());
            } catch (Exception ignored) {
                // Espacio opcional.
            }
            return safeInsert(MODULE_FILES, "snapshot", detail.toString());
        } catch (Exception e) {
            return safeInsert(MODULE_FILES, "error", "excepcion=" + e.getClass().getSimpleName());
        }
    }

    // ---- Red por app: deltas de TrafficStats por UID ----

    // Primera llamada: solo deja la línea base. Siguientes: una fila por
    // cada una de las TOP_APP_NETWORK apps con más tráfico nuevo desde la
    // última muestra. Sin root solo se resuelven los UID a paquete con
    // PackageManager; los UID compartidos se agrupan por UID.
    public int collectAppNetwork() {
        try {
            PackageManager pm = appContext.getPackageManager();
            List<PackageInfo> packages = pm.getInstalledPackages(0);
            Map<Integer, String> uidToPkg = new HashMap<Integer, String>();
            for (PackageInfo info : packages) {
                if (info.applicationInfo != null) {
                    int uid = info.applicationInfo.uid;
                    if (!uidToPkg.containsKey(uid)) {
                        uidToPkg.put(uid, info.packageName);
                    }
                }
            }
            long totalRx = TrafficStats.getTotalRxBytes();
            long totalTx = TrafficStats.getTotalTxBytes();
            List<String[]> deltas = new ArrayList<String[]>();
            int withTraffic = 0;
            for (Map.Entry<Integer, String> entry : uidToPkg.entrySet()) {
                int uid = entry.getKey();
                long rx = TrafficStats.getUidRxBytes(uid);
                long tx = TrafficStats.getUidTxBytes(uid);
                if (rx < 0 && tx < 0) continue;
                withTraffic++;
                long[] last = lastUidBytes.get(uid);
                lastUidBytes.put(uid, new long[]{Math.max(rx, 0), Math.max(tx, 0)});
                if (last == null) continue;
                long rxDelta = Math.max(rx, 0) - last[0];
                long txDelta = Math.max(tx, 0) - last[1];
                if (rxDelta > 0 || txDelta > 0) {
                    deltas.add(new String[]{entry.getValue(),
                            String.valueOf(rxDelta), String.valueOf(txDelta),
                            String.valueOf(rxDelta + txDelta)});
                }
            }
            if (!appNetworkBaselined) {
                appNetworkBaselined = true;
                return safeInsert(MODULE_APP_NETWORK, "base",
                        "apps_con_trafico=" + withTraffic
                        + ";rx_total_b=" + totalRx + ";tx_total_b=" + totalTx
                        + ";movil_rx_b=" + TrafficStats.getMobileRxBytes()
                        + ";movil_tx_b=" + TrafficStats.getMobileTxBytes());
            }
            if (deltas.isEmpty()) {
                return safeInsert(MODULE_APP_NETWORK, "sin_cambios",
                        "apps_con_trafico=" + withTraffic
                        + ";rx_total_b=" + totalRx + ";tx_total_b=" + totalTx);
            }
            Collections.sort(deltas, new java.util.Comparator<String[]>() {
                @Override
                public int compare(String[] a, String[] b) {
                    long totalA = Long.parseLong(a[3]);
                    long totalB = Long.parseLong(b[3]);
                    return totalB < totalA ? -1 : (totalB > totalA ? 1 : 0);
                }
            });
            int inserted = 0;
            int limit = Math.min(TOP_APP_NETWORK, deltas.size());
            for (int i = 0; i < limit; i++) {
                String[] row = deltas.get(i);
                inserted += safeInsert(MODULE_APP_NETWORK, "delta",
                        "pkg=" + row[0] + ";rx_b=+" + row[1] + ";tx_b=+" + row[2]);
            }
            if (deltas.size() > limit) {
                inserted += safeInsert(MODULE_APP_NETWORK, "resumen",
                        "apps_con_trafico_nuevo=" + deltas.size()
                        + ";top_mostradas=" + limit);
            }
            return inserted;
        } catch (Exception e) {
            return safeInsert(MODULE_APP_NETWORK, "error", "excepcion=" + e.getClass().getSimpleName());
        }
    }

    // ---- Utilidades internas ----

    // Inserta sin lanzar nunca; devuelve 1 si se insertó, 0 si no.
    // Guarda de módulo: también cubre las llamadas directas a un collect*
    // concreto (p. ej. refresco de una tarjeta desde la UI).
    private int safeInsert(String module, String type, String detail) {
        if (!DeviceRecorderService.isModuleEnabled(appContext, module)) return 0;
        try {
            if (detail != null && detail.length() > MAX_DETAIL_CHARS) {
                detail = detail.substring(0, MAX_DETAIL_CHARS);
            }
            store.insert(module, type, detail);
            return 1;
        } catch (Exception ignored) {
            return 0;
        }
    }

    private static String bool(boolean value) {
        return value ? "si" : "no";
    }

    private static String join(Iterable<String> items, String sep) {
        StringBuilder sb = new StringBuilder();
        boolean first = true;
        for (String item : items) {
            if (!first) sb.append(sep);
            sb.append(item);
            first = false;
        }
        return sb.toString();
    }

    private static String join(String[] items, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.length; i++) {
            if (i > 0) sb.append(sep);
            sb.append(items[i]);
        }
        return sb.toString();
    }

    // Nombre corto del permiso, sin "android.permission.".
    private static String shortPerm(String perm) {
        if (perm == null) return "";
        String prefix = "android.permission.";
        if (perm.startsWith(prefix)) return perm.substring(prefix.length());
        return perm;
    }

    private static String sensorTypeName(int type) {
        switch (type) {
            case Sensor.TYPE_ACCELEROMETER: return "acelerometro";
            case Sensor.TYPE_GYROSCOPE: return "giroscopio";
            case Sensor.TYPE_MAGNETIC_FIELD: return "magnetometro";
            case Sensor.TYPE_LIGHT: return "luz";
            case Sensor.TYPE_PROXIMITY: return "proximidad";
            case Sensor.TYPE_PRESSURE: return "presion";
            case Sensor.TYPE_GRAVITY: return "gravedad";
            case Sensor.TYPE_LINEAR_ACCELERATION: return "acel_lineal";
            case Sensor.TYPE_ROTATION_VECTOR: return "rotacion";
            case Sensor.TYPE_STEP_COUNTER: return "pasos";
            case Sensor.TYPE_STEP_DETECTOR: return "detector_pasos";
            case Sensor.TYPE_HEART_RATE: return "ritmo_cardiaco";
            case Sensor.TYPE_AMBIENT_TEMPERATURE: return "temp_ambiente";
            case Sensor.TYPE_RELATIVE_HUMIDITY: return "humedad";
            default: return "tipo_" + type;
        }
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

    private static String batteryHealthText(int health) {
        switch (health) {
            case BatteryManager.BATTERY_HEALTH_GOOD: return "buena";
            case BatteryManager.BATTERY_HEALTH_OVERHEAT: return "sobrecalentada";
            case BatteryManager.BATTERY_HEALTH_DEAD: return "agotada";
            case BatteryManager.BATTERY_HEALTH_OVER_VOLTAGE: return "sobrevoltaje";
            case BatteryManager.BATTERY_HEALTH_UNSPECIFIED_FAILURE: return "fallo";
            case BatteryManager.BATTERY_HEALTH_COLD: return "fria";
            case BatteryManager.BATTERY_HEALTH_UNKNOWN: return "desconocida";
            default: return String.valueOf(health);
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

    private static String bluetoothStateText(int state) {
        switch (state) {
            case BluetoothAdapter.STATE_OFF: return "apagado";
            case BluetoothAdapter.STATE_ON: return "encendido";
            case BluetoothAdapter.STATE_TURNING_ON: return "encendiendo";
            case BluetoothAdapter.STATE_TURNING_OFF: return "apagando";
            default: return String.valueOf(state);
        }
    }

    private int globalInt(String name) {
        try {
            return Settings.Global.getInt(appContext.getContentResolver(), name, -1);
        } catch (Exception e) {
            return -1;
        }
    }

    private int secureInt(String name) {
        try {
            return Settings.Secure.getInt(appContext.getContentResolver(), name, -1);
        } catch (Exception e) {
            return -1;
        }
    }

    private int systemInt(String name) {
        try {
            return Settings.System.getInt(appContext.getContentResolver(), name, -1);
        } catch (Exception e) {
            return -1;
        }
    }

    private String readSettingString(String name) {
        try {
            String value = Settings.System.getString(appContext.getContentResolver(), name);
            return value == null ? "-" : value;
        } catch (Exception e) {
            return "-";
        }
    }

    private boolean hasMediaReadPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return appContext.checkSelfPermission(Manifest.permission.READ_MEDIA_IMAGES)
                    == PackageManager.PERMISSION_GRANTED
                    || appContext.checkSelfPermission(Manifest.permission.READ_MEDIA_VIDEO)
                    == PackageManager.PERMISSION_GRANTED
                    || appContext.checkSelfPermission(Manifest.permission.READ_MEDIA_AUDIO)
                    == PackageManager.PERMISSION_GRANTED;
        }
        return appContext.checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE)
                == PackageManager.PERMISSION_GRANTED;
    }

    private int countMedia(android.net.Uri uri) {
        android.database.Cursor cursor = null;
        try {
            cursor = appContext.getContentResolver().query(uri,
                    new String[]{"_id"}, null, null, null);
            return cursor == null ? -1 : cursor.getCount();
        } catch (Exception e) {
            return -1;
        } finally {
            if (cursor != null) cursor.close();
        }
    }

    // Uso de CPU global desde /proc/stat: compara con la muestra anterior.
    // Primera llamada: guarda la base y devuelve null.
    private String readCpuUsagePct() {
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new FileReader("/proc/stat"));
            String line = reader.readLine();
            if (line == null || !line.startsWith("cpu ")) return null;
            String[] parts = line.trim().split("\\s+");
            // cpu user nice system idle iowait irq softirq steal ...
            long idle = Long.parseLong(parts[4]) + Long.parseLong(parts[5]);
            long total = 0;
            for (int i = 1; i < parts.length; i++) total += Long.parseLong(parts[i]);
            long[] now = new long[]{idle, total};
            if (lastCpuTimes == null) {
                lastCpuTimes = now;
                return null;
            }
            long idleDelta = now[0] - lastCpuTimes[0];
            long totalDelta = now[1] - lastCpuTimes[1];
            lastCpuTimes = now;
            if (totalDelta <= 0) return null;
            double pct = 100.0 * (1.0 - (double) idleDelta / (double) totalDelta);
            return String.format(Locale.US, "%.1f", pct);
        } catch (Exception ignored) {
            return null;
        } finally {
            try {
                if (reader != null) reader.close();
            } catch (Exception ignored) {
                // Cierre best-effort.
            }
        }
    }

    private String readMeminfo() {
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new FileReader("/proc/meminfo"));
            String line;
            String total = null;
            String available = null;
            while ((line = reader.readLine()) != null) {
                if (line.startsWith("MemTotal:")) total = line.split("\\s+")[1];
                if (line.startsWith("MemAvailable:")) available = line.split("\\s+")[1];
                if (total != null && available != null) break;
            }
            if (total == null) return null;
            return "mem_total_kb=" + total + ";mem_disponible_kb=" + available;
        } catch (Exception ignored) {
            return null;
        } finally {
            try {
                if (reader != null) reader.close();
            } catch (Exception ignored) {
                // Cierre best-effort.
            }
        }
    }

    // Temperatura de la primera zona térmica, en grados C con un decimal.
    // No existe en todos los dispositivos; null si no se puede leer.
    private String readThermalZoneTemp() {
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new FileReader("/sys/class/thermal/thermal_zone0/temp"));
            String line = reader.readLine();
            if (line == null) return null;
            long milli = Long.parseLong(line.trim());
            double celsius = milli > 1000 ? milli / 1000.0 : milli;
            return String.format(Locale.US, "%.1f", celsius);
        } catch (Exception ignored) {
            return null;
        } finally {
            try {
                if (reader != null) reader.close();
            } catch (Exception ignored) {
                // Cierre best-effort.
            }
        }
    }
}
