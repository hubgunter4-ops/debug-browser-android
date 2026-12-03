package com.zapia.debugbrowser;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

// Receptor de arranque del "Registro del dispositivo" (v1.1.0).
//
// Qué hace: al arrancar el sistema registra el evento en la línea de
// tiempo (módulo "broadcasts", solo si ese módulo está activado) y, si el
// apagar (pref maestro "device_rec_on" en SharedPreferences
// "browserdebug"), reanuda el servicio en primer plano.
//
// Qué NO hace: nada más. No lee sensores, ni red, ni archivos, ni
// notificaciones. Cualquier fallo queda en try/catch para no tumbar el
// arranque del sistema.
//
// En el manifiesto se declara como:
//   <receiver android:name=".DeviceBootReceiver" android:exported="true">
//     <intent-filter>
//       <action android:name="android.intent.action.BOOT_COMPLETED" />
//     </intent-filter>
//   </receiver>
public class DeviceBootReceiver extends BroadcastReceiver {

    private static final String PREFS = "browserdebug";
    private static final String PREF_MASTER = "device_rec_on";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) return;
        if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) return;
        Context appContext = context.getApplicationContext();
        // Guarda de módulo: con "broadcasts" apagado, el arranque no
        // escribe ni una fila (el resto —reanudar el servicio— no cambia).
        if (DeviceRecorderService.isModuleEnabled(appContext, "broadcasts")) {
            try {
                new DeviceEventStore(appContext)
                        .insert("broadcasts", "arranque", "Arranque del sistema");
            } catch (Exception ignored) {
                // Sin almacén no hay nada que registrar.
            }
        }
        try {
            boolean on = appContext
                    .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                    .getBoolean(PREF_MASTER, false);
            if (on) DeviceRecorderService.startRecording(appContext);
        } catch (Exception ignored) {
            // Si el servicio no puede reanudarse, no pasa nada más.
        }
    }
}
