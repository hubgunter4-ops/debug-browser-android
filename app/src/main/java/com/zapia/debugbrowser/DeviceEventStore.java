package com.zapia.debugbrowser;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import org.json.JSONArray;
import org.json.JSONObject;

import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

// Almacén local del "Registro del dispositivo": línea de tiempo de eventos
// sin root, todo en el teléfono, sin subir nada. Solo guarda lo que le pasan;
// este archivo no accede a sensores, red ni contenido de otras apps.
public class DeviceEventStore extends SQLiteOpenHelper {

    private static final String DB_NAME = "device_events.db";
    private static final int DB_VERSION = 1;

    private static final String TABLE_EVENTS = "events";
    private static final String TABLE_PERM_SNAPSHOT = "perm_snapshot";

    private static final String GENESIS = "GENESIS";

    // Un evento de la línea de tiempo. prev_hash no se expone aquí;
    // solo se usa dentro de la cadena de auditoría (verifyChain / exportJson).
    public static class Event {
        public long id;
        public long ts;
        public String module;
        public String type;
        public String detail;
        public String hash;
    }

    public DeviceEventStore(Context context) {
        super(context, DB_NAME, null, DB_VERSION);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE " + TABLE_EVENTS + " ("
                + "_id INTEGER PRIMARY KEY AUTOINCREMENT, "
                + "ts INTEGER NOT NULL, "
                + "module TEXT NOT NULL, "
                + "type TEXT NOT NULL, "
                + "detail TEXT NOT NULL, "
                + "hash TEXT NOT NULL, "
                + "prev_hash TEXT NOT NULL)");
        db.execSQL("CREATE TABLE " + TABLE_PERM_SNAPSHOT + " ("
                + "pkg TEXT PRIMARY KEY, "
                + "granted TEXT NOT NULL)");
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        db.execSQL("DROP TABLE IF EXISTS " + TABLE_EVENTS);
        db.execSQL("DROP TABLE IF EXISTS " + TABLE_PERM_SNAPSHOT);
        onCreate(db);
    }

    // Inserta un evento y devuelve su _id. La lectura del último hash y la
    // inserción son atómicas (una transacción, método synchronized).
    public synchronized long insert(String module, String type, String detail) {
        if (module == null) module = "";
        if (type == null) type = "";
        if (detail == null) detail = "";
        long ts = System.currentTimeMillis();
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            String prevHash = lastHashLocked(db);
            String hash = sha256Hex(prevHash + "|" + ts + "|" + module + "|" + type + "|" + detail);
            ContentValues values = new ContentValues();
            values.put("ts", ts);
            values.put("module", module);
            values.put("type", type);
            values.put("detail", detail);
            values.put("hash", hash);
            values.put("prev_hash", prevHash);
            long id = db.insertOrThrow(TABLE_EVENTS, null, values);
            db.setTransactionSuccessful();
            return id;
        } finally {
            db.endTransaction();
        }
    }

    // Atajo para registrar acciones de auditoría en el módulo "auditoria".
    public synchronized void audit(String action, String result) {
        insert("auditoria", action, result);
    }

    // Eventos más recientes primero. module null = todos los módulos.
    public java.util.List<Event> recent(String module, int limit) {
        List<Event> out = new ArrayList<Event>();
        if (limit <= 0) return out;
        SQLiteDatabase db = getReadableDatabase();
        String selection = module == null ? null : "module = ?";
        String[] selectionArgs = module == null ? null : new String[]{module};
        Cursor cursor = db.query(TABLE_EVENTS,
                new String[]{"_id", "ts", "module", "type", "detail", "hash"},
                selection, selectionArgs, null, null, "_id DESC", String.valueOf(limit));
        try {
            while (cursor.moveToNext()) {
                Event event = new Event();
                event.id = cursor.getLong(0);
                event.ts = cursor.getLong(1);
                event.module = cursor.getString(2);
                event.type = cursor.getString(3);
                event.detail = cursor.getString(4);
                event.hash = cursor.getString(5);
                out.add(event);
            }
        } finally {
            cursor.close();
        }
        return out;
    }

    // Número de eventos; module null = total.
    public int count(String module) {
        SQLiteDatabase db = getReadableDatabase();
        String selection = module == null ? null : "module = ?";
        String[] selectionArgs = module == null ? null : new String[]{module};
        Cursor cursor = db.query(TABLE_EVENTS,
                new String[]{"COUNT(*)"}, selection, selectionArgs, null, null, null);
        try {
            if (cursor.moveToFirst()) return cursor.getInt(0);
            return 0;
        } finally {
            cursor.close();
        }
    }

    // Borra solo los eventos de un módulo; devuelve filas borradas.
    public synchronized int clearModule(String module) {
        if (module == null) return 0;
        return getWritableDatabase().delete(TABLE_EVENTS, "module = ?", new String[]{module});
    }

    // Borra todos los eventos (la instantánea de permisos no se toca:
    // es la línea base de comparación, no un evento).
    public synchronized int clearAll() {
        return getWritableDatabase().delete(TABLE_EVENTS, null, null);
    }

    // Exporta a CSV (RFC4180), en orden cronológico. module null = todos.
    public String exportCsv(String module) {
        StringBuilder sb = new StringBuilder();
        sb.append("ts_iso,module,type,detail,hash\n");
        SQLiteDatabase db = getReadableDatabase();
        String selection = module == null ? null : "module = ?";
        String[] selectionArgs = module == null ? null : new String[]{module};
        Cursor cursor = db.query(TABLE_EVENTS,
                new String[]{"ts", "module", "type", "detail", "hash"},
                selection, selectionArgs, null, null, "_id ASC");
        try {
            while (cursor.moveToNext()) {
                sb.append(csvField(formatTs(cursor.getLong(0)))).append(",");
                sb.append(csvField(cursor.getString(1))).append(",");
                sb.append(csvField(cursor.getString(2))).append(",");
                sb.append(csvField(cursor.getString(3))).append(",");
                sb.append(csvField(cursor.getString(4))).append("\n");
            }
        } finally {
            cursor.close();
        }
        return sb.toString();
    }

    // Exporta a JSON con indentación 2, en orden cronológico.
    // module null = todos.
    public String exportJson(String module) {
        try {
            JSONObject root = new JSONObject();
            root.put("app", "BrowserDebug");
            root.put("tool", "device-recorder");
            root.put("version", "1.1.0");
            root.put("exported", formatTs(System.currentTimeMillis()));
            JSONArray events = new JSONArray();
            SQLiteDatabase db = getReadableDatabase();
            String selection = module == null ? null : "module = ?";
            String[] selectionArgs = module == null ? null : new String[]{module};
            Cursor cursor = db.query(TABLE_EVENTS,
                    new String[]{"_id", "ts", "module", "type", "detail", "hash", "prev_hash"},
                    selection, selectionArgs, null, null, "_id ASC");
            try {
                while (cursor.moveToNext()) {
                    JSONObject item = new JSONObject();
                    item.put("id", cursor.getLong(0));
                    item.put("ts", cursor.getLong(1));
                    item.put("ts_iso", formatTs(cursor.getLong(1)));
                    item.put("module", cursor.getString(2));
                    item.put("type", cursor.getString(3));
                    item.put("detail", cursor.getString(4));
                    item.put("hash", cursor.getString(5));
                    item.put("prev_hash", cursor.getString(6));
                    events.put(item);
                }
            } finally {
                cursor.close();
            }
            root.put("events", events);
            return root.toString(2);
        } catch (Exception e) {
            return "{\"app\":\"BrowserDebug\"}";
        }
    }

    // Recomputa la cadena de hashes por _id ASC; false ante cualquier
    // desajuste (hash o prev_hash que no encaje con la fila anterior).
    public boolean verifyChain() {
        SQLiteDatabase db = getReadableDatabase();
        Cursor cursor = db.query(TABLE_EVENTS,
                new String[]{"ts", "module", "type", "detail", "hash", "prev_hash"},
                null, null, null, null, "_id ASC");
        try {
            String expectedPrev = GENESIS;
            while (cursor.moveToNext()) {
                long ts = cursor.getLong(0);
                String module = cursor.getString(1);
                String type = cursor.getString(2);
                String detail = cursor.getString(3);
                String hash = cursor.getString(4);
                String prevHash = cursor.getString(5);
                if (!expectedPrev.equals(prevHash)) return false;
                String expected = sha256Hex(expectedPrev + "|" + ts + "|" + module + "|" + type + "|" + detail);
                if (!expected.equals(hash)) return false;
                expectedPrev = hash;
            }
            return true;
        } finally {
            cursor.close();
        }
    }

    // Compara los permisos concedidos actuales con la instantánea guardada,
    // devuelve una descripción por app que cambió y persiste la nueva
    // instantánea en la misma transacción. current: paquete -> permisos
    // concedidos unidos por coma y ordenados. Sin cambios -> lista vacía.
    public synchronized java.util.List<String> snapshotPermissions(java.util.Map<String, String> current) {
        List<String> changes = new ArrayList<String>();
        if (current == null) current = new java.util.HashMap<String, String>();
        SQLiteDatabase db = getWritableDatabase();
        db.beginTransaction();
        try {
            // Instantánea anterior.
            Map<String, String> old = new java.util.HashMap<String, String>();
            Cursor cursor = db.query(TABLE_PERM_SNAPSHOT,
                    new String[]{"pkg", "granted"}, null, null, null, null, null);
            try {
                while (cursor.moveToNext()) {
                    old.put(cursor.getString(0), cursor.getString(1));
                }
            } finally {
                cursor.close();
            }

            // Diferencias, en orden alfabético de paquete para un resultado estable.
            Set<String> pkgs = new TreeSet<String>();
            pkgs.addAll(old.keySet());
            pkgs.addAll(current.keySet());
            for (String pkg : pkgs) {
                String oldGranted = old.get(pkg);
                String newGranted = current.get(pkg);
                if (oldGranted == null) {
                    changes.add(pkg + ": app nueva");
                } else if (newGranted == null) {
                    changes.add(pkg + ": app eliminada");
                } else {
                    Set<String> oldPerms = parsePerms(oldGranted);
                    Set<String> newPerms = parsePerms(newGranted);
                    StringBuilder diff = new StringBuilder();
                    for (String perm : newPerms) {
                        if (!oldPerms.contains(perm)) diff.append(" +").append(perm);
                    }
                    for (String perm : oldPerms) {
                        if (!newPerms.contains(perm)) diff.append(" -").append(perm);
                    }
                    if (diff.length() > 0) changes.add(pkg + ":" + diff.toString());
                }
            }

            // Persiste la nueva instantánea (reemplazo completo).
            db.delete(TABLE_PERM_SNAPSHOT, null, null);
            for (Map.Entry<String, String> entry : current.entrySet()) {
                ContentValues values = new ContentValues();
                values.put("pkg", entry.getKey());
                values.put("granted", entry.getValue() == null ? "" : entry.getValue());
                db.insertOrThrow(TABLE_PERM_SNAPSHOT, null, values);
            }
            db.setTransactionSuccessful();
        } finally {
            db.endTransaction();
        }
        return changes;
    }

    // Hash de la última fila por _id; "GENESIS" si la tabla está vacía.
    // Debe llamarse dentro de la transacción de insert().
    private String lastHashLocked(SQLiteDatabase db) {
        Cursor cursor = db.query(TABLE_EVENTS,
                new String[]{"hash"}, null, null, null, null, "_id DESC", "1");
        try {
            if (cursor.moveToFirst()) return cursor.getString(0);
            return GENESIS;
        } finally {
            cursor.close();
        }
    }

    // SHA-256 en hexadecimal minúsculas, entrada en UTF-8.
    private static String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(input.getBytes("UTF-8"));
            StringBuilder hex = new StringBuilder(bytes.length * 2);
            for (byte b : bytes) {
                hex.append(Character.forDigit((b >> 4) & 0xF, 16));
                hex.append(Character.forDigit(b & 0xF, 16));
            }
            return hex.toString();
        } catch (Exception e) {
            // SHA-256 y UTF-8 existen en todo Android; inalcanzable en la práctica.
            throw new RuntimeException(e);
        }
    }

    // "yyyy-MM-dd HH:mm:ss" en la zona horaria local del dispositivo.
    private static String formatTs(long ts) {
        return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date(ts));
    }

    // Campo CSV según RFC4180: se cita si contiene coma, salto de línea
    // o comilla, y las comillas dobles se duplican.
    private static String csvField(String value) {
        if (value == null) value = "";
        boolean quote = value.contains(",") || value.contains("\n")
                || value.contains("\r") || value.contains("\"");
        if (!quote) return value;
        return "\"" + value.replace("\"", "\"\"") + "\"";
    }

    // Lista de permisos concedidos unidos por coma, en orden y sin duplicados.
    private static Set<String> parsePerms(String granted) {
        Set<String> perms = new LinkedHashSet<String>();
        if (granted == null) return perms;
        for (String perm : granted.split(",")) {
            perm = perm.trim();
            if (!perm.isEmpty()) perms.add(perm);
        }
        return perms;
    }
}
