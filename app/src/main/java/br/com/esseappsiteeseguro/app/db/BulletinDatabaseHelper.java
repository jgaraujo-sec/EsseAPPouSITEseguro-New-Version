package br.com.esseappsiteeseguro.app.db;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import java.util.ArrayList;
import java.util.List;

import br.com.esseappsiteeseguro.app.model.ThreatBulletin;

/**
 * Helper de Banco de Dados SQLite local para persistência e gestão dos Boletins Informativos de Segurança.
 */
public class BulletinDatabaseHelper extends SQLiteOpenHelper {

    private static final String DATABASE_NAME = "bulletins.db";
    private static final int DATABASE_VERSION = 3;

    public static final String TABLE_BULLETINS = "threat_bulletins";
    public static final String COLUMN_ID = "id";
    public static final String COLUMN_ACTIVE = "active";
    public static final String COLUMN_STARTS_AT = "starts_at";
    public static final String COLUMN_TITLE = "title";
    public static final String COLUMN_SUMMARY = "summary";
    public static final String COLUMN_CONTENT = "content";
    public static final String COLUMN_BUTTON_TITLE = "button_title";
    public static final String COLUMN_ACTION_URL = "action_url";
    public static final String COLUMN_IMAGE_URL = "image_url";
    public static final String COLUMN_VIDEO_URL = "video_url";
    public static final String COLUMN_YOUTUBE_VIDEO_ID = "youtube_video_id";
    public static final String COLUMN_VIDEO_THUMBNAIL_URL = "video_thumbnail_url";
    public static final String COLUMN_NOTIFICATION_TITLE = "notification_title";
    public static final String COLUMN_NOTIFICATION_TEXT = "notification_text";
    public static final String COLUMN_USE_BULLETIN_TEXT = "use_bulletin_text";

    public BulletinDatabaseHelper(Context context) {
        super(context, DATABASE_NAME, null, DATABASE_VERSION);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        String createTable = "CREATE TABLE " + TABLE_BULLETINS + " (" +
                COLUMN_ID + " TEXT PRIMARY KEY, " +
                COLUMN_ACTIVE + " INTEGER NOT NULL DEFAULT 1, " +
                COLUMN_STARTS_AT + " TEXT, " +
                COLUMN_TITLE + " TEXT, " +
                COLUMN_SUMMARY + " TEXT, " +
                COLUMN_CONTENT + " TEXT, " +
                COLUMN_BUTTON_TITLE + " TEXT, " +
                COLUMN_ACTION_URL + " TEXT, " +
                COLUMN_IMAGE_URL + " TEXT, " +
                COLUMN_VIDEO_URL + " TEXT, " +
                COLUMN_YOUTUBE_VIDEO_ID + " TEXT, " +
                COLUMN_VIDEO_THUMBNAIL_URL + " TEXT, " +
                COLUMN_NOTIFICATION_TITLE + " TEXT, " +
                COLUMN_NOTIFICATION_TEXT + " TEXT, " +
                COLUMN_USE_BULLETIN_TEXT + " INTEGER NOT NULL DEFAULT 0" +
                ")";
        db.execSQL(createTable);
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        if (oldVersion < 3) {
            try {
                db.execSQL("ALTER TABLE " + TABLE_BULLETINS + " ADD COLUMN " + COLUMN_YOUTUBE_VIDEO_ID + " TEXT;");
            } catch (Exception ignored) {
                db.execSQL("DROP TABLE IF EXISTS " + TABLE_BULLETINS);
                onCreate(db);
            }
        } else {
            db.execSQL("DROP TABLE IF EXISTS " + TABLE_BULLETINS);
            onCreate(db);
        }
    }

    /**
     * Insere ou atualiza um boletim informativo no banco SQLite local.
     */
    public long insertOrUpdate(ThreatBulletin bulletin) {
        if (bulletin == null || bulletin.getId() == null || bulletin.getId().trim().isEmpty()) {
            return -1;
        }
        SQLiteDatabase db = getWritableDatabase();
        ContentValues cv = new ContentValues();
        cv.put(COLUMN_ID, bulletin.getId());
        cv.put(COLUMN_ACTIVE, bulletin.isActive() ? 1 : 0);
        cv.put(COLUMN_STARTS_AT, bulletin.getStartsAt());
        cv.put(COLUMN_TITLE, bulletin.getTitle());
        cv.put(COLUMN_SUMMARY, bulletin.getSummary());
        cv.put(COLUMN_CONTENT, bulletin.getContent());
        cv.put(COLUMN_BUTTON_TITLE, bulletin.getButtonTitle());
        cv.put(COLUMN_ACTION_URL, bulletin.getActionUrl());
        cv.put(COLUMN_IMAGE_URL, bulletin.getImageUrl());
        cv.put(COLUMN_VIDEO_URL, bulletin.getVideoUrl());
        cv.put(COLUMN_YOUTUBE_VIDEO_ID, bulletin.getYouTubeVideoId());
        cv.put(COLUMN_VIDEO_THUMBNAIL_URL, bulletin.getYouTubeThumbnailUrl());
        cv.put(COLUMN_NOTIFICATION_TITLE, bulletin.getNotificationTitle());
        cv.put(COLUMN_NOTIFICATION_TEXT, bulletin.getNotificationText());
        cv.put(COLUMN_USE_BULLETIN_TEXT, bulletin.isUseBulletinTextForNotification() ? 1 : 0);

        return db.insertWithOnConflict(TABLE_BULLETINS, null, cv, SQLiteDatabase.CONFLICT_REPLACE);
    }

    /**
     * Salva um boletim remoto atualizado vindo do Worker, removendo fallbacks padrão antigos
     * para garantir a substituição e atualização imediata do cache local.
     */
    public long saveRemoteBulletin(ThreatBulletin remoteBulletin) {
        if (remoteBulletin == null || remoteBulletin.getId() == null || remoteBulletin.getId().trim().isEmpty()) {
            return -1;
        }
        try {
            SQLiteDatabase db = getWritableDatabase();
            db.delete(TABLE_BULLETINS, COLUMN_ID + " LIKE 'bulletin_default_%'", null);
        } catch (Exception ignored) {
        }
        return insertOrUpdate(remoteBulletin);
    }

    /**
     * Retorna todos os boletins armazenados no banco local ordenados do mais recente para o mais antigo (rowid DESC).
     */
    public List<ThreatBulletin> getAllBulletins() {
        List<ThreatBulletin> list = new ArrayList<>();
        SQLiteDatabase db = getReadableDatabase();
        try (Cursor cursor = db.query(TABLE_BULLETINS, null, null, null, null, null, "rowid DESC")) {
            if (cursor != null && cursor.moveToFirst()) {
                do {
                    list.add(cursorToBulletin(cursor));
                } while (cursor.moveToNext());
            }
        } catch (Exception ignored) {
        }
        return list;
    }

    /**
     * Retorna o boletim ativo e com agendamento vigente mais recentemente inserido/atualizado no banco.
     */
    public ThreatBulletin getActiveValidBulletin(long currentTimeMillis) {
        List<ThreatBulletin> all = getAllBulletins();
        for (ThreatBulletin b : all) {
            if (b.isValidAndActive(currentTimeMillis)) {
                return b;
            }
        }
        return null;
    }

    /**
     * Limpa todos os boletins cadastrados no banco.
     */
    public void clearAll() {
        try {
            SQLiteDatabase db = getWritableDatabase();
            db.delete(TABLE_BULLETINS, null, null);
        } catch (Exception ignored) {
        }
    }

    private ThreatBulletin cursorToBulletin(Cursor c) {
        ThreatBulletin b = new ThreatBulletin();
        b.setId(c.getString(c.getColumnIndexOrThrow(COLUMN_ID)));
        b.setActive(c.getInt(c.getColumnIndexOrThrow(COLUMN_ACTIVE)) == 1);
        b.setStartsAt(c.getString(c.getColumnIndexOrThrow(COLUMN_STARTS_AT)));
        b.setTitle(c.getString(c.getColumnIndexOrThrow(COLUMN_TITLE)));
        b.setSummary(c.getString(c.getColumnIndexOrThrow(COLUMN_SUMMARY)));
        b.setContent(c.getString(c.getColumnIndexOrThrow(COLUMN_CONTENT)));
        b.setButtonTitle(c.getString(c.getColumnIndexOrThrow(COLUMN_BUTTON_TITLE)));
        b.setActionUrl(c.getString(c.getColumnIndexOrThrow(COLUMN_ACTION_URL)));
        b.setImageUrl(c.getString(c.getColumnIndexOrThrow(COLUMN_IMAGE_URL)));
        b.setVideoUrl(c.getString(c.getColumnIndexOrThrow(COLUMN_VIDEO_URL)));

        int ytIdIdx = c.getColumnIndex(COLUMN_YOUTUBE_VIDEO_ID);
        if (ytIdIdx != -1) {
            b.setYouTubeVideoId(c.getString(ytIdIdx));
        }

        b.setYouTubeThumbnailUrl(c.getString(c.getColumnIndexOrThrow(COLUMN_VIDEO_THUMBNAIL_URL)));
        b.setNotificationTitle(c.getString(c.getColumnIndexOrThrow(COLUMN_NOTIFICATION_TITLE)));
        b.setNotificationText(c.getString(c.getColumnIndexOrThrow(COLUMN_NOTIFICATION_TEXT)));
        b.setUseBulletinTextForNotification(c.getInt(c.getColumnIndexOrThrow(COLUMN_USE_BULLETIN_TEXT)) == 1);
        return b;
    }
}
