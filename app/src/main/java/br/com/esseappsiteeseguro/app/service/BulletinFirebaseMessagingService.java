package br.com.esseappsiteeseguro.app.service;

import androidx.annotation.NonNull;

import com.google.firebase.messaging.FirebaseMessagingService;
import com.google.firebase.messaging.RemoteMessage;

import java.util.Map;

import br.com.esseappsiteeseguro.app.model.ThreatBulletin;
import br.com.esseappsiteeseguro.app.util.BulletinSyncManager;

/**
 * Serviço do Firebase Cloud Messaging para recepção de notificações de boletins de segurança em tempo real,
 * inclusive com o aplicativo fechado.
 */
public class BulletinFirebaseMessagingService extends FirebaseMessagingService {

    @Override
    public void onMessageReceived(@NonNull RemoteMessage remoteMessage) {
        super.onMessageReceived(remoteMessage);
        boolean handledDirectly = false;

        try {
            Map<String, String> data = remoteMessage.getData();
            if (data != null && !data.isEmpty()) {
                ThreatBulletin bulletin = buildBulletinFromData(data);
                if (bulletin != null && bulletin.getId() != null && !bulletin.getId().trim().isEmpty()) {
                    // Processa, salva no banco e exibe a notificação na barra usando o contexto do serviço (this)
                    handledDirectly = BulletinSyncManager.processRemoteBulletin(this, bulletin);
                }
            }
        } catch (Exception ignored) {
            handledDirectly = false;
        }

        if (!handledDirectly) {
            try {
                BulletinSyncManager.performSync(getApplicationContext());
            } catch (Exception ignored) {
            }
        }
    }

    /**
     * Constrói uma instância válida de ThreatBulletin a partir do payload de dados (remoteMessage.getData()).
     * Suporta aliases comuns (id/bulletin_id, title, summary, content, starts_at, image_url, video_url, etc.).
     */
    public static ThreatBulletin buildBulletinFromData(Map<String, String> data) {
        if (data == null || data.isEmpty()) return null;

        String id = getValue(data, "id", "bulletin_id", "notice_id", "alert_id");
        String title = getValue(data, "title", "headline", "bulletin_title", "subject", "header");
        String summary = getValue(data, "summary", "description", "short_description", "subtitle", "sub_title");
        String content = getValue(data, "content", "body", "text", "details", "message");

        if (id == null || id.trim().isEmpty()) {
            return null;
        }
        if ((title == null || title.trim().isEmpty()) &&
            (summary == null || summary.trim().isEmpty()) &&
            (content == null || content.trim().isEmpty())) {
            return null;
        }

        ThreatBulletin bulletin = new ThreatBulletin();
        bulletin.setId(id.trim());

        if (title != null) bulletin.setTitle(title);
        if (summary != null) bulletin.setSummary(summary);
        if (content != null) bulletin.setContent(content);

        String startsAt = getValue(data, "starts_at", "startsAt");
        if (startsAt != null) bulletin.setStartsAt(startsAt);

        String imageUrl = getValue(data, "image_url", "imageUrl", "image", "banner_url", "photo_url");
        if (imageUrl != null) bulletin.setImageUrl(imageUrl);

        String videoUrl = getValue(data, "video_url", "videoUrl", "video_link", "youtube_url", "youtubeUrl");
        if (videoUrl != null) bulletin.setVideoUrl(videoUrl);

        String ytid = getValue(data, "youtube_video_id", "youtubeVideoId", "video_id", "videoId", "youtube_id");
        if (ytid != null) bulletin.setYouTubeVideoId(ytid);

        String thumbUrl = getValue(data, "youtube_thumbnail_url", "youtubeThumbnailUrl", "video_thumbnail_url", "videoThumbnailUrl", "thumbnail_url", "thumbnailUrl");
        if (thumbUrl != null) bulletin.setYouTubeThumbnailUrl(thumbUrl);

        String actionUrl = getValue(data, "action_url", "actionUrl", "link", "url", "button_url", "target_url");
        if (actionUrl != null) bulletin.setActionUrl(actionUrl);

        String buttonTitle = getValue(data, "button_title", "buttonTitle", "button_text", "action_title", "btn_title");
        if (buttonTitle != null) bulletin.setButtonTitle(buttonTitle);

        String notifTitle = getValue(data, "notification_title", "notificationTitle", "notif_title");
        if (notifTitle != null) bulletin.setNotificationTitle(notifTitle);

        String notifText = getValue(data, "notification_text", "notificationText", "notif_text", "notif_message");
        if (notifText != null) bulletin.setNotificationText(notifText);

        return bulletin;
    }

    private static String getValue(Map<String, String> data, String... keys) {
        if (data == null || keys == null) return null;
        for (String key : keys) {
            String val = data.get(key);
            if (val != null && !val.trim().isEmpty()) {
                return val.trim();
            }
        }
        return null;
    }

    @Override
    public void onNewToken(@NonNull String token) {
        super.onNewToken(token);
        try {
            BulletinSyncManager.subscribeToFirebaseTopic();
            BulletinSyncManager.performSync(getApplicationContext());
        } catch (Exception ignored) {
        }
    }
}
