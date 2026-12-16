package br.com.esseappsiteeseguro.app.model;

import br.com.esseappsiteeseguro.app.util.ThreatBulletinSecurityValidator;

/**
 * Modelo de dados do Boletim Informativo de Segurança com suporte a agendamento,
 * sanitização de texto longo, validação estrita de URLs https:// e referências de mídia seguras (vídeos YouTube).
 */
public class ThreatBulletin {
    private String id;
    private boolean active = true;
    private String startsAt;
    private String title;
    private String summary;
    private String content;
    private String buttonTitle;
    private String actionUrl;
    private String imageUrl;
    private String videoUrl;
    private String youtubeVideoId;
    private String youtubeThumbnailUrl;
    private String videoThumbnailUrl;
    private String notificationTitle;
    private String notificationText;
    private boolean useBulletinTextForNotification = false;

    public ThreatBulletin() {
        this.title = "Boletim Informativo";
        this.buttonTitle = "Saiba mais";
    }

    public ThreatBulletin(String id, boolean active, String startsAt, String title, String summary,
                          String content, String buttonTitle, String actionUrl,
                          String imageUrl, String videoUrl, String videoThumbnailUrl) {
        this.id = id;
        this.active = active;
        this.startsAt = startsAt;
        setTitle(title);
        setSummary(summary);
        setContent(content);
        setButtonTitle(buttonTitle);
        setActionUrl(actionUrl);
        setImageUrl(imageUrl);
        setVideoUrl(videoUrl);
        setVideoThumbnailUrl(videoThumbnailUrl);
    }

    public ThreatBulletin(String id, boolean active, String startsAt, String title, String summary,
                          String content, String buttonTitle, String actionUrl,
                          String imageUrl, String videoUrl, String youtubeVideoId, String youtubeThumbnailUrl) {
        this.id = id;
        this.active = active;
        this.startsAt = startsAt;
        setTitle(title);
        setSummary(summary);
        setContent(content);
        setButtonTitle(buttonTitle);
        setActionUrl(actionUrl);
        setImageUrl(imageUrl);
        setVideoUrl(videoUrl);
        setYouTubeVideoId(youtubeVideoId);
        setYouTubeThumbnailUrl(youtubeThumbnailUrl);
    }

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public boolean isActive() {
        return active;
    }

    public void setActive(boolean active) {
        this.active = active;
    }

    public String getStartsAt() {
        return startsAt;
    }

    public void setStartsAt(String startsAt) {
        this.startsAt = startsAt;
    }

    public String getTitle() {
        if (title == null || title.trim().isEmpty()) {
            return "Boletim Informativo";
        }
        return ThreatBulletinSecurityValidator.sanitize(title);
    }

    public String getFormattedDisplayTitle() {
        String t = getTitle();
        if (t == null || t.trim().isEmpty() || "Boletim Informativo".equalsIgnoreCase(t.trim())) {
            return "Boletim Informativo";
        }
        String lower = t.toLowerCase(java.util.Locale.US);
        if (lower.startsWith("boletim informativo")) {
            return t;
        }
        return "Boletim Informativo — " + t;
    }

    public void setTitle(String title) {
        if (title == null || title.trim().isEmpty()) {
            this.title = "Boletim Informativo";
        } else {
            this.title = ThreatBulletinSecurityValidator.sanitize(title);
        }
    }

    public String getSummary() {
        return summary != null ? ThreatBulletinSecurityValidator.sanitize(summary) : "";
    }

    public void setSummary(String summary) {
        this.summary = summary != null ? ThreatBulletinSecurityValidator.sanitize(summary) : "";
    }

    public String getContent() {
        return content != null ? ThreatBulletinSecurityValidator.sanitize(content) : "";
    }

    public void setContent(String content) {
        this.content = content != null ? ThreatBulletinSecurityValidator.sanitize(content) : "";
    }

    public String getButtonTitle() {
        if (buttonTitle == null || buttonTitle.trim().isEmpty()) {
            return "Saiba mais";
        }
        return ThreatBulletinSecurityValidator.sanitize(buttonTitle);
    }

    public void setButtonTitle(String buttonTitle) {
        if (buttonTitle == null || buttonTitle.trim().isEmpty()) {
            this.buttonTitle = "Saiba mais";
        } else {
            this.buttonTitle = ThreatBulletinSecurityValidator.sanitize(buttonTitle);
        }
    }

    public String getActionUrl() {
        return actionUrl;
    }

    public void setActionUrl(String actionUrl) {
        if (ThreatBulletinSecurityValidator.isValidHttpsUrl(actionUrl)) {
            this.actionUrl = actionUrl.trim();
        } else {
            this.actionUrl = null;
        }
    }

    public String getImageUrl() {
        return imageUrl;
    }

    public void setImageUrl(String imageUrl) {
        if (ThreatBulletinSecurityValidator.isValidHttpsUrl(imageUrl)) {
            this.imageUrl = imageUrl.trim();
        } else {
            this.imageUrl = null;
        }
    }

    public String getYouTubeVideoId() {
        if (youtubeVideoId != null && !youtubeVideoId.trim().isEmpty()) {
            return youtubeVideoId.trim();
        }
        if (videoUrl != null) {
            return ThreatBulletinSecurityValidator.extractYouTubeVideoId(videoUrl);
        }
        return null;
    }

    public void setYouTubeVideoId(String youtubeVideoId) {
        if (youtubeVideoId != null && !youtubeVideoId.trim().isEmpty()) {
            this.youtubeVideoId = youtubeVideoId.trim();
            if (this.videoUrl == null) {
                this.videoUrl = "https://www.youtube.com/watch?v=" + this.youtubeVideoId;
            }
        } else {
            this.youtubeVideoId = null;
        }
    }

    public String getVideoUrl() {
        if (videoUrl != null && ThreatBulletinSecurityValidator.isValidHttpsUrl(videoUrl) &&
                ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform(videoUrl)) {
            return videoUrl.trim();
        }
        String ytid = getYouTubeVideoId();
        if (ytid != null && !ytid.isEmpty()) {
            return "https://www.youtube.com/watch?v=" + ytid;
        }
        return null;
    }

    public void setVideoUrl(String videoUrl) {
        if (videoUrl != null && ThreatBulletinSecurityValidator.isValidHttpsUrl(videoUrl) &&
                ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform(videoUrl)) {
            this.videoUrl = videoUrl.trim();
            if (this.youtubeVideoId == null) {
                this.youtubeVideoId = ThreatBulletinSecurityValidator.extractYouTubeVideoId(this.videoUrl);
            }
        } else {
            this.videoUrl = null;
        }
    }

    public String getYouTubeThumbnailUrl() {
        if (youtubeThumbnailUrl != null && ThreatBulletinSecurityValidator.isValidHttpsUrl(youtubeThumbnailUrl)) {
            return youtubeThumbnailUrl.trim();
        }
        if (videoThumbnailUrl != null && ThreatBulletinSecurityValidator.isValidHttpsUrl(videoThumbnailUrl)) {
            return videoThumbnailUrl.trim();
        }
        String ytid = getYouTubeVideoId();
        if (ytid != null && !ytid.isEmpty()) {
            return "https://img.youtube.com/vi/" + ytid + "/hqdefault.jpg";
        }
        if (videoUrl != null && ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform(videoUrl)) {
            return ThreatBulletinSecurityValidator.getYouTubeThumbnailUrl(videoUrl);
        }
        return null;
    }

    public void setYouTubeThumbnailUrl(String youtubeThumbnailUrl) {
        if (youtubeThumbnailUrl != null && ThreatBulletinSecurityValidator.isValidHttpsUrl(youtubeThumbnailUrl)) {
            this.youtubeThumbnailUrl = youtubeThumbnailUrl.trim();
            this.videoThumbnailUrl = this.youtubeThumbnailUrl;
        } else {
            this.youtubeThumbnailUrl = null;
        }
    }

    public String getVideoThumbnailUrl() {
        return getYouTubeThumbnailUrl();
    }

    public void setVideoThumbnailUrl(String videoThumbnailUrl) {
        setYouTubeThumbnailUrl(videoThumbnailUrl);
    }

    /**
     * Verifica se o boletim está ativo e com agendamento/vigência válida no horário atual.
     */
    public boolean isValidAndActive(long currentTimeMillis) {
        if (!active) return false;
        return ThreatBulletinSecurityValidator.isScheduleValid(startsAt, currentTimeMillis);
    }

    public String getNotificationTitle() {
        return notificationTitle != null ? ThreatBulletinSecurityValidator.sanitize(notificationTitle) : null;
    }

    public void setNotificationTitle(String notificationTitle) {
        if (notificationTitle != null && !notificationTitle.trim().isEmpty()) {
            this.notificationTitle = ThreatBulletinSecurityValidator.sanitize(notificationTitle);
        } else {
            this.notificationTitle = null;
        }
    }

    public String getNotificationText() {
        return notificationText != null ? ThreatBulletinSecurityValidator.sanitize(notificationText) : null;
    }

    public void setNotificationText(String notificationText) {
        if (notificationText != null && !notificationText.trim().isEmpty()) {
            this.notificationText = ThreatBulletinSecurityValidator.sanitize(notificationText);
        } else {
            this.notificationText = null;
        }
    }

    public boolean isUseBulletinTextForNotification() {
        return useBulletinTextForNotification;
    }

    public void setUseBulletinTextForNotification(boolean useBulletinTextForNotification) {
        this.useBulletinTextForNotification = useBulletinTextForNotification;
    }

    /**
     * Resolve o título formatado e sanitizado a ser exibido na gaveta de notificações do Android.
     */
    public String getResolvedNotificationTitle() {
        String nt = getNotificationTitle();
        if (nt != null && !nt.trim().isEmpty()) {
            return nt;
        }
        return getFormattedDisplayTitle();
    }

    /**
     * Resolve o texto sanitizado da notificação. Se preferShortMode for verdadeiro (e não houver
     * texto específico de notificação nem flag de usar o texto do boletim), retorna chamada curta e objetiva.
     */
    public String getResolvedNotificationText(boolean preferShortMode) {
        String nt = getNotificationText();
        if (nt != null && !nt.trim().isEmpty()) {
            return nt;
        }
        if (useBulletinTextForNotification || !preferShortMode) {
            String s = getSummary();
            if (s != null && !s.trim().isEmpty()) {
                return s;
            }
            String c = getContent();
            if (c != null && !c.trim().isEmpty()) {
                return c;
            }
        }
        return "Confira o boletim informativo da semana";
    }

    /**
     * Gera um hash SHA-256 determinístico baseado em todos os campos relevantes de conteúdo do boletim.
     * Permite detectar qualquer alteração de título, resumo, texto, vídeos ou links, mesmo se o ID for idêntico.
     */
    public String getContentSignature() {
        StringBuilder sb = new StringBuilder();
        sb.append(id != null ? id.trim() : "no_id").append("|");
        sb.append(getTitle()).append("|");
        sb.append(getSummary()).append("|");
        sb.append(getContent()).append("|");
        sb.append(getVideoUrl() != null ? getVideoUrl().trim() : "").append("|");
        sb.append(getYouTubeVideoId() != null ? getYouTubeVideoId().trim() : "").append("|");
        sb.append(getActionUrl() != null ? getActionUrl().trim() : "").append("|");
        sb.append(getImageUrl() != null ? getImageUrl().trim() : "").append("|");
        sb.append(getNotificationTitle() != null ? getNotificationTitle().trim() : "").append("|");
        sb.append(getNotificationText() != null ? getNotificationText().trim() : "");
        return computeSha256(sb.toString());
    }

    private static String computeSha256(String input) {
        if (input == null) return "";
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(input.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder hexString = new StringBuilder();
            for (byte b : hash) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) hexString.append('0');
                hexString.append(hex);
            }
            return hexString.toString();
        } catch (Exception e) {
            return String.valueOf(input.hashCode());
        }
    }

    /**
     * Converte o objeto para JSON formatado sem dependências de stubs do Android em testes unitários.
     */
    public String toJsonString() {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"id\":\"").append(id != null ? id : "").append("\",");
        sb.append("\"active\":").append(active).append(",");
        if (startsAt != null) {
            sb.append("\"startsAt\":\"").append(startsAt).append("\",");
        }
        sb.append("\"title\":\"").append(getTitle().replace("\"", "\\\"")).append("\",");
        sb.append("\"summary\":\"").append(getSummary().replace("\"", "\\\"")).append("\",");
        sb.append("\"content\":\"").append(getContent().replace("\"", "\\\"")).append("\",");
        sb.append("\"buttonTitle\":\"").append(getButtonTitle().replace("\"", "\\\"")).append("\"");
        if (actionUrl != null) {
            sb.append(",\"actionUrl\":\"").append(actionUrl).append("\"");
        }
        if (imageUrl != null) {
            sb.append(",\"imageUrl\":\"").append(imageUrl).append("\"");
        }
        if (getVideoUrl() != null) {
            sb.append(",\"videoUrl\":\"").append(getVideoUrl()).append("\"");
            sb.append(",\"video_url\":\"").append(getVideoUrl()).append("\"");
        }
        if (getYouTubeVideoId() != null) {
            sb.append(",\"youtubeVideoId\":\"").append(getYouTubeVideoId()).append("\"");
            sb.append(",\"youtube_video_id\":\"").append(getYouTubeVideoId()).append("\"");
        }
        if (getYouTubeThumbnailUrl() != null) {
            sb.append(",\"youtubeThumbnailUrl\":\"").append(getYouTubeThumbnailUrl()).append("\"");
            sb.append(",\"youtube_thumbnail_url\":\"").append(getYouTubeThumbnailUrl()).append("\"");
        }
        if (notificationTitle != null) {
            sb.append(",\"notificationTitle\":\"").append(notificationTitle.replace("\"", "\\\"")).append("\"");
        }
        if (notificationText != null) {
            sb.append(",\"notificationText\":\"").append(notificationText.replace("\"", "\\\"")).append("\"");
        }
        if (useBulletinTextForNotification) {
            sb.append(",\"useBulletinTextForNotification\":true");
        }
        sb.append("}");
        return sb.toString();
    }

    /**
     * Instancia um ThreatBulletin a partir de uma string JSON com suporte completo a aliases de campos.
     */
    public static ThreatBulletin parseFromJson(String jsonStr) {
        if (jsonStr == null || jsonStr.trim().isEmpty()) return null;
        try {
            String targetJson = jsonStr.trim();
            int bulletinIdx = targetJson.indexOf("\"bulletin\"");
            if (bulletinIdx != -1) {
                int openBrace = targetJson.indexOf("{", bulletinIdx);
                if (openBrace != -1) {
                    int closeBrace = findMatchingCloseBrace(targetJson, openBrace);
                    if (closeBrace != -1) {
                        targetJson = targetJson.substring(openBrace, closeBrace + 1);
                    }
                }
            } else {
                int noticeIdx = targetJson.indexOf("\"notice\"");
                if (noticeIdx != -1) {
                    int openBrace = targetJson.indexOf("{", noticeIdx);
                    if (openBrace != -1) {
                        int closeBrace = findMatchingCloseBrace(targetJson, openBrace);
                        if (closeBrace != -1) {
                            targetJson = targetJson.substring(openBrace, closeBrace + 1);
                        }
                    }
                }
            }

            String id = extractJsonProp(targetJson, "id", "bulletin_id", "notice_id", "alert_id");
            String title = extractJsonProp(targetJson, "title", "headline", "heading", "bulletin_title", "subject", "header");
            String summary = extractJsonProp(targetJson, "summary", "description", "short_description", "subtitle", "sub_title", "message");
            String content = extractJsonProp(targetJson, "content", "body", "text", "details", "long_description", "full_text", "message", "description");

            if ((id == null || id.trim().isEmpty())) {
                if ((title != null && !title.trim().isEmpty()) ||
                    (summary != null && !summary.trim().isEmpty()) ||
                    (content != null && !content.trim().isEmpty())) {
                    id = "remote_bulletin_latest";
                } else {
                    return null;
                }
            }

            ThreatBulletin b = new ThreatBulletin();
            b.setId(id);
            b.setActive(!isJsonPropFalse(targetJson, "active"));
            b.setStartsAt(extractJsonProp(targetJson, "startsAt", "starts_at"));
            b.setTitle(title);
            b.setSummary(summary);
            b.setContent(content);
            b.setButtonTitle(extractJsonProp(targetJson, "buttonTitle", "button_title", "button_text", "action_title", "btn_title", "link_title", "button"));
            b.setActionUrl(extractJsonProp(targetJson, "actionUrl", "action_url", "link", "url", "button_url", "target_url"));
            b.setImageUrl(extractJsonProp(targetJson, "imageUrl", "image_url", "image", "banner_url", "photo_url"));

            // Ler video_url, youtube_video_id e youtube_thumbnail_url com fallback automático e aliases
            String videoUrl = extractJsonProp(targetJson, "video_url", "videoUrl", "video_link", "youtube_url", "youtubeUrl", "video");
            String ytid = extractJsonProp(targetJson, "youtube_video_id", "youtubeVideoId", "video_id", "videoId", "youtube_id");
            String thumbUrl = extractJsonProp(targetJson, "youtube_thumbnail_url", "youtubeThumbnailUrl", "video_thumbnail_url", "videoThumbnailUrl", "thumbnail_url", "thumbnailUrl", "thumb_url");

            if (videoUrl != null) b.setVideoUrl(videoUrl);
            if (ytid != null) b.setYouTubeVideoId(ytid);
            if (thumbUrl != null) b.setYouTubeThumbnailUrl(thumbUrl);

            b.setNotificationTitle(extractJsonProp(targetJson, "notificationTitle", "notification_title", "notif_title"));
            b.setNotificationText(extractJsonProp(targetJson, "notificationText", "notification_text", "notif_text", "notif_message"));
            b.setUseBulletinTextForNotification(
                    isJsonPropTrue(targetJson, "useBulletinTextForNotification", "use_bulletin_text_for_notification", "useBulletinText", "use_bulletin_text")
            );
            return b;
        } catch (Exception e) {
            return null;
        }
    }

    private static int findMatchingCloseBrace(String str, int openBraceIdx) {
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        for (int i = openBraceIdx; i < str.length(); i++) {
            char c = str.charAt(i);
            if (escaped) {
                escaped = false;
                continue;
            }
            if (c == '\\' && inString) {
                escaped = true;
                continue;
            }
            if (c == '"') {
                inString = !inString;
                continue;
            }
            if (!inString) {
                if (c == '{') depth++;
                else if (c == '}') {
                    depth--;
                    if (depth == 0) return i;
                }
            }
        }
        return -1;
    }

    private static String extractJsonProp(String jsonStr, String... keys) {
        if (jsonStr == null || keys == null) return null;
        for (String key : keys) {
            if (key == null) continue;
            java.util.regex.Pattern pattern = java.util.regex.Pattern.compile(
                    "\"" + java.util.regex.Pattern.quote(key) + "\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\[\\s\\S])*?)\"",
                    java.util.regex.Pattern.DOTALL
            );
            java.util.regex.Matcher matcher = pattern.matcher(jsonStr);
            if (matcher.find()) {
                String val = matcher.group(1);
                if (val != null) {
                    val = unescapeJsonString(val).trim();
                    if (!val.isEmpty()) {
                        return val;
                    }
                }
            }
        }
        return null;
    }

    private static String unescapeJsonString(String input) {
        if (input == null || !input.contains("\\")) return input;
        StringBuilder sb = new StringBuilder(input.length());
        boolean escaped = false;
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (escaped) {
                switch (c) {
                    case '"': sb.append('"'); break;
                    case '\\': sb.append('\\'); break;
                    case '/': sb.append('/'); break;
                    case 'b': sb.append('\b'); break;
                    case 'f': sb.append('\f'); break;
                    case 'n': sb.append('\n'); break;
                    case 'r': sb.append('\r'); break;
                    case 't': sb.append('\t'); break;
                    case 'u':
                        if (i + 4 < input.length()) {
                            try {
                                int code = Integer.parseInt(input.substring(i + 1, i + 5), 16);
                                sb.append((char) code);
                                i += 4;
                            } catch (NumberFormatException e) {
                                sb.append("\\u");
                            }
                        } else {
                            sb.append("\\u");
                        }
                        break;
                    default:
                        sb.append(c);
                        break;
                }
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static boolean isJsonPropTrue(String jsonStr, String... keys) {
        if (jsonStr == null || keys == null) return false;
        for (String key : keys) {
            if (key == null) continue;
            java.util.regex.Pattern pattern = java.util.regex.Pattern.compile("\"" + java.util.regex.Pattern.quote(key) + "\"\\s*:\\s*true", java.util.regex.Pattern.CASE_INSENSITIVE);
            if (pattern.matcher(jsonStr).find()) return true;
        }
        return false;
    }

    private static boolean isJsonPropFalse(String jsonStr, String key) {
        if (jsonStr == null || key == null) return false;
        java.util.regex.Pattern pattern = java.util.regex.Pattern.compile("\"" + java.util.regex.Pattern.quote(key) + "\"\\s*:\\s*false", java.util.regex.Pattern.CASE_INSENSITIVE);
        return pattern.matcher(jsonStr).find();
    }
}
