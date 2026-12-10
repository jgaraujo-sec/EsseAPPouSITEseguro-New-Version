package br.com.esseappsiteeseguro.app.util;

import java.net.URI;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;
import java.util.regex.Pattern;

import br.com.esseappsiteeseguro.app.MainActivity;

/**
 * Validador estrito de segurança, privacidade, mídias e agendamento de vigência para o Boletim Informativo e Avisos.
 */
public class ThreatBulletinSecurityValidator {

    private static final Pattern HTTPS_URL_PATTERN = Pattern.compile(
            "^https://[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}(?::\\d+)?(?:/[^\\s]*)?$",
            Pattern.CASE_INSENSITIVE
    );

    /**
     * Sanitiza texto utilizando a função unificada sanitizePlaintext().
     */
    public static String sanitize(String input) {
        return MainActivity.sanitizePlaintext(input);
    }

    /**
     * Valida estritamente se a URL é https:// válida com host de domínio explícito.
     * Rejeita http://, caminhos relativos, URLs sem host, esquemas inseguros, etc.
     */
    public static boolean isValidHttpsUrl(String url) {
        if (url == null || url.trim().isEmpty()) return false;
        String trimmed = url.trim();
        if (!trimmed.toLowerCase(Locale.US).startsWith("https://")) {
            return false;
        }
        if (!HTTPS_URL_PATTERN.matcher(trimmed).matches()) {
            return false;
        }
        try {
            URI uri = new URI(trimmed);
            String host = uri.getHost();
            if (host == null || host.trim().isEmpty()) {
                return false;
            }
            // Exige ao menos um ponto no host para garantir domínio válido com TLD (ex: site.com)
            return host.contains(".");
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Verifica se a plataforma de vídeo é explicitamente autorizada (ex: YouTube).
     */
    public static boolean isAuthorizedVideoPlatform(String url) {
        if (!isValidHttpsUrl(url)) return false;
        try {
            URI uri = new URI(url.trim());
            String host = uri.getHost();
            if (host == null) return false;
            String lowerHost = host.toLowerCase(Locale.US);

            return lowerHost.equals("youtube.com") ||
                   lowerHost.endsWith(".youtube.com") ||
                   lowerHost.equals("youtu.be") ||
                   lowerHost.endsWith(".youtu.be") ||
                   lowerHost.equals("youtube-nocookie.com") ||
                   lowerHost.endsWith(".youtube-nocookie.com");
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Extrai o ID do vídeo do YouTube se for um ID válido ou uma URL válida e autorizada.
     */
    public static String extractYouTubeVideoId(String input) {
        if (input == null || input.trim().isEmpty()) return null;
        String trimmed = input.trim();

        // Se a entrada já for um ID puro do YouTube (11 caracteres alfanuméricos com _ ou -)
        if (trimmed.matches("^[a-zA-Z0-9_-]{11}$")) {
            return trimmed;
        }

        if (!isAuthorizedVideoPlatform(trimmed)) return null;

        try {
            java.util.regex.Pattern pattern = java.util.regex.Pattern.compile("(?:v=|youtu\\.be/|/(?:embed|shorts|v)/)([a-zA-Z0-9_-]{11})");
            java.util.regex.Matcher matcher = pattern.matcher(trimmed);
            if (matcher.find()) {
                return matcher.group(1);
            }

            if (trimmed.contains("youtu.be/")) {
                int idx = trimmed.indexOf("youtu.be/");
                String sub = trimmed.substring(idx + 9);
                int qIdx = sub.indexOf('?');
                if (qIdx != -1) sub = sub.substring(0, qIdx);
                int ampIdx = sub.indexOf('&');
                if (ampIdx != -1) sub = sub.substring(0, ampIdx);
                int slashIdx = sub.indexOf('/');
                if (slashIdx != -1) sub = sub.substring(0, slashIdx);
                return sub.trim().isEmpty() ? null : sub.trim();
            } else if (trimmed.contains("v=")) {
                int idx = trimmed.indexOf("v=");
                String sub = trimmed.substring(idx + 2);
                int qIdx = sub.indexOf('?');
                if (qIdx != -1) sub = sub.substring(0, qIdx);
                int ampIdx = sub.indexOf('&');
                if (ampIdx != -1) sub = sub.substring(0, ampIdx);
                return sub.trim().isEmpty() ? null : sub.trim();
            } else if (trimmed.contains("/embed/")) {
                int idx = trimmed.indexOf("/embed/");
                String sub = trimmed.substring(idx + 7);
                int qIdx = sub.indexOf('?');
                if (qIdx != -1) sub = sub.substring(0, qIdx);
                int ampIdx = sub.indexOf('&');
                if (ampIdx != -1) sub = sub.substring(0, ampIdx);
                return sub.trim().isEmpty() ? null : sub.trim();
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    /**
     * Retorna a URL da miniatura padrão do YouTube se a URL do vídeo for válida e autorizada.
     */
    public static String getYouTubeThumbnailUrl(String videoUrl) {
        String videoId = extractYouTubeVideoId(videoUrl);
        if (videoId != null && !videoId.isEmpty()) {
            String thumbUrl = "https://img.youtube.com/vi/" + videoId + "/hqdefault.jpg";
            if (isValidHttpsUrl(thumbUrl)) {
                return thumbUrl;
            }
        }
        return null;
    }

    /**
     * Valida o agendamento de vigência por startsAt (bloqueia exibição se startsAt estiver no futuro).
     */
    public static boolean isScheduleValid(String startsAt, long currentTimeMillis) {
        if (startsAt == null || startsAt.trim().isEmpty()) {
            return true; // Sem data de agendamento = disponível imediatamente
        }
        String trimmed = startsAt.trim();

        // Tenta interpretar como timestamp numérico em milissegundos
        try {
            long timeMs = Long.parseLong(trimmed);
            return currentTimeMillis >= timeMs;
        } catch (NumberFormatException ignored) {
        }

        // Tenta interpretar formatos comuns de data ISO-8601
        String[] formats = new String[] {
                "yyyy-MM-dd'T'HH:mm:ss'Z'",
                "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'",
                "yyyy-MM-dd'T'HH:mm:ssXXX",
                "yyyy-MM-dd'T'HH:mm:ss",
                "yyyy-MM-dd HH:mm:ss",
                "yyyy-MM-dd"
        };

        for (String format : formats) {
            try {
                SimpleDateFormat sdf = new SimpleDateFormat(format, Locale.US);
                sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
                Date date = sdf.parse(trimmed);
                if (date != null) {
                    return currentTimeMillis >= date.getTime();
                }
            } catch (Exception ignored) {
            }
        }

        // Se o formato de data for irreconhecível ou inválido, por precaução bloqueia
        return false;
    }
}
