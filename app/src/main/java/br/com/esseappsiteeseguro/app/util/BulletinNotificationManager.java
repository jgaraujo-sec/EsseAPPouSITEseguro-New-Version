package br.com.esseappsiteeseguro.app.util;

import android.Manifest;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;

import androidx.core.app.NotificationCompat;
import androidx.core.app.NotificationManagerCompat;
import androidx.core.content.ContextCompat;

import java.util.Locale;

import br.com.esseappsiteeseguro.app.MainActivity;
import br.com.esseappsiteeseguro.app.R;
import br.com.esseappsiteeseguro.app.model.ThreatBulletin;

/**
 * Gerenciador de notificações na barra do Android para o Boletim Informativo e Avisos de Segurança.
 * Apresentação limpa, sóbria, organizada e bem formatada, alinhada ao tema do app.
 * Suporta configuração de canais no Android 8+ (API 26+), verificação da permissão POST_NOTIFICATIONS (API 33+),
 * agendamento/vigência, controle de duplicidade por ID e hash SHA-256 persistido localmente, flexibilidade de textos e
 * redirecionamento via PendingIntent (FLAG_IMMUTABLE) para a MainActivity.
 */
public class BulletinNotificationManager {

    public static final String CHANNEL_ID = "bulletin_notification_channel";
    public static final String CHANNEL_NAME = "Boletins Informativos de Segurança";
    public static final String CHANNEL_DESCRIPTION = "Notificações de alertas e boletins de segurança do aplicativo";

    private static final String PREFS_NAME = "app_prefs";
    private static final String PREF_PREFIX_BULLETIN_NOTIFIED = "bulletin_notified_";
    private static final String PREF_PREFIX_NOTICE_NOTIFIED = "notice_notified_";
    private static final String PREF_PREFIX_BULLETIN_NOTIFIED_SIG = "bulletin_notified_sig_";
    private static final String PREF_PREFIX_BULLETIN_LAST_HASH = "bulletin_last_hash_";

    public static void saveLastHash(Context context, String id, String hash) {
        if (context == null || id == null || id.trim().isEmpty() || hash == null) return;
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        prefs.edit().putString(PREF_PREFIX_BULLETIN_LAST_HASH + id.trim(), hash).apply();
    }

    public static String getLastHash(Context context, String id) {
        if (context == null || id == null || id.trim().isEmpty()) return "";
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        return prefs.getString(PREF_PREFIX_BULLETIN_LAST_HASH + id.trim(), "");
    }

    /**
     * Configura o canal de notificação para Android 8.0 (API 26) ou superior.
     * Define importância padrão/alta para boletins de segurança, habilita vibração e emblema no ícone.
     */
    public static void createNotificationChannel(Context context) {
        if (context == null) return;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    CHANNEL_NAME,
                    NotificationManager.IMPORTANCE_HIGH
            );
            channel.setDescription(CHANNEL_DESCRIPTION);
            channel.enableVibration(true);
            channel.setShowBadge(true);

            NotificationManager manager = context.getSystemService(NotificationManager.class);
            if (manager != null) {
                manager.createNotificationChannel(channel);
            }
        }
    }

    /**
     * Verifica se as notificações do aplicativo estão ativas nas configurações gerais do sistema Android.
     */
    public static boolean areNotificationsEnabled(Context context) {
        if (context == null) return false;
        return NotificationManagerCompat.from(context).areNotificationsEnabled();
    }

    /**
     * Verifica se a permissão de runtime POST_NOTIFICATIONS (Android 13+ / API 33+) foi concedida pelo usuário.
     * Em versões anteriores ao Android 13, retorna true por padrão se o aplicativo estiver habilitado a notificar.
     */
    public static boolean isNotificationPermissionGranted(Context context) {
        if (context == null) return false;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED;
        }
        return true;
    }

    /**
     * Verifica se o aplicativo possui autorização completa para exibir notificações na barra do sistema,
     * combinando o estado do canal no sistema e a permissão POST_NOTIFICATIONS (API 33+).
     */
    public static boolean hasNotificationPermission(Context context) {
        if (context == null) return false;
        return areNotificationsEnabled(context) && isNotificationPermissionGranted(context);
    }

    /**
     * Verifica se uma notificação para determinado ID já foi exibida previamente.
     */
    public static boolean isAlreadyNotified(Context context, String id) {
        if (context == null || id == null || id.trim().isEmpty()) return false;
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        return prefs.getBoolean(PREF_PREFIX_BULLETIN_NOTIFIED + id, false) ||
               prefs.getBoolean(PREF_PREFIX_NOTICE_NOTIFIED + id, false);
    }

    /**
     * Verifica se determinado hash de assinatura de conteúdo de boletim já foi notificado.
     */
    public static boolean isBulletinSignatureNotified(Context context, String signature) {
        if (context == null || signature == null || signature.trim().isEmpty()) return false;
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        return prefs.getBoolean(PREF_PREFIX_BULLETIN_NOTIFIED_SIG + signature, false);
    }

    /**
     * Marca o ID do boletim ou aviso como notificado localmente em SharedPreferences.
     */
    public static void markAsNotified(Context context, String id) {
        if (context == null || id == null || id.trim().isEmpty()) return;
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        prefs.edit().putBoolean(PREF_PREFIX_BULLETIN_NOTIFIED + id, true).apply();
    }

    /**
     * Marca a assinatura exata de conteúdo do boletim como notificada localmente.
     */
    public static void markBulletinSignatureNotified(Context context, String signature) {
        if (context == null || signature == null || signature.trim().isEmpty()) return;
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        prefs.edit().putBoolean(PREF_PREFIX_BULLETIN_NOTIFIED_SIG + signature, true).apply();
    }

    /**
     * Limpa o estado de notificação gravado para que uma atualização real de conteúdo possa notificar novamente.
     * Suporta a remoção da assinatura antiga e da assinatura atual do boletim.
     */
    public static void clearNotifiedStateForBulletin(Context context, String id, String oldSignature, String currentSignature) {
        if (context == null || id == null) return;
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        SharedPreferences.Editor editor = prefs.edit();
        editor.remove(PREF_PREFIX_BULLETIN_NOTIFIED + id);
        if (oldSignature != null && !oldSignature.trim().isEmpty()) {
            editor.remove(PREF_PREFIX_BULLETIN_NOTIFIED_SIG + oldSignature);
        }
        if (currentSignature != null && !currentSignature.trim().isEmpty()) {
            editor.remove(PREF_PREFIX_BULLETIN_NOTIFIED_SIG + currentSignature);
        }
        editor.apply();
    }

    public static void clearNotifiedStateForBulletin(Context context, String id, String oldSignature) {
        clearNotifiedStateForBulletin(context, id, oldSignature, null);
    }

    /**
     * Formata o título da notificação para garantir sobriedade, clareza e legibilidade,
     * eliminando emojis excessivos e pontuação exagerada.
     */
    public static String formatNotificationTitle(String rawTitle) {
        if (rawTitle == null || rawTitle.trim().isEmpty()) {
            return "Boletim Informativo de Segurança";
        }
        String cleaned = rawTitle.trim();
        // Remove símbolos gráficos, emojis e variadores de estilounicode (\uFE00-\uFE0F)
        cleaned = cleaned.replaceAll("[\\p{So}\\p{Cn}\\uFE00-\\uFE0F\\u200B-\\u200D]", "");
        // Substitui repetição de pontuação (ex: !!! ou ???) por sinal único
        cleaned = cleaned.replaceAll("!{2,}", "!").replaceAll("\\?{2,}", "?");
        cleaned = cleaned.replaceAll("\\s+", " ").trim();

        if (cleaned.isEmpty()) {
            return "Boletim Informativo de Segurança";
        }

        return cleaned;
    }

    /**
     * Formata o corpo da notificação para exibição limpa e estruturada via BigTextStyle.
     */
    public static String formatNotificationBody(String rawText) {
        if (rawText == null || rawText.trim().isEmpty()) {
            return "Confira os últimos alertas e orientações de segurança no aplicativo.";
        }
        String cleaned = rawText.trim();
        // Remove símbolos gráficos, emojis e variadores de estilo unicode (\uFE00-\uFE0F)
        cleaned = cleaned.replaceAll("[\\p{So}\\p{Cn}\\uFE00-\\uFE0F\\u200B-\\u200D]", "");
        cleaned = cleaned.replaceAll("!{2,}", "!").replaceAll("\\?{2,}", "?");
        cleaned = cleaned.replaceAll("\n{2,}", "\n");
        cleaned = cleaned.replaceAll("\\s+", " ").trim();

        if (cleaned.isEmpty()) {
            return "Confira os últimos alertas e orientações de segurança no aplicativo.";
        }

        return cleaned;
    }

    /**
     * Dispara notificação na barra do Android para o Boletim Informativo se ativo, vigente,
     * com nova assinatura de conteúdo (evitando duplicatas se inalterado) e com permissão POST_NOTIFICATIONS concedida.
     */
    public static boolean postBulletinNotification(Context context, ThreatBulletin bulletin, boolean preferShortMode) {
        if (context == null || bulletin == null) return false;

        long now = System.currentTimeMillis();
        if (!bulletin.isValidAndActive(now)) {
            return false;
        }

        String id = bulletin.getId();
        if (id == null || id.trim().isEmpty()) return false;

        String signature = bulletin.getContentSignature();
        saveLastHash(context, id, signature);

        if (isBulletinSignatureNotified(context, signature)) {
            return false;
        }

        if (!hasNotificationPermission(context)) {
            return false;
        }

        createNotificationChannel(context);

        String rawTitle = bulletin.getResolvedNotificationTitle();
        String rawText = bulletin.getResolvedNotificationText(preferShortMode);

        String title = formatNotificationTitle(rawTitle);
        String text = formatNotificationBody(rawText);

        Intent intent = new Intent(context, MainActivity.class);
        intent.setAction(Intent.ACTION_VIEW);
        intent.putExtra(MainActivity.EXTRA_OPEN_BULLETIN, true);
        intent.putExtra(MainActivity.EXTRA_BULLETIN_ID, id);
        intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);

        int pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            pendingFlags |= PendingIntent.FLAG_IMMUTABLE;
        }

        int notificationId = Math.abs(signature.hashCode());
        PendingIntent pendingIntent = PendingIntent.getActivity(
                context,
                notificationId,
                intent,
                pendingFlags
        );

        NotificationCompat.Builder builder = new NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.mipmap.ic_launcher)
                .setColor(ContextCompat.getColor(context, R.color.brand_primary))
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(new NotificationCompat.BigTextStyle().bigText(text))
                .setContentIntent(pendingIntent)
                .setAutoCancel(true)
                .setPriority(NotificationCompat.PRIORITY_HIGH);

        try {
            NotificationManagerCompat.from(context).notify(notificationId, builder.build());
            markAsNotified(context, id);
            markBulletinSignatureNotified(context, signature);
            return true;
        } catch (SecurityException ignored) {
            return false;
        } catch (Exception ignored) {
            return false;
        }
    }

    /**
     * Dispara notificação na barra do Android para o aviso de segurança (NoticeInfo).
     */
    public static boolean postNoticeNotification(Context context, MainActivity.NoticeInfo notice) {
        if (context == null || notice == null) return false;
        if (!notice.active) return false;

        long now = System.currentTimeMillis();
        if (!ThreatBulletinSecurityValidator.isScheduleValid(notice.startsAt, now)) {
            return false;
        }

        String id = notice.id;
        if (id == null || id.trim().isEmpty()) return false;

        if (isAlreadyNotified(context, id)) {
            return false;
        }

        if (!hasNotificationPermission(context)) {
            return false;
        }

        createNotificationChannel(context);

        String title = formatNotificationTitle("Aviso de Segurança");
        String text = formatNotificationBody(notice.message);

        Intent intent = new Intent(context, MainActivity.class);
        intent.setAction(Intent.ACTION_VIEW);
        intent.putExtra(MainActivity.EXTRA_OPEN_BULLETIN, true);
        intent.putExtra(MainActivity.EXTRA_NOTICE_ID, id);
        intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);

        int pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            pendingFlags |= PendingIntent.FLAG_IMMUTABLE;
        }

        int notificationId = Math.abs(id.hashCode());
        PendingIntent pendingIntent = PendingIntent.getActivity(
                context,
                notificationId,
                intent,
                pendingFlags
        );

        NotificationCompat.Builder builder = new NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.mipmap.ic_launcher)
                .setColor(ContextCompat.getColor(context, R.color.brand_primary))
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(new NotificationCompat.BigTextStyle().bigText(text))
                .setContentIntent(pendingIntent)
                .setAutoCancel(true)
                .setPriority(NotificationCompat.PRIORITY_HIGH);

        try {
            NotificationManagerCompat.from(context).notify(notificationId, builder.build());
            markAsNotified(context, id);
            return true;
        } catch (SecurityException ignored) {
            return false;
        } catch (Exception ignored) {
            return false;
        }
    }
}
