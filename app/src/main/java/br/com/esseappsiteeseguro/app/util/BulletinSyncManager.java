package br.com.esseappsiteeseguro.app.util;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

import br.com.esseappsiteeseguro.app.BuildConfig;
import br.com.esseappsiteeseguro.app.MainActivity;
import br.com.esseappsiteeseguro.app.db.BulletinDatabaseHelper;
import br.com.esseappsiteeseguro.app.model.ThreatBulletin;

/**
 * Gerenciador unificado de sincronização de boletins de segurança e avisos remotos em tempo real e em segundo plano.
 * Realiza requisições sem cache (Cache-Control / Pragma e ?t=System.currentTimeMillis()), faz a gestão do banco SQLite,
 * faz o controle de hash SHA-256 (resetando o estado de "dispensado" ao mudar o conteúdo e bloqueando duplicatas se inalterado),
 * e oferece blindagem contra execuções concorrentes simultâneas e dreno de bateria.
 */
public class BulletinSyncManager {

    private static final String PREFS_NAME = "app_prefs";
    private static final String PREF_PREFIX_BULLETIN_LAST_HASH = "bulletin_last_hash_";
    private static final String PREF_PREFIX_DISMISSED = "bulletin_dismissed_";
    private static final String PREF_PREFIX_DISMISSED_SIG = "bulletin_dismissed_sig_";

    private static final AtomicBoolean isSyncing = new AtomicBoolean(false);
    private static final ExecutorService executor = Executors.newSingleThreadExecutor();

    public interface OnBulletinUpdatedListener {
        void onBulletinUpdated();
    }

    private static volatile OnBulletinUpdatedListener updateListener;

    public static void setOnBulletinUpdatedListener(OnBulletinUpdatedListener listener) {
        updateListener = listener;
    }

    private static void notifyBulletinUpdated() {
        OnBulletinUpdatedListener listener = updateListener;
        if (listener != null) {
            try {
                if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
                    listener.onBulletinUpdated();
                } else {
                    new android.os.Handler(android.os.Looper.getMainLooper()).post(() -> {
                        try {
                            OnBulletinUpdatedListener l = updateListener;
                            if (l != null) {
                                l.onBulletinUpdated();
                            }
                        } catch (Exception ignored) {
                        }
                    });
                }
            } catch (Throwable t) {
                try {
                    listener.onBulletinUpdated();
                } catch (Exception ignored) {
                }
            }
        }
    }

    /**
     * Inicializa o gerenciador registrando o tópico do FCM (se disponível) e disparando sincronização inicial em background.
     */
    public static void init(Context context) {
        if (context == null) return;
        subscribeToFirebaseTopic();
        syncAsync(context);
    }

    /**
     * Inscreve o dispositivo no tópico "threat_bulletins" no Firebase Cloud Messaging com tratamento seguro de exceções.
     */
    public static void subscribeToFirebaseTopic() {
        try {
            com.google.firebase.messaging.FirebaseMessaging.getInstance()
                    .subscribeToTopic("threat_bulletins");
        } catch (Throwable ignored) {
            // Silenciosamente ignorado se o FirebaseApp não estiver configurado/inicializado
        }
    }

    /**
     * Executa a sincronização de forma assíncrona em uma thread de segundo plano.
     */
    public static void syncAsync(Context context) {
        if (context == null) return;
        final Context appContext = context.getApplicationContext();
        executor.execute(() -> performSync(appContext));
    }

    /**
     * Executa a sincronização síncrona com endpoint remoto (para ser chamada por Workers ou Threads de segundo plano).
     * Protegida por flag atômica contra requisições ou notificações concorrentes duplicadas.
     *
     * @param context Contexto da aplicação.
     * @return true se um novo boletim foi obtido ou atualizado com sucesso; false caso contrário.
     */
    public static boolean performSync(Context context) {
        if (context == null) return false;
        if (!isSyncing.compareAndSet(false, true)) {
            // Já existe uma sincronização em andamento. Evita chamadas de rede e notificações duplicadas.
            return false;
        }

        try {
            String backendUrlStr = BuildConfig.BACKEND_CHECK_URL;
            if (backendUrlStr == null || backendUrlStr.trim().isEmpty()) {
                return false;
            }

            String fullUrlStr = backendUrlStr.trim();
            if (fullUrlStr.contains("?")) {
                fullUrlStr += "&t=" + System.currentTimeMillis();
            } else {
                fullUrlStr += "?t=" + System.currentTimeMillis();
            }

            URL url = new URL(fullUrlStr);
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            try {
                conn.setUseCaches(false);
                conn.setDefaultUseCaches(false);
                conn.setRequestProperty("Cache-Control", "no-cache, no-store, must-revalidate");
                conn.setRequestProperty("Pragma", "no-cache");
                conn.setRequestProperty("Expires", "0");
                conn.setRequestMethod("GET");
                conn.setConnectTimeout(8000);
                conn.setReadTimeout(8000);
                conn.setRequestProperty("User-Agent", "EsseAppOuSiteESeguro-Android/1.0");

                int responseCode = conn.getResponseCode();
                if (responseCode == 200) {
                    String jsonResponse;
                    try (InputStream is = conn.getInputStream()) {
                        jsonResponse = readStream(is);
                    }

                    if (jsonResponse == null || jsonResponse.trim().isEmpty()) {
                        return false;
                    }

                    // 1. Processar aviso de segurança legado (NoticeInfo) se houver
                    MainActivity.NoticeInfo notice = MainActivity.parseNoticeFromJson(jsonResponse);
                    if (notice != null && notice.active && notice.id != null && !notice.id.trim().isEmpty()) {
                        long now = System.currentTimeMillis();
                        if (ThreatBulletinSecurityValidator.isScheduleValid(notice.startsAt, now)) {
                            BulletinNotificationManager.postNoticeNotification(context, notice);
                        }
                    }

                    // 2. Processar Boletim Informativo de Segurança (ThreatBulletin)
                    ThreatBulletin remoteBulletin = ThreatBulletin.parseFromJson(jsonResponse);
                    if (remoteBulletin != null && remoteBulletin.getId() != null && !remoteBulletin.getId().trim().isEmpty()) {
                        return processRemoteBulletin(context, remoteBulletin);
                    }
                }
            } finally {
                conn.disconnect();
            }
        } catch (Exception ignored) {
            // Falha segura sem vazar stacktrace sensível nem travar o aplicativo
        } finally {
            isSyncing.set(false);
        }

        return false;
    }

    /**
     * Processa o boletim remoto recebido, faz a comparação do hash SHA-256 e decide se
     * reseta o estado "dispensado" e dispara notificação.
     *
     * @return true se o boletim foi processado/salvo com sucesso; false caso contrário.
     */
    public static boolean processRemoteBulletin(Context context, ThreatBulletin remoteBulletin) {
        if (context == null || remoteBulletin == null) return false;
        String id = remoteBulletin.getId();
        if (id == null || id.trim().isEmpty()) return false;

        try {
            String newHash = remoteBulletin.getContentSignature();

            SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
            String oldHash = prefs.getString(PREF_PREFIX_BULLETIN_LAST_HASH + id, "");

            boolean isContentChanged = !newHash.equals(oldHash);

            if (isContentChanged) {
                // Houve alteração real do conteúdo (SHA-256 diferente):
                // Resetar o estado de "dispensado" para que o boletim atualizado reapareça
                prefs.edit()
                        .remove(PREF_PREFIX_DISMISSED + id)
                        .remove(PREF_PREFIX_DISMISSED_SIG + id)
                        .apply();
            }

            // Grave bulletin_last_hash_<id> de forma consistente em todas as leituras/sincronizações
            prefs.edit().putString(PREF_PREFIX_BULLETIN_LAST_HASH + id, newHash).apply();

            // Limpe corretamente a assinatura anterior e a atual antes de verificar isBulletinSignatureNotified()
            if (isContentChanged) {
                BulletinNotificationManager.clearNotifiedStateForBulletin(context, id, oldHash, newHash);
            }

            // Salvar no banco SQLite local (preservando ordenação rowid DESC)
            BulletinDatabaseHelper dbHelper = new BulletinDatabaseHelper(context);
            long rowId = dbHelper.saveRemoteBulletin(remoteBulletin);
            if (rowId == -1) {
                return false;
            }

            // Notificar ouvintes (UI) na thread principal que o boletim foi atualizado/salvo no banco
            notifyBulletinUpdated();

            // Disparar notificação na barra se o conteúdo mudou ou se ainda não foi notificado
            BulletinNotificationManager.postBulletinNotification(context, remoteBulletin, true);

            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static String readStream(InputStream is) throws Exception {
        BufferedReader reader = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
            sb.append(line).append("\n");
        }
        return sb.toString();
    }
}
