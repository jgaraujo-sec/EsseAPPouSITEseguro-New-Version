package br.com.esseappsiteeseguro.app;

import org.junit.Test;

import br.com.esseappsiteeseguro.app.util.BulletinNotificationManager;
import br.com.esseappsiteeseguro.app.util.ThreatBulletinSecurityValidator;

import static org.junit.Assert.*;

/**
 * Testes unitários para Permissões, Notificações e Abertura Segura de Links:
 * 1. Validação de constantes do canal de notificação e permissão POST_NOTIFICATIONS
 * 2. Garantia de segurança e tratamento de exceções na abertura de links e vídeos do YouTube
 * 3. Validação dos Extras de Intent para redirecionamento direto de notificações
 */
public class PermissionsAndNotificationsTest {

    @Test
    public void test1_NotificationChannelConstantsAndPermissionName() {
        assertEquals("bulletin_notification_channel", BulletinNotificationManager.CHANNEL_ID);
        assertEquals("Boletins Informativos de Segurança", BulletinNotificationManager.CHANNEL_NAME);
        assertEquals("Notificações de alertas e boletins de segurança do aplicativo", BulletinNotificationManager.CHANNEL_DESCRIPTION);

        // Nome exato da permissão do Android 13+ (API 33+)
        assertEquals("android.permission.POST_NOTIFICATIONS", android.Manifest.permission.POST_NOTIFICATIONS);
        assertEquals("android.permission.INTERNET", android.Manifest.permission.INTERNET);
        assertEquals("android.permission.ACCESS_NETWORK_STATE", android.Manifest.permission.ACCESS_NETWORK_STATE);
    }

    @Test
    public void test2_YouTubeVideoAndHttpsLinkOpeningValidation() {
        // Links do YouTube válidos para abertura via Intent.ACTION_VIEW
        String youtubeWatch = "https://www.youtube.com/watch?v=dQw4w9WgXcQ";
        String youtubeShort = "https://youtu.be/dQw4w9WgXcQ";

        assertTrue(ThreatBulletinSecurityValidator.isValidHttpsUrl(youtubeWatch));
        assertTrue(ThreatBulletinSecurityValidator.isValidHttpsUrl(youtubeShort));

        assertTrue(ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform(youtubeWatch));
        assertTrue(ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform(youtubeShort));

        assertEquals("dQw4w9WgXcQ", ThreatBulletinSecurityValidator.extractYouTubeVideoId(youtubeWatch));
        assertEquals("dQw4w9WgXcQ", ThreatBulletinSecurityValidator.extractYouTubeVideoId(youtubeShort));

        // Rejeição de URLs inválidas ou inseguras que poderiam falhar ao abrir via Intent.ACTION_VIEW
        assertFalse(ThreatBulletinSecurityValidator.isValidHttpsUrl("http://inseguro.com"));
        assertFalse(ThreatBulletinSecurityValidator.isValidHttpsUrl("ftp://servidor.com"));
        assertFalse(ThreatBulletinSecurityValidator.isValidHttpsUrl("javascript:alert(1)"));
        assertFalse(ThreatBulletinSecurityValidator.isValidHttpsUrl(null));
        assertFalse(ThreatBulletinSecurityValidator.isValidHttpsUrl("   "));
    }

    @Test
    public void test3_IntentExtrasForNotificationHandling() {
        assertEquals("extra_open_bulletin", MainActivity.EXTRA_OPEN_BULLETIN);
        assertEquals("extra_bulletin_id", MainActivity.EXTRA_BULLETIN_ID);
        assertEquals("extra_notice_id", MainActivity.EXTRA_NOTICE_ID);
    }
}
