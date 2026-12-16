package br.com.esseappsiteeseguro.app;

import org.junit.Test;

import br.com.esseappsiteeseguro.app.model.ThreatBulletin;
import br.com.esseappsiteeseguro.app.service.BulletinFirebaseMessagingService;
import br.com.esseappsiteeseguro.app.util.BulletinNotificationManager;
import br.com.esseappsiteeseguro.app.util.BulletinSyncManager;
import br.com.esseappsiteeseguro.app.worker.BulletinCheckWorker;
import br.com.esseappsiteeseguro.app.worker.BulletinWorkScheduler;

import static org.junit.Assert.*;

/**
 * Testes unitários para o sistema de notificações em tempo real, sincronização,
 * comparação de hash SHA-256, formatação estética e proteção contra dreno/duplicatas.
 */
public class BulletinSyncAndNotificationTest {

    @Test
    public void test1_Sha256ContentSignatureCalculationAndComparison() {
        ThreatBulletin b1 = new ThreatBulletin();
        b1.setId("b_test_001");
        b1.setTitle("Alerta de Phishing em Bancos");
        b1.setSummary("Golpe usando SMS com links falsos do banco");
        b1.setContent("Não clique em links SMS alegando bloqueio de conta bancária.");

        String sig1 = b1.getContentSignature();
        assertNotNull("Assinatura de conteúdo não deve ser nula", sig1);
        assertEquals("Assinatura SHA-256 deve possuir 64 caracteres hexadecimais", 64, sig1.length());

        // Mesmos dados devem produzir EXATAMENTE o mesmo hash SHA-256
        ThreatBulletin b1Identical = new ThreatBulletin();
        b1Identical.setId("b_test_001");
        b1Identical.setTitle("Alerta de Phishing em Bancos");
        b1Identical.setSummary("Golpe usando SMS com links falsos do banco");
        b1Identical.setContent("Não clique em links SMS alegando bloqueio de conta bancária.");

        assertEquals("Objetos com conteúdo idêntico devem gerar o mesmo hash SHA-256", sig1, b1Identical.getContentSignature());

        // Alteração no título deve alterar a assinatura SHA-256 mesmo mantendo o mesmo ID
        ThreatBulletin b2 = new ThreatBulletin();
        b2.setId("b_test_001");
        b2.setTitle("Alerta de Phishing em Bancos - ATUALIZADO");
        b2.setSummary("Golpe usando SMS com links falsos do banco");
        b2.setContent("Não clique em links SMS alegando bloqueio de conta bancária.");

        String sig2 = b2.getContentSignature();
        assertNotEquals("Qualquer alteração no conteúdo deve gerar um hash SHA-256 diferente", sig1, sig2);
    }

    @Test
    public void test2_NotificationTitleFormattingAndSanitization() {
        // Teste de formatação de títulos: remoção de emojis e pontuação excessiva
        String rawTitle1 = "🚨🚨 ALERTA CRÍTICO DE GOLPE!!! 🚨🚨";
        String formatted1 = BulletinNotificationManager.formatNotificationTitle(rawTitle1);
        assertEquals("ALERTA CRÍTICO DE GOLPE!", formatted1);

        String rawTitle2 = "  Boletim Semanal de Segurança???  ";
        String formatted2 = BulletinNotificationManager.formatNotificationTitle(rawTitle2);
        assertEquals("Boletim Semanal de Segurança?", formatted2);

        String rawTitleNull = null;
        String formattedNull = BulletinNotificationManager.formatNotificationTitle(rawTitleNull);
        assertEquals("Boletim Informativo de Segurança", formattedNull);

        String rawTitleEmpty = "   ";
        String formattedEmpty = BulletinNotificationManager.formatNotificationTitle(rawTitleEmpty);
        assertEquals("Boletim Informativo de Segurança", formattedEmpty);
    }

    @Test
    public void test3_NotificationBodyFormattingForBigTextStyle() {
        // Teste de formatação do corpo: limpeza de quebras de linha múltiplas e emojis
        String rawBody1 = "⚠️⚠️ Atenção usuário! ⚠️⚠️\n\n\nIdentificamos novos golpes via WhatsApp.\n\nFique atento!!!";
        String formattedBody1 = BulletinNotificationManager.formatNotificationBody(rawBody1);
        assertEquals("Atenção usuário! Identificamos novos golpes via WhatsApp. Fique atento!", formattedBody1);

        String rawBodyNull = null;
        String formattedBodyNull = BulletinNotificationManager.formatNotificationBody(rawBodyNull);
        assertEquals("Confira os últimos alertas e orientações de segurança no aplicativo.", formattedBodyNull);
    }

    @Test
    public void test4_WorkManagerAndFcmComponentIntegrity() {
        // Verifica nome da constante de agendamento do WorkManager
        assertEquals("bulletin_periodic_check_work", BulletinWorkScheduler.PERIODIC_WORK_NAME);

        // Verifica existência das classes de FCM, Receiver de Boot e Worker
        assertNotNull(BulletinFirebaseMessagingService.class);
        assertNotNull(br.com.esseappsiteeseguro.app.receiver.BootCompletedReceiver.class);
        assertNotNull(BulletinCheckWorker.class);
    }

    @Test
    public void test5_ResolvedNotificationTitleAndTextFallback() {
        ThreatBulletin b = new ThreatBulletin();
        b.setId("bulletin_custom");
        b.setTitle("Novo Alerta de Segurança");
        b.setSummary("Resumo rápido do alerta");
        b.setNotificationTitle("Título Personalizado Notificação");
        b.setNotificationText("Texto Personalizado Notificação");

        assertEquals("Título Personalizado Notificação", b.getResolvedNotificationTitle());
        assertEquals("Texto Personalizado Notificação", b.getResolvedNotificationText(true));

        // Sem títulos de notificação explícitos
        b.setNotificationTitle(null);
        b.setNotificationText(null);
        assertEquals("Boletim Informativo — Novo Alerta de Segurança", b.getResolvedNotificationTitle());
        assertEquals("Confira o boletim informativo da semana", b.getResolvedNotificationText(true));
        assertEquals("Resumo rápido do alerta", b.getResolvedNotificationText(false));
    }

    @Test
    public void test6_Sha256ChangeDetectionOnAllFields() {
        ThreatBulletin b = new ThreatBulletin();
        b.setId("b_test_fields");
        b.setTitle("Título Base");
        b.setSummary("Resumo Base");
        b.setContent("Conteúdo Base");
        String initialSig = b.getContentSignature();

        // 1. Mudança de Vídeo
        b.setVideoUrl("https://www.youtube.com/watch?v=dQw4w9WgXcQ");
        String sigVideo = b.getContentSignature();
        assertNotEquals("Mudança de URL de vídeo deve alterar hash SHA-256", initialSig, sigVideo);

        // 2. Mudança de Action URL
        b.setActionUrl("https://cert.br/alertas");
        String sigAction = b.getContentSignature();
        assertNotEquals("Mudança de Action URL deve alterar hash SHA-256", sigVideo, sigAction);

        // 3. Mudança de Imagem
        b.setImageUrl("https://gov.br/imagem.jpg");
        String sigImage = b.getContentSignature();
        assertNotEquals("Mudança de Imagem deve alterar hash SHA-256", sigAction, sigImage);

        // 4. Mudança de Título Específico de Notificação
        b.setNotificationTitle("Notificação Personalizada");
        String sigNotifTitle = b.getContentSignature();
        assertNotEquals("Mudança de título de notificação deve alterar hash SHA-256", sigImage, sigNotifTitle);
    }

    @Test
    public void test7_NullContextSafetyCheck() {
        assertFalse("performSync com null context deve retornar false de forma segura", BulletinSyncManager.performSync(null));
        assertFalse("postBulletinNotification com null context deve retornar false de forma segura", BulletinNotificationManager.postBulletinNotification(null, new ThreatBulletin(), true));
        assertFalse("postNoticeNotification com null context deve retornar false de forma segura", BulletinNotificationManager.postNoticeNotification(null, null));
    }

    @Test
    public void test8_EscapedQuotesInJsonParsing() {
        String jsonStr = "{\n" +
                "  \"id\": \"bulletin_escaped_01\",\n" +
                "  \"title\": \"Golpe do \\\"Pix\\\" e chamadas falsas\",\n" +
                "  \"summary\": \"Resumo com \\\"aspas internas\\\" e detalhes\",\n" +
                "  \"content\": \"Instrução detalhada: nunca compartilhe \\\"tokens\\\" ou senhas por telefone.\"\n" +
                "}";

        ThreatBulletin b = ThreatBulletin.parseFromJson(jsonStr);
        assertNotNull("ThreatBulletin não deve ser nulo após parse de JSON", b);
        assertEquals("bulletin_escaped_01", b.getId());
        assertEquals("Golpe do \"Pix\" e chamadas falsas", b.getTitle());
        assertEquals("Resumo com \"aspas internas\" e detalhes", b.getSummary());
        assertEquals("Instrução detalhada: nunca compartilhe \"tokens\" ou senhas por telefone.", b.getContent());
    }
}
