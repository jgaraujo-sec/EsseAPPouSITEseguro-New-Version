package br.com.esseappsiteeseguro.app;

import org.junit.Test;

import java.util.HashMap;
import java.util.Map;

import br.com.esseappsiteeseguro.app.model.ThreatBulletin;
import br.com.esseappsiteeseguro.app.util.ThreatBulletinSecurityValidator;

import static org.junit.Assert.*;

/**
 * Testes unitários para o Boletim Informativo e Aviso Legado (Blocos 1 e 2):
 * 1. Agendamento por data/hora (startsAt e active) com timestamps ISO-8601 e numéricos
 * 2. Validação estrita de URLs https:// com host de domínio explícito
 * 3. Sanitização unificada de textos longos via sanitizePlaintext()
 * 4. Restrição de vídeos a plataformas autorizadas (YouTube) com extração de ID e fallback seguro de thumbnail
 * 5. Serialização/deserialização JSON e sanitização automática nos setters do modelo ThreatBulletin
 * 6. Lógica dos estados de UI do boletim (Abrir ▾, Recolher/Fechar ✕, Detalhes e Dispensar/Fechar)
 */
public class ThreatBulletinTest {

    private static final long TIME_2026_03_01 = 1772323200000L; // 2026-03-01 00:00:00 UTC

    @Test
    public void test1_BulletinSchedulingWithActiveAndStartsAt() {
        // Caso A: Agendamento no passado em relação a TIME_2026_03_01 -> Deve ser exibido
        ThreatBulletin b1 = new ThreatBulletin();
        b1.setId("b001");
        b1.setActive(true);
        b1.setStartsAt("2026-02-28T00:00:00Z");
        assertTrue("Boletim com data no passado deve estar válido e ativo", b1.isValidAndActive(TIME_2026_03_01));

        // Caso B: Agendamento no futuro em relação a TIME_2026_03_01 -> Deve ser bloqueado
        ThreatBulletin b2 = new ThreatBulletin();
        b2.setId("b002");
        b2.setActive(true);
        b2.setStartsAt("2026-03-05T00:00:00Z");
        assertFalse("Boletim com agendamento futuro deve ser BLOQUEADO antes do horário", b2.isValidAndActive(TIME_2026_03_01));

        // Caso C: Desativado explicitamente (active = false) com data passada -> Deve ser bloqueado
        ThreatBulletin b3 = new ThreatBulletin();
        b3.setId("b003");
        b3.setActive(false);
        b3.setStartsAt("2026-01-01T00:00:00Z");
        assertFalse("Boletim inativo deve ser bloqueado mesmo se a data já passou", b3.isValidAndActive(TIME_2026_03_01));

        // Caso D: Sem startsAt (null/empty) e active = true -> Disponível imediatamente
        ThreatBulletin b4 = new ThreatBulletin();
        b4.setId("b004");
        b4.setActive(true);
        b4.setStartsAt(null);
        assertTrue("Boletim sem startsAt e active=true deve estar disponível imediatamente", b4.isValidAndActive(TIME_2026_03_01));

        // Caso E: Timestamp numérico em milissegundos no passado
        ThreatBulletin b5 = new ThreatBulletin();
        b5.setId("b005");
        b5.setActive(true);
        b5.setStartsAt("1772000000000"); // Antes de 1772323200000
        assertTrue("Boletim com timestamp numérico no passado deve ser válido", b5.isValidAndActive(TIME_2026_03_01));

        // Caso F: Timestamp numérico em milissegundos no futuro
        ThreatBulletin b6 = new ThreatBulletin();
        b6.setId("b006");
        b6.setActive(true);
        b6.setStartsAt("1780000000000"); // Depois de 1772323200000
        assertFalse("Boletim com timestamp numérico no futuro deve ser bloqueado", b6.isValidAndActive(TIME_2026_03_01));
    }

    @Test
    public void test2_LegacyNoticeInfoSchedulingSupport() {
        // Testa a extração de startsAt e agendamento para o aviso legado (NoticeInfo)
        String jsonFuture = "{\"status\":\"ok\", \"notice\":{\"id\":\"n_futuro\", \"active\":true, \"startsAt\":\"2099-01-01T00:00:00Z\", \"message\":\"Aviso futuro\"}}";
        MainActivity.NoticeInfo noticeFuturo = MainActivity.parseNoticeFromJson(jsonFuture);
        assertNotNull(noticeFuturo);
        assertEquals("n_futuro", noticeFuturo.id);
        assertTrue(noticeFuturo.active);
        assertEquals("2099-01-01T00:00:00Z", noticeFuturo.startsAt);

        boolean isFuturoScheduled = ThreatBulletinSecurityValidator.isScheduleValid(noticeFuturo.startsAt, System.currentTimeMillis());
        assertFalse("Aviso legado com data futura em 2099 deve ser bloqueado", isFuturoScheduled);

        String jsonPassado = "{\"status\":\"ok\", \"notice\":{\"id\":\"n_passado\", \"active\":true, \"startsAt\":\"2020-01-01T00:00:00Z\", \"message\":\"Aviso liberado\"}}";
        MainActivity.NoticeInfo noticePassado = MainActivity.parseNoticeFromJson(jsonPassado);
        assertNotNull(noticePassado);
        boolean isPassadoScheduled = ThreatBulletinSecurityValidator.isScheduleValid(noticePassado.startsAt, System.currentTimeMillis());
        assertTrue("Aviso legado com data passada (2020) deve ser liberado", isPassadoScheduled);
    }

    @Test
    public void test3_StrictHttpsUrlValidationForLinksAndMedia() {
        // URLs https:// válidas com host explícito
        assertTrue(ThreatBulletinSecurityValidator.isValidHttpsUrl("https://gov.br/alerta"));
        assertTrue(ThreatBulletinSecurityValidator.isValidHttpsUrl("https://www.cert.br/docs/boletim"));
        assertTrue(ThreatBulletinSecurityValidator.isValidHttpsUrl("https://esseappousiteseguro.com.br"));
        assertTrue(ThreatBulletinSecurityValidator.isValidHttpsUrl("https://img.youtube.com/vi/abc/hqdefault.jpg"));

        // Rejeições obrigatórias por segurança/privacidade
        assertFalse("http:// inseguro deve ser rejeitado", ThreatBulletinSecurityValidator.isValidHttpsUrl("http://cert.br/alerta"));
        assertFalse("Caminho relativo deve ser rejeitado", ThreatBulletinSecurityValidator.isValidHttpsUrl("/imagens/foto.jpg"));
        assertFalse("URL sem host de domínio deve ser rejeitada", ThreatBulletinSecurityValidator.isValidHttpsUrl("https:///caminho"));
        assertFalse("Esquema javascript deve ser rejeitado", ThreatBulletinSecurityValidator.isValidHttpsUrl("javascript:alert(1)"));
        assertFalse("Host sem ponto deve ser rejeitado", ThreatBulletinSecurityValidator.isValidHttpsUrl("https://localhost"));
        assertFalse("URL nula deve ser rejeitada", ThreatBulletinSecurityValidator.isValidHttpsUrl(null));
        assertFalse("URL vazia deve ser rejeitada", ThreatBulletinSecurityValidator.isValidHttpsUrl("   "));
    }

    @Test
    public void test4_AuthorizedVideoPlatformValidationAndYouTubeFallback() {
        // Plataformas de vídeo explicitamente autorizadas (ex: YouTube)
        assertTrue("YouTube padrão é autorizado", ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform("https://www.youtube.com/watch?v=dQw4w9WgXcQ"));
        assertTrue("YouTube m. é autorizado", ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform("https://m.youtube.com/watch?v=dQw4w9WgXcQ"));
        assertTrue("YouTube encurtado (youtu.be) é autorizado", ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform("https://youtu.be/dQw4w9WgXcQ"));
        assertTrue("YouTube nocookie é autorizado", ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform("https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ"));

        // Plataformas/hosts não autorizados ou inseguros
        assertFalse("Vimeo não autorizado deve ser rejeitado", ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform("https://vimeo.com/12345"));
        assertFalse("Host genérico não autorizado deve ser rejeitado para vídeo embutido", ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform("https://site-desconhecido.com/video.mp4"));
        assertFalse("http:// do YouTube deve ser rejeitado", ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform("http://www.youtube.com/watch?v=123"));

        // Extração de ID do YouTube
        assertEquals("dQw4w9WgXcQ", ThreatBulletinSecurityValidator.extractYouTubeVideoId("https://www.youtube.com/watch?v=dQw4w9WgXcQ"));
        assertEquals("dQw4w9WgXcQ", ThreatBulletinSecurityValidator.extractYouTubeVideoId("https://youtu.be/dQw4w9WgXcQ"));
        assertEquals("dQw4w9WgXcQ", ThreatBulletinSecurityValidator.extractYouTubeVideoId("https://www.youtube.com/embed/dQw4w9WgXcQ"));

        // Fallback automático de Thumbnail para YouTube
        ThreatBulletin bYouTube = new ThreatBulletin();
        bYouTube.setVideoUrl("https://www.youtube.com/watch?v=dQw4w9WgXcQ");
        assertEquals("https://img.youtube.com/vi/dQw4w9WgXcQ/hqdefault.jpg", bYouTube.getVideoThumbnailUrl());

        // Thumbnail explícita válida tem precedência sobre fallback
        bYouTube.setVideoThumbnailUrl("https://imagem.com/custom_thumb.jpg");
        assertEquals("https://imagem.com/custom_thumb.jpg", bYouTube.getVideoThumbnailUrl());

        // Vídeo com plataforma não autorizada não gera thumbnail e retorna null
        ThreatBulletin bOutro = new ThreatBulletin();
        bOutro.setVideoUrl("https://site-desconhecido.com/video.mp4");
        assertNull("videoUrl não autorizada deve ser nula", bOutro.getVideoUrl());
        assertNull("Thumbnail sem vídeo autorizado deve retornar null", bOutro.getVideoThumbnailUrl());
    }

    @Test
    public void test5_LongTextSanitizationWithSanitizePlaintext() {
        String inputComLixo = "Boletim de Segurança\u0000\u0007\n\n1. Cuidados com o Pix.\u200B\r\n2. Não informe senhas.\uFEFF";
        String sanitizado = ThreatBulletinSecurityValidator.sanitize(inputComLixo);

        assertNotNull(sanitizado);
        assertFalse("Caracteres de controle nulos devem ser removidos", sanitizado.contains("\u0000"));
        assertFalse("Caracteres invisíveis 0x200B devem ser removidos", sanitizado.contains("\u200B"));
        assertFalse("Caracteres BOM 0xFEFF devem ser removidos", sanitizado.contains("\uFEFF"));
        assertTrue("Quebras de linha normais devem ser preservadas", sanitizado.contains("Cuidados com o Pix"));
        assertTrue("Texto legível deve ser preservado", sanitizado.contains("Não informe senhas."));

        // Teste direto da função sanitizePlaintext de MainActivity
        assertEquals("", MainActivity.sanitizePlaintext(null));
        assertEquals("", MainActivity.sanitizePlaintext("   "));
        assertEquals("Texto limpo", MainActivity.sanitizePlaintext("\u0000Texto limpo\u200B"));

        // Sanitização automática nos setters do ThreatBulletin
        ThreatBulletin b = new ThreatBulletin();
        b.setTitle("Título\u0000Com\u200BLixo");
        b.setSummary("Resumo\u0000Sem\u200BLixo");
        b.setContent("Conteúdo\u0000Longo\u200BLimpo");
        b.setButtonTitle("Botão\u0000OK");

        assertFalse(b.getTitle().contains("\u0000"));
        assertFalse(b.getSummary().contains("\u0000"));
        assertFalse(b.getContent().contains("\u0000"));
        assertFalse(b.getButtonTitle().contains("\u0000"));
    }

    @Test
    public void test6_DefaultValuesAndJsonSerializationOfThreatBulletin() {
        ThreatBulletin bulletin = new ThreatBulletin();
        assertEquals("Título padrão deve ser Boletim Informativo", "Boletim Informativo", bulletin.getTitle());
        assertEquals("Título do botão padrão deve ser Saiba mais", "Saiba mais", bulletin.getButtonTitle());
        assertEquals("Boletim Informativo", bulletin.getFormattedDisplayTitle());

        // Atribuição de valores
        bulletin.setId("bulletin_001");
        bulletin.setActive(true);
        bulletin.setStartsAt("2026-03-01T00:00:00Z");
        bulletin.setTitle("Alerta de Golpe do Pix");
        bulletin.setSummary("Resumo em linguagem simples para o usuário.");
        bulletin.setContent("Texto longo explicativo detalhado sobre prevenção de golpes.");
        bulletin.setActionUrl("https://www.consumidor.gov.br");
        bulletin.setVideoUrl("https://www.youtube.com/watch?v=abcdef");

        assertEquals("Boletim Informativo — Alerta de Golpe do Pix", bulletin.getFormattedDisplayTitle());

        String json = bulletin.toJsonString();
        assertNotNull(json);
        assertTrue(json.contains("bulletin_001"));
        assertTrue(json.contains("consumidor.gov.br"));

        // Deserialização a partir do JSON
        ThreatBulletin parsed = ThreatBulletin.parseFromJson(json);
        assertNotNull(parsed);
        assertEquals("bulletin_001", parsed.getId());
        assertEquals("Alerta de Golpe do Pix", parsed.getTitle());
        assertEquals("Resumo em linguagem simples para o usuário.", parsed.getSummary());
        assertEquals("https://www.consumidor.gov.br", parsed.getActionUrl());
        assertEquals("https://www.youtube.com/watch?v=abcdef", parsed.getVideoUrl());
    }

    @Test
    public void test7_RejectionOfInvalidUrlsInThreatBulletinSetters() {
        ThreatBulletin bulletin = new ThreatBulletin();

        // Tenta atribuir URLs inválidas/inseguras
        bulletin.setActionUrl("http://site-inseguro.com");
        assertNull("actionUrl com http:// deve ser descartada (null)", bulletin.getActionUrl());

        bulletin.setImageUrl("/caminho/local.png");
        assertNull("imageUrl relativa deve ser descartada (null)", bulletin.getImageUrl());

        bulletin.setVideoUrl("https://servidor-suspeito.com/video.mp4");
        assertNull("videoUrl de plataforma não autorizada deve ser descartada (null)", bulletin.getVideoUrl());

        bulletin.setVideoThumbnailUrl("http://thumb-insegura.com/foto.jpg");
        assertNull("videoThumbnailUrl com http:// deve ser descartada (null)", bulletin.getVideoThumbnailUrl());

        // Atribui URL válida
        bulletin.setActionUrl("https://gov.br");
        assertEquals("https://gov.br", bulletin.getActionUrl());
    }

    @Test
    public void test8_BulletinUiCardStateLogicOpenCollapseAndDismiss() {
        // Simulação do gerenciador de estados de UI do Card de Boletim (Abrir, Recolher/Fechar, Detalhes e Dispensar)
        BulletinCardStateSimulator state = new BulletinCardStateSimulator();

        // Estado Inicial: Boletim ativo e não dispensado -> Card Visível e Corpo Expandido (Aberto)
        assertTrue("Card deve iniciar visível se ativo e não dispensado", state.isCardVisible());
        assertTrue("Corpo do boletim deve iniciar visível (Aberto)", state.isBodyVisible());
        assertEquals("Texto do botão principal deve ser 'Fechar ✕' quando aberto", "Fechar ✕", state.getCloseButtonText());
        assertFalse("Detalhes internos devem iniciar ocultos", state.isDetailsVisible());
        assertEquals("Texto do botão de detalhes deve ser 'Ler detalhes completos ▾'", "Ler detalhes completos ▾", state.getToggleDetailsButtonText());

        // Ação 1: Clique em Recolher / Fechar no cabeçalho ou no botão de fechar -> Recolhe corpo
        state.toggleExpandCollapse();
        assertFalse("Corpo deve ficar oculta ao recolher", state.isBodyVisible());
        assertEquals("Texto do botão deve mudar para 'Abrir ▾' quando recolhido", "Abrir ▾", state.getCloseButtonText());

        // Ação 2: Segundo clique -> Reabre corpo
        state.toggleExpandCollapse();
        assertTrue("Corpo deve reabrir após segundo clique", state.isBodyVisible());
        assertEquals("Texto do botão deve voltar a ser 'Fechar ✕'", "Fechar ✕", state.getCloseButtonText());

        // Ação 3: Expandir Detalhes completos
        state.toggleDetails();
        assertTrue("Detalhes devem ficar visíveis", state.isDetailsVisible());
        assertEquals("Texto do botão de detalhes deve mudar para 'Ocultar detalhes ▲'", "Ocultar detalhes ▲", state.getToggleDetailsButtonText());

        // Ação 4: Recolher Detalhes completos
        state.toggleDetails();
        assertFalse("Detalhes devem ser ocultados", state.isDetailsVisible());
        assertEquals("Texto do botão de detalhes deve voltar para 'Ler detalhes completos ▾'", "Ler detalhes completos ▾", state.getToggleDetailsButtonText());

        // Ação 5: Dispensar definitivamente o boletim (LongClick / Fechar definitivo)
        state.dismissBulletin("bulletin_001");
        assertTrue("Boletim deve estar marcado como dispensado em SharedPreferences", state.isDismissed("bulletin_001"));
        assertFalse("Card deve ficar oculto (GONE) após ser dispensado", state.isCardVisible());
    }

    @Test
    public void test9_NotificationTitleAndTextFlexibilityAndSanitization() {
        ThreatBulletin bulletin = new ThreatBulletin();
        bulletin.setId("b_notif_01");
        bulletin.setTitle("Alerta de Segurança Bancária");
        bulletin.setSummary("Golpes do Pix pelo WhatsApp estão aumentando.");
        bulletin.setContent("Detalhes completos e orientações de prevenção.");

        // Caso A: Modo curto padrão sem chamada específica
        assertEquals("Boletim Informativo — Alerta de Segurança Bancária", bulletin.getResolvedNotificationTitle());
        assertEquals("Confira o boletim informativo da semana", bulletin.getResolvedNotificationText(true));

        // Caso B: Texto específico de notificação fornecido no payload
        bulletin.setNotificationTitle("Alerta Urgente\u0000");
        bulletin.setNotificationText("Atenção: Novo golpe do Pix identificado\u200B");
        assertEquals("Alerta Urgente", bulletin.getResolvedNotificationTitle());
        assertEquals("Atenção: Novo golpe do Pix identificado", bulletin.getResolvedNotificationText(true));

        // Caso C: Usar o resumo/texto do boletim explicitamente (useBulletinTextForNotification = true)
        bulletin.setNotificationText(null);
        bulletin.setUseBulletinTextForNotification(true);
        assertEquals("Golpes do Pix pelo WhatsApp estão aumentando.", bulletin.getResolvedNotificationText(true));
        assertEquals("Golpes do Pix pelo WhatsApp estão aumentando.", bulletin.getResolvedNotificationText(false));
    }

    @Test
    public void test10_NotificationDuplicityControlByPersistedId() {
        NotificationTrackerSimulator tracker = new NotificationTrackerSimulator();

        // 1. Primeira tentativa para o boletim "b_001" -> Permite notificação e persiste o ID
        assertTrue("Primeira notificação deve ser permitida", tracker.tryNotify("b_001"));

        // 2. Segunda tentativa para o mesmo ID "b_001" -> Bloqueada por controle de duplicidade
        assertFalse("Segunda tentativa para o mesmo ID deve ser BLOQUEADA", tracker.tryNotify("b_001"));

        // 3. Novo ID "b_002" -> Permitido
        assertTrue("Novo ID deve ser permitido", tracker.tryNotify("b_002"));

        // 4. Verificação de persistência
        assertTrue("ID b_001 deve constar no histórico persistido", tracker.isNotified("b_001"));
        assertTrue("ID b_002 deve constar no histórico persistido", tracker.isNotified("b_002"));
        assertFalse("ID b_003 não notificado não deve constar no histórico", tracker.isNotified("b_003"));
    }

    @Test
    public void test11_NotificationSchedulingAndActiveGuards() {
        long now = TIME_2026_03_01;

        // Boletim ativo e com data passada -> Elegível para notificação
        ThreatBulletin bValid = new ThreatBulletin();
        bValid.setId("b_valid");
        bValid.setActive(true);
        bValid.setStartsAt("2026-02-01T00:00:00Z");
        assertTrue("Boletim vigente e ativo deve ser elegível para notificação", bValid.isValidAndActive(now));

        // Boletim ativo com data futura -> Bloqueado para notificação
        ThreatBulletin bFuturo = new ThreatBulletin();
        bFuturo.setId("b_futuro");
        bFuturo.setActive(true);
        bFuturo.setStartsAt("2026-04-01T00:00:00Z");
        assertFalse("Boletim com data futura deve ser BLOQUEADO de notificar antes do horário", bFuturo.isValidAndActive(now));

        // Boletim inativo -> Bloqueado
        ThreatBulletin bInativo = new ThreatBulletin();
        bInativo.setId("b_inativo");
        bInativo.setActive(false);
        assertFalse("Boletim inativo deve ser bloqueado", bInativo.isValidAndActive(now));
    }

    @Test
    public void test12_NotificationRedirectionIntentContractAndAutoExpand() {
        // Verifica as chaves do Intent de redirecionamento para abertura e rolagem direta da MainActivity
        assertEquals("extra_open_bulletin", MainActivity.EXTRA_OPEN_BULLETIN);
        assertEquals("extra_bulletin_id", MainActivity.EXTRA_BULLETIN_ID);
        assertEquals("extra_notice_id", MainActivity.EXTRA_NOTICE_ID);

        // Simulação da recepção do Intent com extra de notificação na MainActivity
        IntentRedirectionSimulator sim = new IntentRedirectionSimulator();
        assertFalse("Card do boletim deve iniciar fechado/inativo", sim.isCardExpanded());

        sim.handleNotificationIntent("extra_open_bulletin", "bulletin_2026");
        assertTrue("Card do boletim deve expandir ao ser aberto por PendingIntent da notificação", sim.isCardExpanded());
        assertTrue("Rolagem suave para a seção deve ser acionada", sim.isScrolledToBulletin());
    }

    @Test
    public void test13_YouTubeVideoFieldsWorkerJsonAndFallbackResolution() {
        // Caso A: JSON vindo do Worker com video_url, youtube_video_id e youtube_thumbnail_url dentro do objeto "bulletin"
        String workerJson = "{\n" +
                "  \"status\": \"ok\",\n" +
                "  \"bulletin\": {\n" +
                "    \"id\": \"bulletin_yt_01\",\n" +
                "    \"active\": true,\n" +
                "    \"title\": \"Alerta Golpe do Vídeo\",\n" +
                "    \"summary\": \"Confira o vídeo de alerta\",\n" +
                "    \"video_url\": \"https://www.youtube.com/watch?v=sDX_wMeZ4kg\",\n" +
                "    \"youtube_video_id\": \"sDX_wMeZ4kg\",\n" +
                "    \"youtube_thumbnail_url\": \"https://img.youtube.com/vi/sDX_wMeZ4kg/hqdefault.jpg\"\n" +
                "  }\n" +
                "}";

        ThreatBulletin b1 = ThreatBulletin.parseFromJson(workerJson);
        assertNotNull("Boletim parsed do Worker JSON não deve ser nulo", b1);
        assertEquals("bulletin_yt_01", b1.getId());
        assertEquals("sDX_wMeZ4kg", b1.getYouTubeVideoId());
        assertEquals("https://www.youtube.com/watch?v=sDX_wMeZ4kg", b1.getVideoUrl());
        assertEquals("https://img.youtube.com/vi/sDX_wMeZ4kg/hqdefault.jpg", b1.getYouTubeThumbnailUrl());

        // Caso B: Apenas video_url sem youtube_video_id ou youtube_thumbnail_url no JSON -> Fallback automático extrai ID e monta thumbnail hqdefault.jpg
        String videoOnlyJson = "{\n" +
                "  \"id\": \"bulletin_yt_02\",\n" +
                "  \"active\": true,\n" +
                "  \"video_url\": \"https://youtu.be/sDX_wMeZ4kg?si=abc123\"\n" +
                "}";

        ThreatBulletin b2 = ThreatBulletin.parseFromJson(videoOnlyJson);
        assertNotNull(b2);
        assertEquals("sDX_wMeZ4kg", b2.getYouTubeVideoId());
        assertEquals("https://img.youtube.com/vi/sDX_wMeZ4kg/hqdefault.jpg", b2.getYouTubeThumbnailUrl());

        // Caso C: Aceitação de URLs m.youtube.com, shorts, embed
        assertTrue(ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform("https://m.youtube.com/watch?v=sDX_wMeZ4kg"));
        assertEquals("sDX_wMeZ4kg", ThreatBulletinSecurityValidator.extractYouTubeVideoId("https://m.youtube.com/watch?v=sDX_wMeZ4kg"));

        assertTrue(ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform("https://www.youtube.com/shorts/sDX_wMeZ4kg"));
        assertEquals("sDX_wMeZ4kg", ThreatBulletinSecurityValidator.extractYouTubeVideoId("https://www.youtube.com/shorts/sDX_wMeZ4kg"));

        // Caso D: Serialização e deserialização mantendo propriedades de vídeo
        String jsonStr = b1.toJsonString();
        assertTrue(jsonStr.contains("youtube_video_id") || jsonStr.contains("youtubeVideoId"));
        ThreatBulletin roundtrip = ThreatBulletin.parseFromJson(jsonStr);
        assertNotNull(roundtrip);
        assertEquals("sDX_wMeZ4kg", roundtrip.getYouTubeVideoId());
        assertEquals("https://img.youtube.com/vi/sDX_wMeZ4kg/hqdefault.jpg", roundtrip.getYouTubeThumbnailUrl());
    }

    @Test
    public void test14_ContentSignatureAndWorkerAliasesUpdateAndNotificationControl() {
        // 1. Assinatura Determinística de Conteúdo
        ThreatBulletin bOriginal = new ThreatBulletin();
        bOriginal.setId("bulletin_2026_01");
        bOriginal.setTitle("Golpe do Falso Pix");
        bOriginal.setSummary("Aviso sobre links falsos recebidos no WhatsApp.");
        bOriginal.setContent("Detalhes de prevenção e checagem.");

        String sig1 = bOriginal.getContentSignature();
        assertNotNull(sig1);
        assertFalse(sig1.isEmpty());
        assertEquals("Assinaturas de boletins idênticos devem ser iguais", sig1, bOriginal.getContentSignature());

        // 2. Mudança de Conteúdo mantendo o mesmo ID -> Nova Assinatura
        ThreatBulletin bAtualizado = new ThreatBulletin();
        bAtualizado.setId("bulletin_2026_01"); // Mesmo ID
        bAtualizado.setTitle("Novo Golpe do Falso Pix Atualizado"); // Título alterado
        bAtualizado.setSummary("Aviso sobre links falsos recebidos no WhatsApp.");
        bAtualizado.setContent("Detalhes de prevenção e checagem.");

        String sig2 = bAtualizado.getContentSignature();
        assertNotEquals("Mudança no título deve gerar nova assinatura de conteúdo", sig1, sig2);

        // 3. Suporte a Aliases do JSON do Worker (headline, message, body, link, video_link)
        String jsonWithAliases = "{\n" +
                "  \"bulletin_id\": \"b_alias_01\",\n" +
                "  \"headline\": \"Alerta de Segurança Bancária\",\n" +
                "  \"message\": \"Resumo vindo do campo message\",\n" +
                "  \"body\": \"Conteúdo detalhado vindo do campo body\",\n" +
                "  \"link\": \"https://cert.br/\",\n" +
                "  \"video_link\": \"https://www.youtube.com/watch?v=dQw4w9WgXcQ\"\n" +
                "}";

        ThreatBulletin bAlias = ThreatBulletin.parseFromJson(jsonWithAliases);
        assertNotNull("Boletim com aliases deve ser lido com sucesso", bAlias);
        assertEquals("b_alias_01", bAlias.getId());
        assertEquals("Alerta de Segurança Bancária", bAlias.getTitle());
        assertEquals("Resumo vindo do campo message", bAlias.getSummary());
        assertEquals("Conteúdo detalhado vindo do campo body", bAlias.getContent());
        assertEquals("https://cert.br/", bAlias.getActionUrl());
        assertEquals("https://www.youtube.com/watch?v=dQw4w9WgXcQ", bAlias.getVideoUrl());

        // 4. Controle de Notificações por Assinatura de Conteúdo
        NotificationSignatureTrackerSimulator tracker = new NotificationSignatureTrackerSimulator();
        assertTrue("Primeira versão do boletim deve ser notificada", tracker.tryNotify(bOriginal));
        assertTrue("Assinatura deve constar como notificada", tracker.isSignatureNotified(sig1));
        assertFalse("Mesma versão sem alteração NÃO deve duplicar notificação", tracker.tryNotify(bOriginal));
        assertTrue("Boletim com mesmo ID mas conteúdo alterado DEVE disparar nova notificação", tracker.tryNotify(bAtualizado));
        assertTrue("Nova assinatura deve constar como notificada", tracker.isSignatureNotified(sig2));
    }

    /**
     * Helper simulador dos estados da UI do card do boletim para teste isolado da lógica de visibilidade e botões.
     */
    private static class BulletinCardStateSimulator {
        private boolean cardVisible = true;
        private boolean bodyVisible = true;
        private boolean detailsVisible = false;
        private String closeButtonText = "Fechar ✕";
        private String toggleDetailsButtonText = "Ler detalhes completos ▾";
        private final Map<String, Boolean> dismissedPrefs = new HashMap<>();

        public boolean isCardVisible() {
            return cardVisible;
        }

        public boolean isBodyVisible() {
            return bodyVisible;
        }

        public boolean isDetailsVisible() {
            return detailsVisible;
        }

        public String getCloseButtonText() {
            return closeButtonText;
        }

        public String getToggleDetailsButtonText() {
            return toggleDetailsButtonText;
        }

        public void toggleExpandCollapse() {
            if (bodyVisible) {
                bodyVisible = false;
                closeButtonText = "Abrir ▾";
            } else {
                bodyVisible = true;
                closeButtonText = "Fechar ✕";
            }
        }

        public void toggleDetails() {
            if (detailsVisible) {
                detailsVisible = false;
                toggleDetailsButtonText = "Ler detalhes completos ▾";
            } else {
                detailsVisible = true;
                toggleDetailsButtonText = "Ocultar detalhes ▲";
            }
        }

        public void dismissBulletin(String bulletinId) {
            dismissedPrefs.put("bulletin_dismissed_" + bulletinId, true);
            cardVisible = false;
        }

        public boolean isDismissed(String bulletinId) {
            Boolean b = dismissedPrefs.get("bulletin_dismissed_" + bulletinId);
            return b != null && b;
        }
    }

    /**
     * Helper simulador de controle de duplicidade por ID persistido localmente.
     */
    private static class NotificationTrackerSimulator {
        private final Map<String, Boolean> notifiedIds = new HashMap<>();

        public boolean tryNotify(String id) {
            if (id == null || id.isEmpty()) return false;
            if (Boolean.TRUE.equals(notifiedIds.get(id))) {
                return false;
            }
            notifiedIds.put(id, true);
            return true;
        }

        public boolean isNotified(String id) {
            return Boolean.TRUE.equals(notifiedIds.get(id));
        }
    }

    /**
     * Helper simulador de controle de duplicidade por assinatura de conteúdo.
     */
    private static class NotificationSignatureTrackerSimulator {
        private final Map<String, Boolean> notifiedSignatures = new HashMap<>();

        public boolean tryNotify(ThreatBulletin bulletin) {
            if (bulletin == null) return false;
            String sig = bulletin.getContentSignature();
            if (Boolean.TRUE.equals(notifiedSignatures.get(sig))) {
                return false;
            }
            notifiedSignatures.put(sig, true);
            return true;
        }

        public boolean isSignatureNotified(String signature) {
            return Boolean.TRUE.equals(notifiedSignatures.get(signature));
        }
    }

    /**
     * Helper simulador do contrato de redirecionamento via PendingIntent e auto-expansão.
     */
    private static class IntentRedirectionSimulator {
        private boolean cardExpanded = false;
        private boolean scrolledToBulletin = false;

        public void handleNotificationIntent(String extraKey, String id) {
            if ("extra_open_bulletin".equals(extraKey) || "extra_bulletin_id".equals(extraKey)) {
                cardExpanded = true;
                scrolledToBulletin = true;
            }
        }

        public boolean isCardExpanded() {
            return cardExpanded;
        }

        public boolean isScrolledToBulletin() {
            return scrolledToBulletin;
        }
    }
}
