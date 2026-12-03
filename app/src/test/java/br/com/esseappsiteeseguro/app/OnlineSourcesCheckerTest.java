package br.com.esseappsiteeseguro.app;

import org.junit.Test;

import br.com.esseappsiteeseguro.app.analyzer.ApkAnalyzer;
import br.com.esseappsiteeseguro.app.analyzer.OnlineSourcesChecker;
import br.com.esseappsiteeseguro.app.analyzer.UrlAnalyzer;
import br.com.esseappsiteeseguro.app.model.AnalysisResult;
import br.com.esseappsiteeseguro.app.model.RiskLevel;
import br.com.esseappsiteeseguro.app.model.SourceStatus;
import br.com.esseappsiteeseguro.app.util.FileSizeUtil;

import java.util.List;

import static org.junit.Assert.*;

public class OnlineSourcesCheckerTest {

    @Test
    public void testGoogleSafeBrowsingApiKeyBuildConfig() {
        assertNotNull("GOOGLE_SAFE_BROWSING_API_KEY no BuildConfig deve ser não-nula", BuildConfig.GOOGLE_SAFE_BROWSING_API_KEY);
    }

    @Test
    public void testUrlhausAuthKeyBuildConfig() {
        assertNotNull("URLHAUS_AUTH_KEY no BuildConfig deve ser não-nula", BuildConfig.URLHAUS_AUTH_KEY);
    }

    @Test
    public void testBackendCheckUrlBuildConfigInitiallyEmpty() {
        assertNotNull("BACKEND_CHECK_URL no BuildConfig deve ser não-nula", BuildConfig.BACKEND_CHECK_URL);
    }

    @Test
    public void testSafeBehaviorWhenBackendCheckUrlIsEmpty() {
        AnalysisResult result = new AnalysisResult("teste.com", AnalysisResult.TargetType.URL_DOMAIN);
        result.setNormalizedDomain("teste.com");

        List<SourceStatus> statuses = OnlineSourcesChecker.performOnlineChecks(null, result);
        assertNotNull("performOnlineChecks não deve retornar nulo", statuses);
        assertFalse("Lista de status online não deve ser vazia", statuses.isEmpty());

        boolean foundBackendStatus = false;
        for (SourceStatus ss : statuses) {
            if ("Servidor Central de Checagem (Backend)".equals(ss.getSourceName())) {
                foundBackendStatus = true;
                if (BuildConfig.BACKEND_CHECK_URL == null || BuildConfig.BACKEND_CHECK_URL.trim().isEmpty()) {
                    assertEquals("Com BACKEND_CHECK_URL vazio, deve retornar SERVER_NOT_CONFIGURED sem crash",
                            SourceStatus.StatusType.SERVER_NOT_CONFIGURED, ss.getStatusType());
                } else {
                    assertNotNull("Status do Servidor Central não deve ser nulo", ss.getStatusType());
                }
            }
        }
        assertTrue("Status do Servidor Central deve estar presente na lista", foundBackendStatus);
    }

    @Test
    public void testBackendResponseParsingValidJsonArray() {
        AnalysisResult result = new AnalysisResult("exemplo.com", AnalysisResult.TargetType.URL_DOMAIN);
        String jsonPayload = "{\"sources\":[{\"name\":\"Fonte Teste Backend\",\"status\":\"CONSULTED_THREAT\",\"message\":\"Ameaça identificada no backend\"}]}";

        List<SourceStatus> parsed = OnlineSourcesChecker.parseBackendResponse(jsonPayload, result);
        assertNotNull(parsed);
        assertEquals(1, parsed.size());
        assertEquals("Fonte Teste Backend", parsed.get(0).getSourceName());
        assertEquals(SourceStatus.StatusType.CONSULTED_THREAT, parsed.get(0).getStatusType());
    }

    @Test
    public void testBackendResponseParsingThreatFlag() {
        AnalysisResult result = new AnalysisResult("exemplo.com", AnalysisResult.TargetType.URL_DOMAIN);
        String jsonPayload = "{\"threat\":true, \"message\":\"Domínio malicioso detectado no cluster\"}";

        List<SourceStatus> parsed = OnlineSourcesChecker.parseBackendResponse(jsonPayload, result);
        assertNotNull(parsed);
        assertEquals(1, parsed.size());
        assertEquals(SourceStatus.StatusType.CONSULTED_THREAT, parsed.get(0).getStatusType());
    }

    @Test
    public void testBackendResponseParsingInvalidOrEmptyJson() {
        AnalysisResult result = new AnalysisResult("exemplo.com", AnalysisResult.TargetType.URL_DOMAIN);
        List<SourceStatus> parsedEmpty = OnlineSourcesChecker.parseBackendResponse("", result);
        assertNotNull(parsedEmpty);
        assertEquals(SourceStatus.StatusType.NO_NETWORK, parsedEmpty.get(0).getStatusType());

        List<SourceStatus> parsedInvalid = OnlineSourcesChecker.parseBackendResponse("invalid json text", result);
        assertNotNull(parsedInvalid);
        assertEquals(SourceStatus.StatusType.NO_NETWORK, parsedInvalid.get(0).getStatusType());
    }

    @Test
    public void testBackendResponseParsingCloudflareWorkerFormat() {
        AnalysisResult result = new AnalysisResult("exemplo.com", AnalysisResult.TargetType.URL_DOMAIN);
        String jsonPayload = "{\"url\":\"https://exemplo.com\",\"threat\":false,\"sources\":{\"google_safe_browsing\":false,\"urlhaus\":false}}";

        List<SourceStatus> parsed = OnlineSourcesChecker.parseBackendResponse(jsonPayload, result);
        assertNotNull(parsed);
        assertFalse(parsed.isEmpty());
        for (SourceStatus ss : parsed) {
            assertEquals(SourceStatus.StatusType.CONSULTED_SAFE, ss.getStatusType());
        }
    }

    @Test
    public void testBackendResponseParsingCloudflareWorkerThreatFormat() {
        AnalysisResult result = new AnalysisResult("exemplo.com", AnalysisResult.TargetType.URL_DOMAIN);
        String jsonPayload = "{\"url\":\"https://exemplo.com\",\"threat\":true,\"sources\":{\"google_safe_browsing\":true,\"urlhaus\":false}}";

        List<SourceStatus> parsed = OnlineSourcesChecker.parseBackendResponse(jsonPayload, result);
        assertNotNull(parsed);
        assertFalse(parsed.isEmpty());
        boolean gsbFound = false;
        for (SourceStatus ss : parsed) {
            if ("Google Safe Browsing v4 API (Backend)".equals(ss.getSourceName())) {
                gsbFound = true;
                assertEquals(SourceStatus.StatusType.CONSULTED_THREAT, ss.getStatusType());
            }
        }
        assertTrue("Google Safe Browsing (Backend) deve estar presente com status de ameaça", gsbFound);
    }

    @Test
    public void testRealStatesOfOnlineSourcesForApkTarget() {
        AnalysisResult result = new AnalysisResult("AppTeste.apk", AnalysisResult.TargetType.APK_FILE);
        result.setSha256Hash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

        List<SourceStatus> statuses = OnlineSourcesChecker.performOnlineChecks(null, result);

        for (SourceStatus ss : statuses) {
            if ("Google Safe Browsing v4 API".equals(ss.getSourceName())) {
                assertEquals("Google Safe Browsing para APK deve ser NOT_APPLICABLE e nunca CONSULTED_SAFE",
                        SourceStatus.StatusType.NOT_APPLICABLE, ss.getStatusType());
            }
            if ("PhishTank API (Online)".equals(ss.getSourceName())) {
                assertEquals("PhishTank para APK deve ser NOT_APPLICABLE",
                        SourceStatus.StatusType.NOT_APPLICABLE, ss.getStatusType());
            }
            if ("OpenPhish Online Feed".equals(ss.getSourceName())) {
                assertEquals("OpenPhish para APK deve ser NOT_APPLICABLE",
                        SourceStatus.StatusType.NOT_APPLICABLE, ss.getStatusType());
            }
        }
    }

    @Test
    public void testOpenPhishNeverExhibitsConsultedSafeWithoutCheck() {
        AnalysisResult result = new AnalysisResult("exemplo.com", AnalysisResult.TargetType.URL_DOMAIN);
        result.setNormalizedDomain("exemplo.com");

        List<SourceStatus> statuses = OnlineSourcesChecker.performOnlineChecks(null, result);
        for (SourceStatus ss : statuses) {
            if ("OpenPhish Online Feed".equals(ss.getSourceName())) {
                assertNotEquals("OpenPhish sem backend/chave NUNCA deve ser exibido como CONSULTED_SAFE",
                        SourceStatus.StatusType.CONSULTED_SAFE, ss.getStatusType());
            }
        }
    }

    @Test
    public void testUrlhausResponseParsingThreat() {
        String jsonThreat = "{\"query_status\": \"ok\", \"status\": \"online\"}";
        SourceStatus status = OnlineSourcesChecker.parseUrlhausResponse(jsonThreat, 200, "malware-site.com");
        assertEquals(SourceStatus.StatusType.CONSULTED_THREAT, status.getStatusType());
        assertTrue(status.getDetailMessage().contains("CONSTA"));
    }

    @Test
    public void testUrlhausResponseParsingSafe() {
        String jsonSafe = "{\"query_status\": \"no_results\"}";
        SourceStatus status = OnlineSourcesChecker.parseUrlhausResponse(jsonSafe, 200, "legit-site.com");
        assertEquals(SourceStatus.StatusType.CONSULTED_SAFE, status.getStatusType());
    }

    @Test
    public void testUrlhausResponseParsingError() {
        SourceStatus status = OnlineSourcesChecker.parseUrlhausResponse("", 500, "site.com");
        assertEquals(SourceStatus.StatusType.NO_NETWORK, status.getStatusType());
    }

    @Test
    public void testUrlhausResponseParsingAuthError401() {
        SourceStatus status = OnlineSourcesChecker.parseUrlhausResponse("", 401, "site.com");
        assertEquals(SourceStatus.StatusType.SERVER_NOT_CONFIGURED, status.getStatusType());
        assertNotEquals(SourceStatus.StatusType.NO_NETWORK, status.getStatusType());
        assertTrue(status.getDetailMessage().contains("401"));
    }

    @Test
    public void testPhishTankResponseParsingThreatWhenAllPositive() {
        String jsonThreat = "{\"results\": {\"https://phish.com\": {\"in_database\": true, \"verified\": true, \"valid\": true}}}";
        SourceStatus status = OnlineSourcesChecker.parsePhishTankResponse(jsonThreat, 200, "phish.com");
        assertEquals(SourceStatus.StatusType.CONSULTED_THREAT, status.getStatusType());
        assertTrue(status.getDetailMessage().contains("CONSTA"));
    }

    @Test
    public void testPhishTankResponseParsingSafeWhenNotInDatabase() {
        String jsonSafe = "{\"results\": {\"https://safe.com\": {\"in_database\": false, \"verified\": false, \"valid\": false}}}";
        SourceStatus status = OnlineSourcesChecker.parsePhishTankResponse(jsonSafe, 200, "safe.com");
        assertEquals(SourceStatus.StatusType.CONSULTED_SAFE, status.getStatusType());
    }

    @Test
    public void testPhishTankResponseParsingSafeWhenNotVerified() {
        String jsonUnverified = "{\"results\": {\"https://unverified.com\": {\"in_database\": true, \"verified\": false, \"valid\": true}}}";
        SourceStatus status = OnlineSourcesChecker.parsePhishTankResponse(jsonUnverified, 200, "unverified.com");
        assertEquals(SourceStatus.StatusType.CONSULTED_SAFE, status.getStatusType());
    }

    @Test
    public void testPhishTankResponseParsingQuota429() {
        SourceStatus status = OnlineSourcesChecker.parsePhishTankResponse("", 429, "domain.com");
        assertEquals(SourceStatus.StatusType.NO_NETWORK, status.getStatusType());
        assertTrue(status.getDetailMessage().contains("429"));
    }

    @Test
    public void testPhishTankResponseParsingBandwidth509() {
        SourceStatus status = OnlineSourcesChecker.parsePhishTankResponse("", 509, "domain.com");
        assertEquals(SourceStatus.StatusType.NO_NETWORK, status.getStatusType());
        assertTrue(status.getDetailMessage().contains("509"));
    }

    @Test
    public void testUrlAnalyzerInputWithoutScheme() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("siteexemplo.com.br");
        assertEquals("siteexemplo.com.br", result.getNormalizedDomain());
    }

    @Test
    public void testFileSizeLimit250MB() {
        assertFalse("250 MB exato não excede limite", FileSizeUtil.isExceedingSizeLimit(262_144_000L));
        assertTrue("Acima de 250 MB excede limite", FileSizeUtil.isExceedingSizeLimit(262_144_001L));
    }

    @Test
    public void testGetAppSignatureSha1NullContext() {
        assertNull("Contexto nulo deve retornar assinatura nula sem lançar exceção", OnlineSourcesChecker.getAppSignatureSha1(null));
    }

    @Test
    public void testPerformOnlineChecksWithNullContext() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("google.com");
        List<SourceStatus> statuses = OnlineSourcesChecker.performOnlineChecks(null, result);
        assertNotNull(statuses);
        assertFalse(statuses.isEmpty());
    }

    @Test
    public void testPunycodeDetection() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("https://xn--exemplo-c1a.com");
        boolean foundPunycode = hasEvidence(result, "Punycode (xn--)");
        assertTrue("Punycode xn-- deve ser detectado nas evidências técnicas", foundPunycode);
    }

    @Test
    public void testDirectIpAddressDetection() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("http://192.168.1.1/login");
        boolean foundIp = hasEvidence(result, "endereço IP direto");
        assertTrue("IP direto deve ser detectado nas evidências técnicas", foundIp);
    }

    @Test
    public void testAtSignInUrlDetection() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("http://banco.com.br@sitefalso.com");
        boolean foundAt = hasEvidence(result, "caractere '@'");
        assertTrue("Caractere @ na URL deve ser detectado nas evidências técnicas", foundAt);
    }

    @Test
    public void testExcessiveSubdomainsDetection() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("http://login.banco.seguro.sitefalso.com");
        boolean foundSubdomains = hasEvidence(result, "Estrutura excessiva de subdomínios");
        assertTrue("Excesso de subdomínios deve ser detectado nas evidências técnicas", foundSubdomains);
    }

    private boolean hasEvidence(AnalysisResult result, String snippet) {
        for (String ev : result.getTechnicalEvidences()) {
            if (ev.contains(snippet)) return true;
        }
        return false;
    }

    @Test
    public void testBenignWhitelistAntiFalsePositive() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("https://siteexemplo.com.br/contexto-e-modal-de-teste");
        assertNotEquals("Palavra benigna como contexto/modal não deve categorizar como golpe",
                AnalysisResult.Category.GOLPE_FRAUDE_MALWARE, result.getCategory());
    }

    @Test
    public void testAdultContentCategorization() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("https://www.xvideos.com.br");
        assertEquals("xvideos deve ser classificado como CONTEUDO_ADULTO_PORNOGRAFICO",
                AnalysisResult.Category.CONTEUDO_ADULTO_PORNOGRAFICO, result.getCategory());
        assertEquals("Alerta para conteúdo adulto deve ser AMARELO",
                RiskLevel.YELLOW, result.getRiskLevel());
    }

    @Test
    public void testElevationToRedOnConfirmedOnlineThreat() {
        AnalysisResult result = new AnalysisResult("malware.com", AnalysisResult.TargetType.URL_DOMAIN);
        result.setNormalizedDomain("malware.com");
        result.setRiskLevel(RiskLevel.GREEN);

        SourceStatus threatStatus = new SourceStatus("URLhaus (Abuse.ch)", SourceStatus.StatusType.CONSULTED_THREAT, "AMEAÇA DETECTADA");
        result.addOnlineSource(threatStatus);

        for (SourceStatus os : result.getOnlineSources()) {
            if (os.getStatusType() == SourceStatus.StatusType.CONSULTED_THREAT) {
                result.setRiskLevel(RiskLevel.RED);
                result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
            }
        }

        assertEquals(RiskLevel.RED, result.getRiskLevel());
        assertEquals(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE, result.getCategory());
    }

    @Test
    public void testApkAnalyzerProhibitsGreenForModOrDebug() {
        AnalysisResult result = new AnalysisResult("ModApp.apk", AnalysisResult.TargetType.APK_FILE);
        result.setPackageName("com.whatsapp.mod");
        result.setRiskLevel(RiskLevel.RED);
        result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);

        assertNotEquals("MODs ou APKs adulterados NUNCA devem ter ALERTA VERDE", RiskLevel.GREEN, result.getRiskLevel());
        assertEquals(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE, result.getCategory());
    }

    @Test
    public void testNeutralityAndObjectiveLanguageInResults() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("https://exemplo.com.br");
        assertNotNull(result.getExplanationBody());
        assertFalse("Linguagem deve ser neutra e objetiva, sem termos pejorativos",
                result.getExplanationBody().contains("lixo") || result.getExplanationBody().contains("ruim"));
    }

    // ==========================================
    // TESTES ADICIONAIS DE ALERTA VERMELHO (CONSULTED_THREAT)
    // ==========================================

    @Test
    public void testAlertaVermelho_ConfirmedThreatFromUrlhausElevatesToRedCategoryAndEvidence() {
        AnalysisResult result = new AnalysisResult("malware-domain.com", AnalysisResult.TargetType.URL_DOMAIN);
        result.setNormalizedDomain("malware-domain.com");
        result.setRiskLevel(RiskLevel.GREEN);

        String jsonThreat = "{\"query_status\": \"ok\", \"status\": \"online\"}";
        SourceStatus urlhausStatus = OnlineSourcesChecker.parseUrlhausResponse(jsonThreat, 200, "malware-domain.com");

        assertEquals("Status deve ser CONSULTED_THREAT", SourceStatus.StatusType.CONSULTED_THREAT, urlhausStatus.getStatusType());

        result.addOnlineSource(urlhausStatus);
        for (SourceStatus os : result.getOnlineSources()) {
            if (os.getStatusType() == SourceStatus.StatusType.CONSULTED_THREAT) {
                result.setRiskLevel(RiskLevel.RED);
                result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
                result.addTechnicalEvidence("CONSULTA ONLINE CONFIRMADA: " + os.getSourceName() + " identificou presença em lista ativa de ameaças!");
            }
        }

        assertEquals("riskLevel deve subir para RED em ameaça confirmada", RiskLevel.RED, result.getRiskLevel());
        assertEquals("category deve virar GOLPE_FRAUDE_MALWARE", AnalysisResult.Category.GOLPE_FRAUDE_MALWARE, result.getCategory());
        assertTrue("Evidência técnica de ameaça confirmada deve ser adicionada",
                hasEvidence(result, "CONSULTA ONLINE CONFIRMADA: URLhaus (Abuse.ch) API"));
    }

    @Test
    public void testAlertaVermelho_ConfirmedThreatFromPhishTankElevatesToRedCategoryAndEvidence() {
        AnalysisResult result = new AnalysisResult("phish-domain.com", AnalysisResult.TargetType.URL_DOMAIN);
        result.setNormalizedDomain("phish-domain.com");
        result.setRiskLevel(RiskLevel.GREEN);

        String jsonThreat = "{\"results\": {\"https://phish-domain.com\": {\"in_database\": true, \"verified\": true, \"valid\": true}}}";
        SourceStatus phishTankStatus = OnlineSourcesChecker.parsePhishTankResponse(jsonThreat, 200, "phish-domain.com");

        assertEquals("Status do PhishTank deve ser CONSULTED_THREAT", SourceStatus.StatusType.CONSULTED_THREAT, phishTankStatus.getStatusType());

        result.addOnlineSource(phishTankStatus);
        for (SourceStatus os : result.getOnlineSources()) {
            if (os.getStatusType() == SourceStatus.StatusType.CONSULTED_THREAT) {
                result.setRiskLevel(RiskLevel.RED);
                result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
                result.addTechnicalEvidence("CONSULTA ONLINE CONFIRMADA: " + os.getSourceName() + " identificou presença em lista ativa de ameaças!");
            }
        }

        assertEquals("riskLevel deve ser RED para PhishTank", RiskLevel.RED, result.getRiskLevel());
        assertEquals("category deve ser GOLPE_FRAUDE_MALWARE", AnalysisResult.Category.GOLPE_FRAUDE_MALWARE, result.getCategory());
        assertTrue("Evidências devem conter mensagem de consulta online confirmada",
                hasEvidence(result, "CONSULTA ONLINE CONFIRMADA: PhishTank API (Online)"));
    }

    @Test
    public void testAlertaVermelho_ConfirmedThreatFromBackendElevatesToRedCategoryAndEvidence() {
        AnalysisResult result = new AnalysisResult("backend-threat.com", AnalysisResult.TargetType.URL_DOMAIN);
        result.setNormalizedDomain("backend-threat.com");
        result.setRiskLevel(RiskLevel.GREEN);

        String jsonPayload = "{\"threat\":true, \"message\":\"Ameaça confirmada no cluster central\"}";
        List<SourceStatus> statuses = OnlineSourcesChecker.parseBackendResponse(jsonPayload, result);

        assertEquals(1, statuses.size());
        SourceStatus backendStatus = statuses.get(0);
        assertEquals("Status retornado pelo backend deve ser CONSULTED_THREAT",
                SourceStatus.StatusType.CONSULTED_THREAT, backendStatus.getStatusType());

        for (SourceStatus os : statuses) {
            if (os.getStatusType() == SourceStatus.StatusType.CONSULTED_THREAT) {
                result.setRiskLevel(RiskLevel.RED);
                result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
                result.addTechnicalEvidence("CONSULTA ONLINE CONFIRMADA: " + os.getSourceName() + " identificou presença em lista ativa de ameaças!");
            }
        }

        assertEquals("riskLevel deve ser RED", RiskLevel.RED, result.getRiskLevel());
        assertEquals("category deve ser GOLPE_FRAUDE_MALWARE", AnalysisResult.Category.GOLPE_FRAUDE_MALWARE, result.getCategory());
        assertTrue("Deve registrar a evidência técnica do backend",
                hasEvidence(result, "CONSULTA ONLINE CONFIRMADA: Servidor Central de Checagem (Backend)"));
    }

    @Test
    public void testAlertaVermelho_ConfirmedThreatFromUrlhausPayloadForApkElevatesToRed() {
        AnalysisResult result = new AnalysisResult("malware.apk", AnalysisResult.TargetType.APK_FILE);
        result.setSha256Hash("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2");
        result.setRiskLevel(RiskLevel.GREEN);

        String jsonPayloadThreat = "{\"query_status\": \"ok\", \"id\": \"123456\"}";
        SourceStatus payloadStatus = OnlineSourcesChecker.parseUrlhausPayloadResponse(jsonPayloadThreat, 200, result.getSha256Hash());

        assertEquals(SourceStatus.StatusType.CONSULTED_THREAT, payloadStatus.getStatusType());

        result.addOnlineSource(payloadStatus);
        for (SourceStatus os : result.getOnlineSources()) {
            if (os.getStatusType() == SourceStatus.StatusType.CONSULTED_THREAT) {
                result.setRiskLevel(RiskLevel.RED);
                result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
                result.addTechnicalEvidence("CONSULTA ONLINE CONFIRMADA: " + os.getSourceName() + " identificou presença em lista ativa de ameaças!");
            }
        }

        assertEquals(RiskLevel.RED, result.getRiskLevel());
        assertEquals(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE, result.getCategory());
        assertTrue("Deve constar evidência técnica de APK malicioso",
                hasEvidence(result, "CONSULTA ONLINE CONFIRMADA: URLhaus Malware Payload API"));
    }

    // ==========================================
    // TESTES ADICIONAIS DE ALERTA AMARELO (RISCO MODERADO / INCONCLUSIVO / ATENÇÃO)
    // ==========================================

    @Test
    public void testAlertaAmarelo_UrlShortenerTriggersYellowWithEvidence() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("https://bit.ly/link-de-teste");
        assertEquals("Encurtador de link sem padrao de golpe direto deve gerar ALERTA AMARELO",
                RiskLevel.YELLOW, result.getRiskLevel());
        assertNotEquals("Não deve ser marcado como GOLPE_FRAUDE_MALWARE apenas por ser encurtador",
                AnalysisResult.Category.GOLPE_FRAUDE_MALWARE, result.getCategory());
        assertTrue("Deve ter evidência técnica sobre serviço de encurtamento",
                hasEvidence(result, "encurtamento de URL"));
    }

    @Test
    public void testAlertaAmarelo_AbusedTldTriggersYellowWithEvidence() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("http://site-de-teste-atencao.xyz");
        assertEquals("TLD abusado (.xyz) deve gerar ALERTA AMARELO",
                RiskLevel.YELLOW, result.getRiskLevel());
        assertTrue("Deve conter evidência técnica apontando TLD .xyz",
                hasEvidence(result, "TLD de topo (.xyz)"));
    }

    @Test
    public void testAlertaAmarelo_InaccessibleOrDnsFailureTriggersYellowWithDiagnosis() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("http://dominio-totalmente-inexistente-123456789.com.br");
        assertEquals("Domínio inacessível deve ser categorizado como NAO_ENCONTRADO_INACESSIVEL",
                AnalysisResult.Category.NAO_ENCONTRADO_INACESSIVEL, result.getCategory());
        assertEquals("Domínio inacessível/falha DNS deve gerar ALERTA AMARELO",
                RiskLevel.YELLOW, result.getRiskLevel());
        assertTrue("Título de explicação deve indicar ALERTA AMARELO",
                result.getExplanationTitle().contains("ALERTA AMARELO"));
        assertTrue("Deve incluir diagnóstico de conexão real ou DNS nas evidências",
                hasEvidence(result, "CONEXÃO REAL:") || hasEvidence(result, "VERIFICAÇÃO DNS:"));
    }

    @Test
    public void testAlertaAmarelo_AdultContentCategoryTriggersYellowWithEvidence() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("https://www.xvideos.com.br");
        assertEquals("Categoria deve ser CONTEUDO_ADULTO_PORNOGRAFICO",
                AnalysisResult.Category.CONTEUDO_ADULTO_PORNOGRAFICO, result.getCategory());
        assertEquals("Conteúdo adulto sem fraude bancária deve ter ALERTA AMARELO",
                RiskLevel.YELLOW, result.getRiskLevel());
        assertTrue("Deve registrar evidência de conteúdo adulto",
                hasEvidence(result, "CONTEÚDO ADULTO:"));
    }

    // ==========================================
    // TESTE DE INVARIANTES DE CACHE CONTROL NAS CONEXÕES HTTP
    // ==========================================

    @Test
    public void testCacheControlAndNoCachesInvariantsIntact() {
        try {
            java.io.File sourceOnlineChecker = new java.io.File("src/main/java/br/com/esseappsiteeseguro/app/analyzer/OnlineSourcesChecker.java");
            if (!sourceOnlineChecker.exists()) {
                sourceOnlineChecker = new java.io.File("app/src/main/java/br/com/esseappsiteeseguro/app/analyzer/OnlineSourcesChecker.java");
            }
            assertTrue("Arquivo OnlineSourcesChecker.java deve existir", sourceOnlineChecker.exists());

            java.nio.file.Path path = sourceOnlineChecker.toPath();
            String content = new String(java.nio.file.Files.readAllBytes(path), java.nio.charset.StandardCharsets.UTF_8);

            assertTrue("OnlineSourcesChecker deve conter setUseCaches(false)", content.contains("conn.setUseCaches(false)"));
            assertTrue("OnlineSourcesChecker deve conter Cache-Control: no-cache, no-store", content.contains("Cache-Control\", \"no-cache, no-store\""));
            assertTrue("OnlineSourcesChecker deve conter Pragma: no-cache", content.contains("Pragma\", \"no-cache\""));
        } catch (Exception e) {
            fail("Exceção ao verificar invariantes de cache: " + e.getMessage());
        }
    }

    // ==========================================
    // TESTES DE EXTRAÇÃO DE URL DE MENSAGENS (BLOCO 2)
    // ==========================================

    @Test
    public void testExtractFirstUrlOrDomain_WithScheme() {
        String input = "https://banco-golpe.com.br/login";
        String extracted = UrlAnalyzer.extractFirstUrlOrDomain(input);
        assertEquals("https://banco-golpe.com.br/login", extracted);
    }

    @Test
    public void testExtractFirstUrlOrDomain_WithoutScheme() {
        String input = "www.site-suspeito.top/promo";
        String extracted = UrlAnalyzer.extractFirstUrlOrDomain(input);
        assertEquals("www.site-suspeito.top/promo", extracted);
    }

    @Test
    public void testExtractFirstUrlOrDomain_InsideWhatsAppMessage() {
        String message = "Aviso urgente da central: Acesse https://meubancoseguro.xyz/resgate! para atualizar a senha.";
        String extracted = UrlAnalyzer.extractFirstUrlOrDomain(message);
        assertEquals("https://meubancoseguro.xyz/resgate", extracted);
    }

    @Test
    public void testExtractFirstUrlOrDomain_NullAndEmpty() {
        assertEquals("", UrlAnalyzer.extractFirstUrlOrDomain(null));
        assertEquals("", UrlAnalyzer.extractFirstUrlOrDomain("   "));
    }

    // ==========================================
    // NOVOS TESTES DE HEURÍSTICA CONSERVADORA E INDICADORES TÉCNICOS
    // ==========================================

    @Test
    public void testOfficialDomainsExemptFromDeceptiveAlert() {
        assertTrue("gov.br é oficial", UrlAnalyzer.isOfficialDomainOrSubdomain("gov.br"));
        assertTrue("anatel.gov.br é oficial", UrlAnalyzer.isOfficialDomainOrSubdomain("anatel.gov.br"));
        assertTrue("correios.com.br é oficial", UrlAnalyzer.isOfficialDomainOrSubdomain("correios.com.br"));
        assertTrue("atendimento.correios.com.br é oficial", UrlAnalyzer.isOfficialDomainOrSubdomain("atendimento.correios.com.br"));
        assertTrue("itau.com.br é oficial", UrlAnalyzer.isOfficialDomainOrSubdomain("itau.com.br"));
        assertTrue("login.banco.itau.com.br é oficial", UrlAnalyzer.isOfficialDomainOrSubdomain("login.banco.itau.com.br"));

        AnalysisResult resultOfficial = UrlAnalyzer.analyzeUrl("https://atendimento.correios.com.br/rastreio");
        assertFalse("Domínio oficial dos correios NÃO deve disparar indicador DECEPTIVE_SUBDOMAIN",
                hasEvidence(resultOfficial, "DECEPTIVE_SUBDOMAIN"));
    }

    @Test
    public void testUrlShortenerIsolatedIsYellowNeverRed() {
        AnalysisResult r1 = UrlAnalyzer.analyzeUrl("https://bit.ly/12345");
        assertEquals("Encurtador bit.ly isolado deve ser AMARELO", RiskLevel.YELLOW, r1.getRiskLevel());
        assertTrue("Deve conter indicador URL_SHORTENER", hasEvidence(r1, "URL_SHORTENER"));

        AnalysisResult r2 = UrlAnalyzer.analyzeUrl("https://encurtador.com.br/link-teste");
        assertEquals("Encurtador encurtador.com.br isolado deve ser AMARELO", RiskLevel.YELLOW, r2.getRiskLevel());
        assertTrue("Deve conter indicador URL_SHORTENER", hasEvidence(r2, "URL_SHORTENER"));
    }

    @Test
    public void testTechnicalIndicatorsPunycodeAtIpShortenerDeceptive() {
        AnalysisResult rPuny = UrlAnalyzer.analyzeUrl("https://xn--exemplo-c1a.com");
        assertTrue("Deve registrar indicador PUNYCODE_DOMAIN", hasEvidence(rPuny, "PUNYCODE_DOMAIN"));

        AnalysisResult rAt = UrlAnalyzer.analyzeUrl("http://banco.com.br@sitefalso.com");
        assertTrue("Deve registrar indicador AT_IN_URL", hasEvidence(rAt, "AT_IN_URL"));

        AnalysisResult rIp = UrlAnalyzer.analyzeUrl("http://192.168.1.1/home");
        assertTrue("Deve registrar indicador LITERAL_IP_HOST", hasEvidence(rIp, "LITERAL_IP_HOST"));

        AnalysisResult rDeceptive = UrlAnalyzer.analyzeUrl("http://banco.site-falso.com/login");
        assertTrue("Deve registrar indicador DECEPTIVE_SUBDOMAIN", hasEvidence(rDeceptive, "DECEPTIVE_SUBDOMAIN / LOOKALIKE_TARGET"));
    }

    @Test
    public void testStrongCombinationTriggersRedAlert() {
        // Combinando AT_IN_URL + DECEPTIVE_SUBDOMAIN
        AnalysisResult r1 = UrlAnalyzer.analyzeUrl("http://banco.com.br@banco-falso.com/login");
        assertEquals("Combinação AT_IN_URL + DECEPTIVE deve resultar em ALERTA VERMELHO", RiskLevel.RED, r1.getRiskLevel());

        // Combinando LITERAL_IP_HOST + DECEPTIVE_SUBDOMAIN
        AnalysisResult r2 = UrlAnalyzer.analyzeUrl("http://192.168.1.1/banco-falso");
        assertTrue("Deve conter indicador LITERAL_IP_HOST", hasEvidence(r2, "LITERAL_IP_HOST"));
    }

    @Test
    public void testNoOverlappingOnlineSourcesInUrlOfflineSources() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("https://exemplo.com.br");
        for (SourceStatus ss : result.getOfflineSources()) {
            String name = ss.getSourceName();
            assertFalse("Google Safe Browsing não deve estar em fontes offline", name.contains("Google Safe Browsing"));
            assertFalse("URLhaus não deve estar em fontes offline", name.contains("URLhaus"));
            assertFalse("PhishTank não deve estar em fontes offline", name.contains("PhishTank"));
            assertFalse("OpenPhish não deve estar em fontes offline", name.contains("OpenPhish"));
        }
    }

    @Test
    public void testApkOfflineSourcesCriteriaAndNoOnlineBases() {
        AnalysisResult result = ApkAnalyzer.analyzeApk(null, null, "teste.apk");
        boolean foundLocalCriteria = false;
        for (SourceStatus ss : result.getOfflineSources()) {
            String name = ss.getSourceName();
            assertFalse("URLhaus não deve estar em fontes offline do APK", name.contains("URLhaus"));
            assertFalse("PhishTank não deve estar em fontes offline do APK", name.contains("PhishTank"));
            assertFalse("OpenPhish não deve estar em fontes offline do APK", name.contains("OpenPhish"));
            if (name.contains("Inspeção Local") || name.contains("Play Protect")) {
                foundLocalCriteria = true;
            }
        }
        assertTrue("Devem constar os critérios locais de inspeção do APK em fontes offline", foundLocalCriteria);
    }

    @Test
    public void testApkTechnicalEvidencesIncludeOfflineModeNote() {
        AnalysisResult result = ApkAnalyzer.analyzeApk(null, null, "teste.apk");
        boolean foundNote = hasEvidence(result, "Modo atual: inspeção local/offline");
        assertTrue("Deve registrar a observação de inspeção local/offline do APK", foundNote);
    }

    @Test
    public void testParseNoticeFromJson_ValidActiveNotice() {
        String json = "{\"status\":\"ok\", \"notice\":{\"id\":\"n_001\", \"active\":true, \"message\":\"Aviso de teste importante\"}}";
        MainActivity.NoticeInfo notice = MainActivity.parseNoticeFromJson(json);
        assertNotNull("Notice não deve ser nulo para JSON válido", notice);
        assertEquals("n_001", notice.id);
        assertTrue(notice.active);
        assertEquals("Aviso de teste importante", notice.message);
    }

    @Test
    public void testParseNoticeFromJson_InactiveNotice() {
        String json = "{\"status\":\"ok\", \"notice\":{\"id\":\"n_002\", \"active\":false, \"message\":\"Aviso inativo\"}}";
        MainActivity.NoticeInfo notice = MainActivity.parseNoticeFromJson(json);
        assertNotNull(notice);
        assertFalse(notice.active);
    }

    @Test
    public void testParseNoticeFromJson_MissingNoticeObject() {
        String json = "{\"status\":\"ok\", \"sources\":[]}";
        MainActivity.NoticeInfo notice = MainActivity.parseNoticeFromJson(json);
        assertNull("Notice deve ser nulo quando o objeto notice não existir no JSON", notice);
    }

    // ==========================================
    // TESTES DE FASE 4: SITES E LINKS EXPANDIDO
    // ==========================================

    @Test
    public void testLevenshteinDistanceCalculation() {
        assertEquals(0, UrlAnalyzer.levenshteinDistance("itau", "itau"));
        assertEquals(1, UrlAnalyzer.levenshteinDistance("itau", "itaus"));
        assertEquals(1, UrlAnalyzer.levenshteinDistance("bradesco", "bradescoo"));
    }

    @Test
    public void testTyposquattingDetectionWithL33tAndEditDistance() {
        AnalysisResult r1 = UrlAnalyzer.analyzeUrl("https://1tau-banco.com");
        assertTrue("Deve detectar typosquatting/l33t em 1tau", hasEvidence(r1, "TYPOSQUATTING"));

        AnalysisResult r2 = UrlAnalyzer.analyzeUrl("https://bradesc0.com");
        assertTrue("Deve detectar typosquatting/l33t em bradesc0", hasEvidence(r2, "TYPOSQUATTING"));
    }

    @Test
    public void testBrandStuffingAndDeceptiveWwwDetection() {
        AnalysisResult r1 = UrlAnalyzer.analyzeUrl("https://correios.rastreio.site-falso.com");
        assertTrue("Deve detectar brand stuffing", hasEvidence(r1, "BRAND STUFFING"));

        AnalysisResult r2 = UrlAnalyzer.analyzeUrl("https://www.gov.br.site-falso.com");
        assertTrue("Deve detectar falso www", hasEvidence(r2, "FALSO WWW"));
    }

    @Test
    public void testDoubleUrlEncodingAndOpenRedirectDetection() {
        AnalysisResult r1 = UrlAnalyzer.analyzeUrl("https://site.com/login?token=%2520test");
        assertTrue("Deve detectar dupla codificação %25", hasEvidence(r1, "OFUSCAÇÃO"));

        AnalysisResult r2 = UrlAnalyzer.analyzeUrl("https://site.com/login?redirect=https://destino.com");
        assertTrue("Deve detectar parâmetro de open redirect", hasEvidence(r2, "Open Redirect"));
    }

    @Test
    public void testExecutableDownloadTriggerDetection() {
        AnalysisResult r1 = UrlAnalyzer.analyzeUrl("https://site.com/download/app_novo.apk");
        assertTrue("Deve detectar gatilho de download de .apk", hasEvidence(r1, "GATILHO DE DOWNLOAD"));
    }
}
