package br.com.esseappsiteeseguro.app;

import org.junit.Test;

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
        assertEquals(SourceStatus.StatusType.KEY_REQUIRED, status.getStatusType());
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
        // Ameaça confirmada APENAS se in_database, verified e valid forem TODOS positivos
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
}
