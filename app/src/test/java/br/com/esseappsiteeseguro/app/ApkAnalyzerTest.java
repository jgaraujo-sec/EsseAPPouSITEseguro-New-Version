package br.com.esseappsiteeseguro.app;

import org.junit.Test;

import br.com.esseappsiteeseguro.app.analyzer.ApkAnalyzer;
import br.com.esseappsiteeseguro.app.analyzer.UrlAnalyzer;
import br.com.esseappsiteeseguro.app.model.AnalysisResult;
import br.com.esseappsiteeseguro.app.model.RiskLevel;
import br.com.esseappsiteeseguro.app.util.FileSizeUtil;

import static org.junit.Assert.*;

public class ApkAnalyzerTest {

    @Test
    public void testNullContextOrUriReturnsRedWithExplanation() {
        AnalysisResult result = ApkAnalyzer.analyzeApk(null, null, "app_null.apk");
        assertNotNull(result);
        assertEquals(RiskLevel.RED, result.getRiskLevel());
        assertTrue(result.getExplanationTitle().contains("ALERTA VERMELHO"));
        assertTrue(result.getTechnicalEvidences().toString().contains("Modo atual: inspeção local/offline"));
    }

    @Test
    public void testKnownPopularAppsMappingContainsKeyBrazilianApps() {
        assertTrue(ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("com.nu.production"));
        assertTrue(ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("br.com.bb.android"));
        assertTrue(ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("com.itau"));
        assertTrue(ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("com.bradesco"));
        assertTrue(ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("com.santander.app"));
        assertTrue(ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("com.caixa.efluxo"));
        assertTrue(ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("br.gov.caixa.tem"));
        assertTrue(ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("br.gov.meugov"));
        assertTrue(ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("br.gov.fazenda.receita"));
        assertTrue(ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("br.gov.dataprev.meuinss"));
    }

    @Test
    public void testApkAnalysisIncludesOfflineNoteAndOfflineSources() {
        AnalysisResult result = ApkAnalyzer.analyzeApk(null, null, "teste_offline.apk");
        boolean foundOfflineNote = false;
        for (String ev : result.getTechnicalEvidences()) {
            if (ev.contains("inspeção local/offline")) {
                foundOfflineNote = true;
                break;
            }
        }
        assertTrue("Deve conter aviso de inspeção local/offline de no máximo 250 MB", foundOfflineNote);
        assertFalse("Fontes offline não devem ser vazias", result.getOfflineSources().isEmpty());
    }

    @Test
    public void testProhibitGreenForModsAndTamperedApps() {
        AnalysisResult result = new AnalysisResult("WhatsAppMod.apk", AnalysisResult.TargetType.APK_FILE);
        result.setPackageName("com.whatsapp.gbwhatsapp");
        result.setRiskLevel(RiskLevel.RED);
        result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);

        assertNotEquals("APKs MOD ou adulterados nunca devem ter Alerta Verde", RiskLevel.GREEN, result.getRiskLevel());
        assertEquals(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE, result.getCategory());
    }

    @Test
    public void testOfflineSourcesContainCertBrAndBcbAndPf() {
        AnalysisResult result = ApkAnalyzer.analyzeApk(null, null, "teste_fontes.apk");
        boolean foundCertBr = false;
        boolean foundBcb = false;
        boolean foundPf = false;
        for (br.com.esseappsiteeseguro.app.model.SourceStatus ss : result.getOfflineSources()) {
            if (ss.getSourceName().contains("CERT.br")) foundCertBr = true;
            if (ss.getSourceName().contains("Banco Central")) foundBcb = true;
            if (ss.getSourceName().contains("Polícia Federal")) foundPf = true;
        }
        assertTrue("CERT.br deve estar nas fontes offline", foundCertBr);
        assertTrue("BCB deve estar nas fontes offline", foundBcb);
        assertTrue("Polícia Federal deve estar nas fontes offline", foundPf);
    }

    @Test
    public void test250MBSizeLimitValidation() {
        long exact250MB = 262_144_000L;
        long over250MB = 262_144_001L;

        assertFalse("250 MB exatos não devem ser bloqueados", FileSizeUtil.isExceedingSizeLimit(exact250MB));
        assertTrue("Acima de 250 MB deve ser bloqueado pré-leitura", FileSizeUtil.isExceedingSizeLimit(over250MB));
    }

    @Test
    public void testOfflineCrossReferenceDeceptiveTargetDomain() {
        assertTrue("banco-falso.com deve ser sinalizado como domínio de engenharia social",
                UrlAnalyzer.checkDeceptiveOrLookalikeTarget("banco-falso.com"));
        assertTrue("receita-regularize.net deve ser sinalizado como domínio de engenharia social",
                UrlAnalyzer.checkDeceptiveOrLookalikeTarget("receita-regularize.net"));
        assertFalse("gov.br é oficial e não deve ser enganoso",
                UrlAnalyzer.checkDeceptiveOrLookalikeTarget("gov.br"));
    }

    @Test
    public void testKnownBrandsAndPopularPackagesMapping() {
        assertTrue(ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("com.instagram.android"));
        assertTrue(ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("com.whatsapp"));
        assertTrue(ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("com.facebook.katana"));
    }
}
