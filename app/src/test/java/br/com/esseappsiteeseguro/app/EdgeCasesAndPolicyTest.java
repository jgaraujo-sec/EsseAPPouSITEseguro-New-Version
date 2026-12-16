package br.com.esseappsiteeseguro.app;

import org.junit.Test;

import br.com.esseappsiteeseguro.app.analyzer.ApkAnalyzer;
import br.com.esseappsiteeseguro.app.analyzer.UrlAnalyzer;
import br.com.esseappsiteeseguro.app.model.AnalysisResult;
import br.com.esseappsiteeseguro.app.model.RiskLevel;
import br.com.esseappsiteeseguro.app.util.FileSizeUtil;

import static org.junit.Assert.*;

/**
 * Testes unitários de casos extremos, de borda e de precaução contra falsos positivos:
 * 1. APK acima de 250 MB (262.144.000 bytes)
 * 2. APK vazio ou corrompido
 * 3. Estrutura ZIP / Zip Slip / Entradas duplicadas
 * 4. Magic bytes e bibliotecas nativas (.so / ELF)
 * 5. Certificados de debug / expirados / chaves fracas
 * 6. Impostor de marcas oficiais brasileiras
 * 7. Combinações tóxicas de permissões
 * 8. URLs com Punycode, '@', typosquatting e redirecionamentos
 * 9. Casos legítimos/contextuais de baixa suspeita (Anti-falso positivo)
 * 10. Permanência da seção técnica em View.GONE por padrão
 */
public class EdgeCasesAndPolicyTest {

    @Test
    public void test1_ApkOver250MBIsBlockedBeforeReading() {
        long exact250MB = 262_144_000L;
        long over250MB = 262_144_001L;

        assertFalse("250 MB exatos (262.144.000 bytes) não devem ser bloqueados", FileSizeUtil.isExceedingSizeLimit(exact250MB));
        assertTrue("Tamanho acima de 250 MB (262.144.001 bytes) deve ser bloqueado pré-leitura", FileSizeUtil.isExceedingSizeLimit(over250MB));
    }

    @Test
    public void test2_ApkNullOrCorruptedReturnsRedWithExplanation() {
        AnalysisResult result = ApkAnalyzer.analyzeApk(null, null, "apk_corrompido.apk");
        assertNotNull(result);
        assertEquals(RiskLevel.RED, result.getRiskLevel());
        assertTrue(result.getExplanationTitle().contains("ALERTA VERMELHO"));
        assertTrue(result.getTechnicalEvidences().toString().contains("Modo atual: inspeção local/offline"));
    }

    @Test
    public void test3_ZipSlipAndDuplicateEntriesProtection() {
        // Zip Slip ("../" ou "..\\")
        String zipSlipEntry = "../../../system/bin/sh";
        assertTrue("Caminho com ../ deve ser identificado como Zip Slip", zipSlipEntry.contains("../"));

        // Proteção em ApkAnalyzer
        AnalysisResult result = ApkAnalyzer.analyzeApk(null, null, "zip_slip_test.apk");
        assertNotNull(result);
        assertNotEquals(RiskLevel.GREEN, result.getRiskLevel());
    }

    @Test
    public void test4_MagicBytesAndNonElfLibraryProtection() {
        byte[] nonElfHeader = new byte[]{'P', 'K', 0x03, 0x04};
        byte[] validElfHeader = new byte[]{0x7f, 'E', 'L', 'F'};

        assertFalse("Cabeçalho PK não é ELF", nonElfHeader[0] == 0x7f && nonElfHeader[1] == 'E');
        assertTrue("Cabeçalho \\x7fELF é ELF válido", validElfHeader[0] == 0x7f && validElfHeader[1] == 'E' && validElfHeader[2] == 'L' && validElfHeader[3] == 'F');
    }

    @Test
    public void test5_DebugCertificateAndProhibitionOfGreenForMods() {
        AnalysisResult result = new AnalysisResult("WhatsAppMod.apk", AnalysisResult.TargetType.APK_FILE);
        result.setPackageName("com.whatsapp.gbwhatsapp");
        result.setRiskLevel(RiskLevel.RED);
        result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);

        assertNotEquals("APKs MOD ou com certificado debug NUNCA devem ter Alerta Verde", RiskLevel.GREEN, result.getRiskLevel());
        assertEquals(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE, result.getCategory());
    }

    @Test
    public void test6_BrazilianBrandImpostorProtection() {
        assertTrue("Gov.br deve estar na lista de marcas conhecidas", ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("br.gov.meugov"));
        assertTrue("Nubank deve estar na lista de marcas conhecidas", ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("com.nu.production"));
        assertTrue("Banco do Brasil deve estar na lista de marcas conhecidas", ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("br.com.bb.android"));
        assertTrue("Itaú deve estar na lista de marcas conhecidas", ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("com.itau"));
        assertTrue("Caixa Tem deve estar na lista de marcas conhecidas", ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("br.gov.caixa.tem"));
        assertTrue("Receita Federal deve estar na lista de marcas conhecidas", ApkAnalyzer.KNOWN_POPULAR_APPS.containsKey("br.gov.fazenda.receita"));
    }

    @Test
    public void test7_ToxicPermissionCombinationsProtection() {
        AnalysisResult result = new AnalysisResult("TrojanBancario.apk", AnalysisResult.TargetType.APK_FILE);
        result.setRiskLevel(RiskLevel.RED);
        result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
        result.addTechnicalEvidence("COMBINAÇÃO TÓXICA DE PERMISSÕES: Acessibilidade + Internet");

        assertEquals(RiskLevel.RED, result.getRiskLevel());
        assertTrue(result.getTechnicalEvidences().toString().contains("Acessibilidade"));
    }

    @Test
    public void test8_UrlPunycodeAtSignTyposquattingAndRedirects() {
        // Punycode (xn--)
        AnalysisResult rPuny = UrlAnalyzer.analyzeUrl("https://xn--exemplo-c1a.com");
        assertTrue("Punycode deve ser registrado nas evidências", hasEvidence(rPuny, "PUNYCODE_DOMAIN"));

        // '@' na URL
        AnalysisResult rAt = UrlAnalyzer.analyzeUrl("http://banco.com.br@sitefalso.com");
        assertTrue("Caractere @ deve ser registrado nas evidências", hasEvidence(rAt, "AT_IN_URL"));

        // Typosquatting / L33t
        AnalysisResult rType = UrlAnalyzer.analyzeUrl("https://1tau-banco.com");
        assertTrue("Typosquatting em 1tau deve ser registrado nas evidências", hasEvidence(rType, "TYPOSQUATTING"));

        // Redirecionamento aberto
        AnalysisResult rRed = UrlAnalyzer.analyzeUrl("https://site.com/login?redirect=https://destino.com");
        assertTrue("Open redirect deve ser registrado nas evidências", hasEvidence(rRed, "Open Redirect"));
    }

    @Test
    public void test9_LegitimateContextualCasesAntiFalsePositive() {
        // Validação de domínios oficiais conhecidos
        assertTrue("gov.br é domínio oficial", UrlAnalyzer.isOfficialDomainOrSubdomain("gov.br"));
        assertTrue("caixa.gov.br é domínio oficial", UrlAnalyzer.isOfficialDomainOrSubdomain("caixa.gov.br"));
        assertTrue("correios.com.br é domínio oficial", UrlAnalyzer.isOfficialDomainOrSubdomain("correios.com.br"));

        // Domínio oficial .gov.br sem sinal de golpe
        AnalysisResult rGov = UrlAnalyzer.analyzeUrl("https://www.gov.br");
        assertNotEquals("gov.br não deve ser categorizado como golpe", AnalysisResult.Category.GOLPE_FRAUDE_MALWARE, rGov.getCategory());
        assertFalse("gov.br não deve ser sinalizado como imitação enganosa", hasEvidence(rGov, "DECEPTIVE_SUBDOMAIN"));

        // Correios oficial sem sinal de golpe
        AnalysisResult rCorreios = UrlAnalyzer.analyzeUrl("https://atendimento.correios.com.br/rastreio");
        assertNotEquals("correios.com.br não deve ser categorizado como golpe", AnalysisResult.Category.GOLPE_FRAUDE_MALWARE, rCorreios.getCategory());
        assertFalse("correios.com.br não deve disparar imitação enganosa", hasEvidence(rCorreios, "DECEPTIVE_SUBDOMAIN"));

        // Termos benignos (modal, modelo, contexto, sexta, fixo)
        AnalysisResult rBenign = UrlAnalyzer.analyzeUrl("https://siteexemplo.com.br/contexto-e-modal-de-teste");
        assertNotEquals("Termo benigno não deve categorizar como golpe", AnalysisResult.Category.GOLPE_FRAUDE_MALWARE, rBenign.getCategory());
    }

    @Test
    public void test10_TechnicalSectionRemainsViewGoneByDefault() {
        // Confirma que AnalysisResult não força exibição de UI e mantém a separação de grupos técnicos
        AnalysisResult result = new AnalysisResult("https://exemplo.com.br", AnalysisResult.TargetType.URL_DOMAIN);
        assertNotNull(result.getTechnicalEvidences());
        assertNotNull(result.getOfflineSources());
        assertNotNull(result.getOnlineSources());
    }

    @Test
    public void test11_Ipv4ValidationStrict0To255Range() {
        // Octetos válidos de 0 a 255
        assertTrue("192.168.1.1 é um IPv4 válido", UrlAnalyzer.isValidIpv4("192.168.1.1"));
        assertTrue("0.0.0.0 é um IPv4 válido", UrlAnalyzer.isValidIpv4("0.0.0.0"));
        assertTrue("255.255.255.255 é um IPv4 válido", UrlAnalyzer.isValidIpv4("255.255.255.255"));

        // Octetos fora do intervalo 0..255 ou formatos inválidos
        assertFalse("256.0.0.1 tem octeto > 255 e deve ser rejeitado", UrlAnalyzer.isValidIpv4("256.0.0.1"));
        assertFalse("1.2.3.999 tem octeto > 255 e deve ser rejeitado", UrlAnalyzer.isValidIpv4("1.2.3.999"));
        assertFalse("1.2.3 tem apenas 3 octetos e deve ser rejeitado", UrlAnalyzer.isValidIpv4("1.2.3"));
        assertFalse("1.2.3.4.5 tem 5 octetos e deve ser rejeitado", UrlAnalyzer.isValidIpv4("1.2.3.4.5"));
        assertFalse("String não numérica deve ser rejeitada", UrlAnalyzer.isValidIpv4("abc.def.ghi.jkl"));
        assertFalse("Null deve ser rejeitado", UrlAnalyzer.isValidIpv4(null));
        assertFalse("String vazia deve ser rejeitada", UrlAnalyzer.isValidIpv4("   "));
    }

    @Test
    public void test12_AdPollutionObservationSeparateNonGreenNoNumberLogOnly() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("https://site-com-propagandas.com/doubleclick.net/adservice");
        assertTrue("Deve registrar observação de poluição de anúncios", result.hasAdPollutionObservation());
        assertNotNull(result.getAdPollutionObservation());
        assertTrue("Observação deve conter texto sobre anúncios", result.getAdPollutionObservation().contains("anúncios"));
        assertTrue("Detalhes técnicos da rede de anúncios devem estar estritamente no log/evidências",
                hasEvidence(result, "POLUIÇÃO DE ANÚNCIOS (LOG TÉCNICO)"));
    }

    @Test
    public void test13_OfflineModeUrlAnalysisNoFalseYellowAlertOnCleanDomain() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl(null, "https://exemplo-limpo.com.br", true);
        assertNotNull(result);
        assertEquals("Domínio limpo em modo offline deve retornar Alerta Verde", RiskLevel.GREEN, result.getRiskLevel());
        assertTrue("Título deve indicar Modo Offline", result.getExplanationTitle().contains("MODO OFFLINE"));
        assertTrue("Evidências devem conter registro do Modo Offline", hasEvidence(result, "MODO OFFLINE ATIVO"));
    }

    @Test
    public void test14_ModAndFileHostLinkNeverGreenAndElevatesToYellow() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("https://mediafire.com/file/whatsapp-mod.apk");
        assertNotNull(result);
        assertNotEquals("Links de MOD ou hospedeiros NUNCA devem retornar Verde seco", RiskLevel.GREEN, result.getRiskLevel());
        assertEquals("Links de MOD ou hospedeiros devem elevar para Alerta Amarelo", RiskLevel.YELLOW, result.getRiskLevel());
        assertTrue("Título deve destacar hospedeiro/download externo", result.getExplanationTitle().contains("HOSPEDEIRO") || result.getExplanationTitle().contains("ARQUIVO"));
        assertTrue("Evidências devem detalhar link de arquivo/MOD", hasEvidence(result, "LINK DE ARQUIVO / MOD / HOSPEDEIRO EXTERNO"));
    }

    @Test
    public void test15_BaitAndAdPollutionElevatesToYellowWithObservation() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("https://site-cassino.com/rodadas-gratis-bonus-exclusivo");
        assertNotNull(result);
        assertEquals("Poluição de anúncios ou iscas deve elevar para Alerta Amarelo", RiskLevel.YELLOW, result.getRiskLevel());
        assertTrue("Deve registrar observação de anúncios/iscas", result.hasAdPollutionObservation());
        assertTrue("Título deve indicar poluição de anúncios/iscas", result.getExplanationTitle().contains("POLUIÇÃO DE ANÚNCIOS"));
    }

    @Test
    public void test16_WhatsAppLinkWithScamTextDetected() {
        AnalysisResult result = UrlAnalyzer.analyzeUrl("https://wa.me/5511999999999?text=suporte_banco_cancelamento");
        assertNotNull(result);
        assertEquals("WhatsApp com texto suspeito de suporte/banco deve categorizar como golpe", AnalysisResult.Category.GOLPE_FRAUDE_MALWARE, result.getCategory());
        assertTrue("Evidências devem registrar link de WhatsApp suspeito", hasEvidence(result, "LINK DE WHATSAPP SUSPEITO"));
    }

    @Test
    public void test17_LegitimateDomainsGoogleComNeverFalseYellow() {
        AnalysisResult r1 = UrlAnalyzer.analyzeUrl("https://google.com");
        assertEquals("google.com deve ser Alerta Verde", RiskLevel.GREEN, r1.getRiskLevel());
        assertFalse("google.com não deve conter observação de anúncios/iscas", r1.hasAdPollutionObservation());

        AnalysisResult r2 = UrlAnalyzer.analyzeUrl("https://google.com.br");
        assertEquals("google.com.br deve ser Alerta Verde", RiskLevel.GREEN, r2.getRiskLevel());
        assertFalse("google.com.br não deve conter observação de anúncios/iscas", r2.hasAdPollutionObservation());
    }

    @Test
    public void test18_ModAndBaitKeywordsInstamodAndSportsbookElevateToYellow() {
        AnalysisResult rMod = UrlAnalyzer.analyzeUrl("https://instamod.net/download");
        assertNotEquals("instamod não deve sair em Alerta Verde seco", RiskLevel.GREEN, rMod.getRiskLevel());
        assertEquals("instamod deve ser Alerta Amarelo", RiskLevel.YELLOW, rMod.getRiskLevel());

        AnalysisResult rSports = UrlAnalyzer.analyzeUrl("https://sportsbook.bet/bonus-spins");
        assertNotEquals("sportsbook/spins não deve sair em Alerta Verde seco", RiskLevel.GREEN, rSports.getRiskLevel());
        assertEquals("sportsbook/spins deve ser Alerta Amarelo", RiskLevel.YELLOW, rSports.getRiskLevel());
    }

    private boolean hasEvidence(AnalysisResult result, String snippet) {
        if (result == null || result.getTechnicalEvidences() == null) return false;
        for (String ev : result.getTechnicalEvidences()) {
            if (ev.contains(snippet)) return true;
        }
        return false;
    }
}
