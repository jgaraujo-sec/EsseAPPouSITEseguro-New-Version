package br.com.esseappsiteeseguro.app.analyzer;

import android.content.Context;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.content.pm.Signature;
import android.net.Uri;
import android.os.Build;

import br.com.esseappsiteeseguro.app.model.AnalysisResult;
import br.com.esseappsiteeseguro.app.model.RiskLevel;
import br.com.esseappsiteeseguro.app.model.SourceStatus;
import br.com.esseappsiteeseguro.app.util.FileSizeUtil;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Analisador técnico offline de arquivos APK com:
 * 1. FASE 1: Validação de assinatura X.509, detector offline de impostor/engenharia social e combinações tóxicas.
 * 2. FASE 2: Integridade ZIP (Zip Slip, Zip Bomb, anomalias), cargas ocultas, magic bytes (PK, DEX, ELF, #!), protetores (packers),
 *    arquiteturas .so, flags de manifesto (debuggable, allowBackup, targetSdk) e segurança de rede.
 * 3. FASE 3: Extração controlada de URLs HTTP/IPs literais, cruzamento offline com bases internas locais de domínios e
 *    indicadores de carregamento dinâmico de código / execução externa de comandos.
 * 4. Inspeção 100% offline com trava estrita pré-leitura de 250 MB (262.144.000 bytes).
 */
public class ApkAnalyzer {

    // Regex para URLs HTTP e IPs literais
    private static final Pattern HTTP_URL_PATTERN = Pattern.compile("http://[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}(?::\\d+)?(?:/[^\\s\"'<>{}\\\\]*)?", Pattern.CASE_INSENSITIVE);
    private static final Pattern LITERAL_IP_PATTERN = Pattern.compile("(?<![\\d.])(?:\\d{1,3}\\.){3}\\d{1,3}(?![\\d.])");

    /**
     * Valida estritamente se uma string é um IP literal IPv4 válido (4 números de 0 a 255 separados por ponto).
     * Ignora números de versão (ex: 453.0.0.57.79) e números inválidos (ex: 453.999.999.999).
     */
    public static boolean isValidIpv4(String ip) {
        if (ip == null || ip.trim().isEmpty()) return false;
        String clean = ip.trim();
        if (!LITERAL_IP_PATTERN.matcher(clean).matches()) return false;
        String[] parts = clean.split("\\.");
        if (parts.length != 4) return false;
        for (String part : parts) {
            try {
                int val = Integer.parseInt(part);
                if (val < 0 || val > 255) return false;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }

    // Mapeamento de aplicativos populares conhecidos
    public static final Map<String, String> KNOWN_POPULAR_APPS = new HashMap<>();
    static {
        KNOWN_POPULAR_APPS.put("com.instagram.android", "Instagram");
        KNOWN_POPULAR_APPS.put("com.whatsapp", "WhatsApp");
        KNOWN_POPULAR_APPS.put("com.whatsapp.w4b", "WhatsApp Business");
        KNOWN_POPULAR_APPS.put("com.facebook.katana", "Facebook");
        KNOWN_POPULAR_APPS.put("com.facebook.orca", "Messenger");
        KNOWN_POPULAR_APPS.put("org.telegram.messenger", "Telegram");
        KNOWN_POPULAR_APPS.put("com.spotify.music", "Spotify");
        KNOWN_POPULAR_APPS.put("com.zhiliaoapp.musically", "TikTok");
        KNOWN_POPULAR_APPS.put("com.ss.android.ugc.trill", "TikTok");
        KNOWN_POPULAR_APPS.put("com.netflix.mediaclient", "Netflix");
        KNOWN_POPULAR_APPS.put("com.google.android.youtube", "YouTube");
        KNOWN_POPULAR_APPS.put("com.nu.production", "Nubank");
        KNOWN_POPULAR_APPS.put("br.com.bb.android", "Banco do Brasil");
        KNOWN_POPULAR_APPS.put("com.itau", "Itaú");
        KNOWN_POPULAR_APPS.put("com.bradesco", "Bradesco");
        KNOWN_POPULAR_APPS.put("com.santander.app", "Santander");
        KNOWN_POPULAR_APPS.put("br.com.intermedium", "Banco Inter");
        KNOWN_POPULAR_APPS.put("com.caixa.efluxo", "Caixa");
        KNOWN_POPULAR_APPS.put("br.gov.caixa.tem", "Caixa Tem");
        KNOWN_POPULAR_APPS.put("br.gov.meugov", "Gov.br");
        KNOWN_POPULAR_APPS.put("br.gov.fazenda.receita", "Receita Federal");
        KNOWN_POPULAR_APPS.put("br.gov.dataprev.meuinss", "Meu INSS");
    }

    // Whitelist de termos benignos comuns para ignorar no teste de nome do pacote/rótulo
    private static final Set<String> BENIGN_WHITELIST = new HashSet<>(Arrays.asList(
            "modal", "modelo", "moderno", "modulo", "modulos", "max", "extra", "texto", "contexto",
            "sexta", "fixo", "mode", "model", "modem", "modern", "modify", "moderate", "module",
            "modular", "maximum", "suffix", "prefix", "text", "next", "complex", "index",
            "proxy", "syntax", "express", "flex", "fix", "box", "taxonomy", "modelos"
    ));

    // Classe para alvos de marcas oficiais no Brasil
    public static class OfficialBrand {
        public final String brandName;
        public final Set<String> officialPackages;
        public final List<String> brandKeywords;

        public OfficialBrand(String brandName, Set<String> officialPackages, List<String> brandKeywords) {
            this.brandName = brandName;
            this.officialPackages = officialPackages;
            this.brandKeywords = brandKeywords;
        }
    }

    private static final List<OfficialBrand> OFFICIAL_BRANDS = new ArrayList<>();
    static {
        OFFICIAL_BRANDS.add(new OfficialBrand(
                "Gov.br",
                new HashSet<>(Arrays.asList("br.gov.meugov", "br.gov.govbr", "br.gov.fazenda.receita", "br.gov.sso")),
                Arrays.asList("gov.br", "gov br", "meu gov", "governo federal")
        ));
        OFFICIAL_BRANDS.add(new OfficialBrand(
                "Receita Federal",
                new HashSet<>(Arrays.asList("br.gov.fazenda.receita", "br.gov.receita.cpf", "br.gov.receitafederal")),
                Arrays.asList("receita federal", "receita cpf", "imposto de renda", "irpf")
        ));
        OFFICIAL_BRANDS.add(new OfficialBrand(
                "Caixa Econômica / Caixa Tem",
                new HashSet<>(Arrays.asList("com.caixa.efluxo", "br.gov.caixa.tem", "br.com.caixa.tem", "br.com.caixa.cartoes", "br.gov.caixa.fgts")),
                Arrays.asList("caixa econômica", "caixa economica", "caixa tem", "cartões caixa", "cartoes caixa")
        ));
        OFFICIAL_BRANDS.add(new OfficialBrand(
                "Banco do Brasil",
                new HashSet<>(Collections.singletonList("br.com.bb.android")),
                Arrays.asList("banco do brasil", "bb móvel", "bb movel")
        ));
        OFFICIAL_BRANDS.add(new OfficialBrand(
                "Nubank",
                new HashSet<>(Collections.singletonList("com.nu.production")),
                Arrays.asList("nubank", "nu bank", "nuconta")
        ));
        OFFICIAL_BRANDS.add(new OfficialBrand(
                "Itaú",
                new HashSet<>(Arrays.asList("com.itau", "br.com.itau.personnalite", "br.com.itau.cartoes")),
                Arrays.asList("itaú", "itau", "itau unibanco")
        ));
        OFFICIAL_BRANDS.add(new OfficialBrand(
                "Bradesco",
                new HashSet<>(Arrays.asList("com.bradesco", "br.com.bradesco.cartoes")),
                Collections.singletonList("bradesco")
        ));
        OFFICIAL_BRANDS.add(new OfficialBrand(
                "Santander",
                new HashSet<>(Arrays.asList("com.santander.app", "br.com.santander.way")),
                Collections.singletonList("santander")
        ));
        OFFICIAL_BRANDS.add(new OfficialBrand(
                "Mercado Pago",
                new HashSet<>(Collections.singletonList("com.mercadopago.wallet")),
                Arrays.asList("mercado pago", "mercadopago")
        ));
        OFFICIAL_BRANDS.add(new OfficialBrand(
                "WhatsApp",
                new HashSet<>(Arrays.asList("com.whatsapp", "com.whatsapp.w4b")),
                Arrays.asList("whatsapp", "whats app", "whatsapp business")
        ));
        OFFICIAL_BRANDS.add(new OfficialBrand(
                "Meu INSS",
                new HashSet<>(Collections.singletonList("br.gov.dataprev.meuinss")),
                Arrays.asList("meu inss", "inss", "prova de vida inss")
        ));
        OFFICIAL_BRANDS.add(new OfficialBrand(
                "Correios",
                new HashSet<>(Arrays.asList("br.com.correios.rastreio", "br.com.correios.app")),
                Arrays.asList("correios", "rastreio correios")
        ));
        OFFICIAL_BRANDS.add(new OfficialBrand(
                "Detran",
                new HashSet<>(Arrays.asList("br.gov.sp.prodesp.detran", "br.gov.detran")),
                Collections.singletonList("detran")
        ));
    }

    // Lista de termos de engenharia social / golpe
    private static final List<String> SCAM_TERMS = Arrays.asList(
            "suporte", "atendimento", "atualização", "atualizacao", "segurança", "seguranca",
            "auxílio", "auxilio", "fgts", "receita", "multa", "detran", "correios", "boleto",
            "pix", "bloqueio", "regularize", "antivírus", "antivirus", "prova de vida", "gov"
    );

    private static class RiskTracker {
        private int score = 0;
        private boolean isModOrTampered = false;
        private boolean hasSensitivePermissions = false;

        private boolean certValidAndKnownIssuer = false;
        private boolean selfSignedOrUnknownCert = false;
        private boolean hasLegacyV1Only = false;
        private boolean hasModernSignature = false;
        private int exportedUnprotectedCount = 0;

        public void addScore(int delta) {
            this.score += delta;
        }

        public int getScore() {
            return score;
        }

        public boolean isModOrTampered() {
            return isModOrTampered;
        }

        public void setModOrTampered(boolean value) {
            this.isModOrTampered = value;
        }

        public boolean hasSensitivePermissions() {
            return hasSensitivePermissions;
        }

        public void setHasSensitivePermissions(boolean value) {
            this.hasSensitivePermissions = value;
        }

        public boolean isCertValidAndKnownIssuer() {
            return certValidAndKnownIssuer;
        }

        public void setCertValidAndKnownIssuer(boolean value) {
            this.certValidAndKnownIssuer = value;
        }

        public boolean isSelfSignedOrUnknownCert() {
            return selfSignedOrUnknownCert;
        }

        public void setSelfSignedOrUnknownCert(boolean value) {
            this.selfSignedOrUnknownCert = value;
        }

        public boolean hasLegacyV1Only() {
            return hasLegacyV1Only;
        }

        public void setHasLegacyV1Only(boolean value) {
            this.hasLegacyV1Only = value;
        }

        public boolean hasModernSignature() {
            return hasModernSignature;
        }

        public void setHasModernSignature(boolean value) {
            this.hasModernSignature = value;
        }

        public int getExportedUnprotectedCount() {
            return exportedUnprotectedCount;
        }

        public void setExportedUnprotectedCount(int count) {
            this.exportedUnprotectedCount = count;
        }
    }

    /**
     * Executa a análise prévia e completa de um arquivo APK a partir de seu Uri.
     * BLOQUEIA IMEDIATAMENTE ANTES DE QUALQUER LEITURA se o tamanho for superior a 250 MB (262.144.000 bytes).
     */
    public static AnalysisResult analyzeApk(Context context, Uri uri, String fileName) {
        String displayName = (fileName != null && !fileName.isEmpty()) ? fileName : "Arquivo_APK";
        AnalysisResult result = new AnalysisResult(displayName, AnalysisResult.TargetType.APK_FILE);

        if (context != null) {
            UrlAnalyzer.loadAdultDomainsFromAssets(context);
        }

        if (context == null || uri == null) {
            result.setRiskLevel(RiskLevel.RED);
            result.setExplanationTitle("ALERTA VERMELHO: Arquivo inválido");
            result.setExplanationBody("O arquivo selecionado não pôde ser acessado ou é nulo.");
            result.addTechnicalEvidence("Uri do arquivo é nulo ou inacessível.");
            result.addTechnicalEvidence("Modo atual: inspeção local/offline (tamanho até 250 MB, SHA-256 e permissões sensíveis) sem consulta externa de reputação de APK; verificação online em tempo real para APKs prevista para evoluções futuras do app.");
            populateOfflineSources(result);
            return result;
        }

        // 1. CHECAGEM DE TAMANHO COM BLOQUEIO IMEDIATO PRÉ-LEITURA (> 250 MB)
        long fileSize = FileSizeUtil.getUriFileSize(context, uri);
        result.setFileSize(fileSize);

        if (FileSizeUtil.isExceedingSizeLimit(fileSize)) {
            result.setSizeBlocked(true);
            result.setRiskLevel(RiskLevel.RED);
            result.setExplanationTitle("ALERTA VERMELHO: BLOQUEIO PRÉ-LEITURA (> 250 MB)");
            result.setExplanationBody("BLOQUEIO DE SEGURANÇA: O arquivo selecionado possui " +
                    FileSizeUtil.formatFileSize(fileSize) + ", ultrapassando o limite estrito de 250 MB (262.144.000 bytes). " +
                    "Para evitar estouro de memória (OOM) e travamento do dispositivo, a leitura e análise do arquivo foram IMEDIATAMENTE INTERROMPIDAS.");
            result.addTechnicalEvidence("CRÍTICO: Tamanho (" + FileSizeUtil.formatFileSize(fileSize) + ") excede o limite estrito de segurança de 250 MB (262.144.000 bytes).");
            result.addTechnicalEvidence("AÇÃO REALIZADA: Leitura bloqueada antes de abrir fluxos de dados ou chamar o analisador de pacotes.");
            result.addTechnicalEvidence("Modo atual: inspeção local/offline (tamanho até 250 MB, SHA-256 e permissões sensíveis) sem consulta externa de reputação de APK; verificação online em tempo real para APKs prevista para evoluções futuras do app.");
            populateOfflineSources(result);
            return result;
        }

        // 2. Para arquivos <= 250 MB, processa em cache temporário seguro
        File tempApkFile = null;
        try {
            tempApkFile = createTempApkFile(context, uri);
            if (tempApkFile == null || !tempApkFile.exists()) {
                result.setRiskLevel(RiskLevel.YELLOW);
                result.setExplanationTitle("ALERTA AMARELO: Falha ao copiar arquivo temporário");
                result.setExplanationBody("Não foi possível preparar o pacote APK para análise técnica.");
                result.addTechnicalEvidence("Erro ao salvar cópia temporária do arquivo no armazenamento da aplicação.");
                result.addTechnicalEvidence("Modo atual: inspeção local/offline (tamanho até 250 MB, SHA-256 e permissões sensíveis) sem consulta externa de reputação de APK; verificação online em tempo real para APKs prevista para evoluções futuras do app.");
                populateOfflineSources(result);
                return result;
            }

            // Cálculo do Hash SHA-256 Real
            String sha256 = calculateSha256(tempApkFile);
            result.setSha256Hash(sha256);
            result.addTechnicalEvidence("SHA-256: " + (sha256 != null ? sha256 : "Erro ao calcular"));

            // FASE 2 & FASE 3: Inspeção da Integridade do ZIP, Cargas Ocultas, Magic Bytes, Packers e Extração de URLs/IPs
            RiskTracker tracker = new RiskTracker();
            Set<String> assetAdultDomains = UrlAnalyzer.getAssetAdultDomains();
            inspectZipStructureAndPayloads(tempApkFile, result, tracker, assetAdultDomains);

            // Leitura e validação de estrutura via PackageManager
            PackageManager pm = context.getPackageManager();
            int flags = PackageManager.GET_PERMISSIONS | PackageManager.GET_ACTIVITIES | PackageManager.GET_SERVICES | PackageManager.GET_RECEIVERS | PackageManager.GET_PROVIDERS;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                flags |= PackageManager.GET_SIGNING_CERTIFICATES;
            } else {
                flags |= PackageManager.GET_SIGNATURES;
            }

            PackageInfo pi = pm.getPackageArchiveInfo(tempApkFile.getAbsolutePath(), flags);
            if (pi == null) {
                result.setRiskLevel(RiskLevel.RED);
                result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
                result.setExplanationTitle("ALERTA VERMELHO: ARQUIVO INVÁLIDO OU APK CORROMPIDO");
                result.setExplanationBody("ESTRUTURA INVÁLIDA: O arquivo selecionado não pôde ser interpretado pelo PackageManager do Android. Não é um arquivo APK válido, está corrompido ou foi adulterado para burlar a instalação.");
                result.addTechnicalEvidence("ESTRUTURA/ASSINATURA CRÍTICA: PackageManager retornou NULO ao tentar interpretar a estrutura do pacote.");
                result.addTechnicalEvidence("Modo atual: inspeção local/offline (tamanho até 250 MB, SHA-256 e permissões sensíveis) sem consulta externa de reputação de APK; verificação online em tempo real para APKs prevista para evoluções futuras do app.");
                populateOfflineSources(result);
                return result;
            }

            // Tenta obter o Rótulo (App Name/Label) a partir dos recursos do APK
            String appLabel = "";
            try {
                if (pi.applicationInfo != null) {
                    pi.applicationInfo.sourceDir = tempApkFile.getAbsolutePath();
                    pi.applicationInfo.publicSourceDir = tempApkFile.getAbsolutePath();
                    CharSequence label = pm.getApplicationLabel(pi.applicationInfo);
                    if (label != null) {
                        appLabel = label.toString();
                        result.setAppLabel(appLabel);
                    }
                }
            } catch (Exception ignored) {
            }

            // Atribuição de metadados extraídos
            result.setPackageName(pi.packageName);
            result.setVersionName(pi.versionName != null ? pi.versionName : "Desconhecida");
            result.addTechnicalEvidence("Nome do Pacote: " + pi.packageName);
            result.addTechnicalEvidence("Versão do App: " + pi.versionName);
            if (!appLabel.isEmpty()) {
                result.addTechnicalEvidence("Rótulo do App: " + appLabel);
            }

            String knownAppName = KNOWN_POPULAR_APPS.get(pi.packageName);
            boolean isKnownPopularApp = knownAppName != null;

            if ("com.instapro.android".equalsIgnoreCase(pi.packageName)) {
                result.addTechnicalEvidence("IDENTIFICAÇÃO DE PACOTE: Pacote identificado como variação do Instagram (com.instapro.android).");
            }

            if (isKnownPopularApp) {
                result.addTechnicalEvidence("IDENTIFICAÇÃO DE MARCA: O pacote declara ser do aplicativo oficial '" + knownAppName + "'.");
            }

            // FASE 1: Inspeção detalhada de Assinatura, Certificado X.509 e Esquemas de Assinatura (v1 vs v2/v3/v4)
            inspectCertificatesAndSignatures(pi, tempApkFile, result, tracker, isKnownPopularApp);

            // FASE 2: Inspeção de Manifesto, Componentes Exportados e Configurações de Rede
            inspectManifestAndComponents(pi, tempApkFile, result, tracker);

            // Verificação de Pacote/Nome com Padrões de MOD (Regex Anti-Falso Positivo)
            if (checkModPackagePatterns(pi.packageName, result)) {
                tracker.addScore(3);
                tracker.setModOrTampered(true);
            }

            // FASE 1: Detector offline de Impostor de Marca e Engenharia Social (Com Regra de Convergência)
            checkImpostorAndSocialEngineering(pi, appLabel, result, tracker);

            // FASE 1: Análise de Combinações Tóxicas de Permissões e Abuso de APIs
            checkToxicPermissions(pi, result, tracker);

            // CONSOLIDAÇÃO RÍGIDA DO NÍVEL DE RISCO (DIFERENCIA ADULTERAÇÃO/MOD, PERMISSÕES SENSÍVEIS E GOLPE CONFIRMADO)
            if (tracker.isModOrTampered()) {
                result.setRiskLevel(RiskLevel.RED);
                result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
                result.setExplanationTitle("ALERTA VERMELHO: APLICATIVO MODIFICADO (MOD) OU ADULTERADO");
                String expBody = "ADULTERAÇÃO / APP MODIFICADO (MOD): O arquivo analisado apresenta indícios de adulteração no pacote ou código" +
                        (knownAppName != null ? " imitando o aplicativo oficial " + knownAppName : "") +
                        ". Foi identificada modificação não oficial (MOD), falsificação de marca (impostor), assinatura inválida/debug ou alteração estrutural. Importante: trata-se de um aplicativo adulterado com alto risco à segurança (diferente de um site de golpe verificado na web).";
                result.setExplanationBody(expBody);
            } else if (tracker.getScore() >= 3) {
                result.setRiskLevel(RiskLevel.RED);
                result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
                result.setExplanationTitle("ALERTA VERMELHO: GOLPE / FRAUDE / RISCO CRÍTICO NO APK");
                String expBody = "PERIGO / AMEAÇA CRÍTICA: O arquivo analisado contém indícios graves de risco ou fraude embutida (cargas ocultas, domínios de golpe embutidos no código ou combinação tóxica de permissões para captura de senhas).";
                result.setExplanationBody(expBody);
            } else if (tracker.hasSensitivePermissions() || tracker.getScore() >= 1) {
                result.setRiskLevel(RiskLevel.YELLOW);
                result.setExplanationTitle("ALERTA AMARELO: PERMISSÕES SENSÍVEIS OU CONFIGURAÇÕES DE RISCO");
                result.setExplanationBody("PERMISSÕES SENSÍVEIS / RISCO POTENCIAL: O aplicativo solicita permissões sensíveis (como sobreposição de tela, recepção de SMS, instalação de pacotes ou acessibilidade), possui URLs HTTP/IPs embutidos ou usa targetSdk defasado. Não há confirmação de golpe nem adulteração (MOD) grave, mas o aplicativo exige cautela do usuário.");
            } else {
                result.setRiskLevel(RiskLevel.GREEN);
                result.setCategory(AnalysisResult.Category.GERAL_SEGURO);
                result.setExplanationTitle("ALERTA VERDE: ESTRUTURA NORMAL / NENHUMA AMEAÇA DETECTADA");
                result.setExplanationBody("VERIFICAÇÃO OK: O arquivo APK possui tamanho dentro do limite seguro, estrutura ZIP íntegra, assinatura digital X.509 reconhecida e permissões padrão para funcionamento. Nenhum padrão malicioso, carga oculta, impostor ou modificação (MOD) foi detectado.");
            }

        } catch (Exception e) {
            result.setRiskLevel(RiskLevel.YELLOW);
            result.setExplanationTitle("ALERTA AMARELO: Erro na análise do arquivo");
            result.setExplanationBody("Ocorreu uma exceção durante a verificação técnica do APK: " + e.getMessage());
            result.addTechnicalEvidence("Exceção na análise: " + e.getClass().getSimpleName());
        } finally {
            if (tempApkFile != null && tempApkFile.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tempApkFile.delete();
            }
        }

        result.addTechnicalEvidence("Modo atual: inspeção local/offline (tamanho até 250 MB, SHA-256 e permissões sensíveis) sem consulta externa de reputação de APK; verificação online em tempo real para APKs prevista para evoluções futuras do app.");
        populateOfflineSources(result);
        return result;
    }

    /**
     * FASE 2 & FASE 3: Inspeciona a integridade da estrutura ZIP, cargas ocultas, magic bytes, packers e realiza a extração controlada de URLs/IPs e carregadores dinâmicos.
     */
    private static void inspectZipStructureAndPayloads(File tempApkFile, AnalysisResult result, RiskTracker tracker, Set<String> assetAdultDomains) {
        if (tempApkFile == null || !tempApkFile.exists()) return;

        boolean hasAndroidManifest = false;
        boolean hasClassesDex = false;
        Set<String> seenEntries = new HashSet<>();
        Map<String, Integer> archCounts = new HashMap<>();

        int duplicateCount = 0;
        List<String> duplicateExamples = new ArrayList<>();

        int embeddedApkCount = 0;
        int secondaryDexCount = 0;
        int embeddedScriptCount = 0;
        int nonStandardLibCount = 0;
        int invalidElfLibCount = 0;

        String detectedPacker = null;

        // Coleções para FASE 3: Extração de URLs, IPs e Indicadores de Código
        Set<String> extractedHttpUrls = new LinkedHashSet<>();
        Set<String> extractedCertUrls = new LinkedHashSet<>();
        Set<String> extractedStandardSchemas = new LinkedHashSet<>();
        Set<String> extractedLiteralIps = new LinkedHashSet<>();
        Set<String> detectedLoaders = new LinkedHashSet<>();
        Set<String> detectedCommands = new LinkedHashSet<>();

        try (ZipFile zip = new ZipFile(tempApkFile)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();

            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                String nameLower = name.toLowerCase(Locale.US);

                // 1. Integridade ZIP: Zip Slip ("../" ou "..\\")
                if (name.contains("../") || name.contains("..\\")) {
                    tracker.addScore(3);
                    tracker.setModOrTampered(true);
                    result.addTechnicalEvidence("ANOMALIA ZIP CRÍTICA (Zip Slip): Entrada com caminho relativo perigoso ('" + name + "') que tenta sobrescrever arquivos fora do diretório de destino.");
                }

                // Entradas duplicadas
                if (!seenEntries.add(nameLower)) {
                    duplicateCount++;
                    if (duplicateExamples.size() < 8) {
                        duplicateExamples.add(name);
                    }
                }

                // Caracteres de controle ou barras invertidas em caminhos de entrada
                if (hasControlCharsOrBackslash(name)) {
                    tracker.addScore(1);
                    result.addTechnicalEvidence("ANOMALIA ZIP: Nome de entrada contém caracteres de controle ou barras invertidas ('" + name + "').");
                }

                // Taxas de compressão anômalas (Zip Bomb)
                long compressedSize = entry.getCompressedSize();
                long uncompressedSize = entry.getSize();
                if (compressedSize > 0 && uncompressedSize > 50_000_000L) {
                    double ratio = (double) uncompressedSize / compressedSize;
                    if (ratio > 100.0) {
                        tracker.addScore(2);
                        result.addTechnicalEvidence("ANOMALIA ZIP (Taxa de Compressão): Entrada '" + name + "' apresenta taxa de compressão de " + String.format(Locale.US, "%.1f", ratio) + ":1 (descompactado: " + FileSizeUtil.formatFileSize(uncompressedSize) + ").");
                    }
                }

                // Presença de arquivos obrigatórios
                if ("AndroidManifest.xml".equalsIgnoreCase(name)) {
                    hasAndroidManifest = true;
                }
                if ("classes.dex".equalsIgnoreCase(name) || (nameLower.startsWith("classes") && nameLower.endsWith(".dex"))) {
                    hasClassesDex = true;
                }

                // Cargas ocultas: .apk, .xapk, .apks, .aab embutidos ou arquivos compactados (.zip)
                if (nameLower.endsWith(".apk") || nameLower.endsWith(".xapk") || nameLower.endsWith(".apks") || nameLower.endsWith(".aab") || nameLower.endsWith(".zip")) {
                    if (!"AndroidManifest.xml".equalsIgnoreCase(name)) {
                        boolean hasApkStruct = entryHasApkStructure(zip, entry);
                        if (hasApkStruct || nameLower.endsWith(".apk")) {
                            embeddedApkCount++;
                            result.addTechnicalEvidence("CARGA OCULTA: Pacote de aplicativo embutido (APK) ('" + name + "') encontrado dentro do arquivo.");
                        } else {
                            result.addTechnicalEvidence("CARGA OCULTA: Arquivo compactado (ZIP) ('" + name + "') encontrado dentro do APK.");
                        }
                    }
                }

                // DEX secundário fora da raiz
                if (nameLower.endsWith(".dex") && !nameLower.matches("classes\\d*\\.dex")) {
                    secondaryDexCount++;
                    result.addTechnicalEvidence("CARGA OCULTA (DEX SECUNDÁRIO): Arquivo executável (.dex) localizado fora da raiz do pacote ('" + name + "').");
                }

                // Scripts e binários (.sh, .elf, .jar, .py, .lua, .exe)
                if (nameLower.endsWith(".sh") || nameLower.endsWith(".elf") || (nameLower.endsWith(".jar") && !nameLower.startsWith("meta-inf/")) || nameLower.endsWith(".py") || nameLower.endsWith(".lua") || nameLower.endsWith(".exe")) {
                    boolean isGraphicShaderOrEffect = nameLower.endsWith(".sh") && (
                            nameLower.contains("shader") || nameLower.contains("glsl") || nameLower.contains("assets/shaders/") ||
                            nameLower.contains("res/raw/") || nameLower.contains("effects/") || nameLower.contains("graphics/") ||
                            nameLower.contains("vulkan") || nameLower.contains("opengl") || nameLower.contains("materials/")
                    );
                    if (isGraphicShaderOrEffect) {
                        result.addTechnicalEvidence("RECURSO GRÁFICO INTERNO: Shader/efeito gráfico ('" + name + "') identificado em pasta de recursos visuais.");
                    } else {
                        embeddedScriptCount++;
                        result.addTechnicalEvidence("ARQUIVO EXECUTÁVEL/SCRIPT EMBUTIDO: Encontrado script ou executável ('" + name + "') em pasta interna do app.");
                    }
                }

                // Bibliotecas nativas (.so) e Arquiteturas
                if (nameLower.endsWith(".so")) {
                    if (nameLower.startsWith("lib/")) {
                        String[] parts = name.split("/");
                        if (parts.length >= 3) {
                            String arch = parts[1];
                            archCounts.put(arch, archCounts.getOrDefault(arch, 0) + 1);
                        }
                    } else {
                        nonStandardLibCount++;
                        result.addTechnicalEvidence("BIBLIOTECA NATIVA EM PASTA INCOMUM: Arquivo .so ('" + name + "') localizado fora do diretório padrão 'lib/'.");
                    }

                    // Nomes curtos/anômalos
                    String fileNameOnly = name.substring(name.lastIndexOf('/') + 1);
                    if (fileNameOnly.length() <= 5 && !fileNameOnly.equals("lib.so")) {
                        result.addTechnicalEvidence("BIBLIOTECA COM NOME ANÔMALO: Arquivo .so com nome extremamente curto/anômalo ('" + fileNameOnly + "').");
                    }

                    // Leitura do cabeçalho ELF (\x7fELF)
                    try (InputStream is = zip.getInputStream(entry)) {
                        byte[] header = new byte[4];
                        int read = is.read(header);
                        if (read == 4) {
                            if (header[0] != 0x7f || header[1] != 'E' || header[2] != 'L' || header[3] != 'F') {
                                invalidElfLibCount++;
                                result.addTechnicalEvidence("BIBLIOTECA CORROMPIDA/MASCARADA: O arquivo '" + name + "' possui extensão .so, mas não contém o cabeçalho executável ELF válido (\\x7fELF).");
                            }
                        }
                    } catch (Exception ignored) {
                    }
                }

                // Assinaturas de Packers / Protetores
                String packerName = checkPackerSignatures(nameLower);
                if (packerName != null && detectedPacker == null) {
                    detectedPacker = packerName;
                    result.addTechnicalEvidence("PROTEÇÃO/PACKER DETECTADO: Assinatura de empacotador/protetor de código (" + packerName + ") identificada no arquivo '" + name + "'.");
                }

                // Inspeção de Magic Bytes em entradas sensíveis
                inspectEntryMagicBytes(zip, entry, result, tracker);

                // Inspeção de Network Security Config em res/xml/
                if (nameLower.startsWith("res/xml/") && nameLower.contains("network_security")) {
                    inspectNetworkSecurityConfigXml(zip, entry, result, tracker);
                }

                // FASE 3: Extração de URLs, IPs e Indicadores de Código em arquivos primários (.dex, AndroidManifest.xml, assets, res/xml)
                boolean isCodeOrTextEntry = nameLower.endsWith(".dex") || "AndroidManifest.xml".equalsIgnoreCase(name) ||
                        nameLower.startsWith("assets/") || nameLower.startsWith("res/xml/");
                if (isCodeOrTextEntry && !entry.isDirectory() && entry.getSize() > 0) {
                    try (InputStream is = zip.getInputStream(entry)) {
                        scanStreamContentForPhase3(is, extractedHttpUrls, extractedCertUrls, extractedStandardSchemas, extractedLiteralIps, detectedLoaders, detectedCommands);
                    } catch (Exception ignored) {
                    }
                }
            }

            // Processamento de Entradas Duplicadas no ZIP (Resumo Conciso se > 8)
            if (duplicateCount > 0) {
                tracker.addScore(2);
                if (duplicateCount <= 8) {
                    for (String ex : duplicateExamples) {
                        result.addTechnicalEvidence("ANOMALIA ZIP: Entrada duplicada encontrada no pacote ('" + ex + "'). Técnica atípica para evasão de análise.");
                    }
                } else {
                    for (String ex : duplicateExamples) {
                        result.addTechnicalEvidence("ANOMALIA ZIP: Entrada duplicada no pacote ('" + ex + "').");
                    }
                    result.addTechnicalEvidence("ANOMALIA ZIP (RESUMO DUPLICATAS): Foram identificadas " + duplicateCount + " entradas duplicadas no total (evasão de análise). Exibidos os primeiros 8 exemplos para concisão.");
                }
            }

            // Validação da estrutura mínima de APK
            if (!hasAndroidManifest || !hasClassesDex) {
                tracker.addScore(3);
                tracker.setModOrTampered(true);
                result.addTechnicalEvidence("ESTRUTURA INVÁLIDA CRÍTICA: O arquivo APK não contém os componentes mínimos obrigatórios (" +
                        (!hasAndroidManifest ? "AndroidManifest.xml ausente; " : "") +
                        (!hasClassesDex ? "classes.dex ausente" : "") + ").");
            }

            // Contabilização de Bibliotecas e Arquiteturas
            if (!archCounts.isEmpty()) {
                StringBuilder archSb = new StringBuilder("ARQUITETURAS NATIVAS (.so): ");
                for (Map.Entry<String, Integer> e : archCounts.entrySet()) {
                    archSb.append(e.getKey()).append(" (").append(e.getValue()).append(" libs), ");
                }
                if (archSb.length() > 2) {
                    archSb.setLength(archSb.length() - 2);
                }
                result.addTechnicalEvidence(archSb.toString());
            }

            if (embeddedApkCount > 0) tracker.addScore(2);
            if (secondaryDexCount > 0) tracker.addScore(2);
            if (embeddedScriptCount > 0) tracker.addScore(2);
            if (nonStandardLibCount > 0) tracker.addScore(1);
            if (invalidElfLibCount > 0) tracker.addScore(2);
            if (detectedPacker != null) tracker.addScore(2);

            // FASE 3: CONSOLIDAR E CRUZAR OFFLINE AS URLS E IPS EXTRAÍDOS
            if (!extractedHttpUrls.isEmpty()) {
                tracker.addScore(1);
                int count = extractedHttpUrls.size();
                String countMsg = (count == 1) ?
                        "Identificado 1 endereço HTTP sem criptografia no código/recursos do APK." :
                        "Identificados " + count + " endereços HTTP sem criptografia no código/recursos do APK.";
                result.addTechnicalEvidence("EXTRAÇÃO DE URLS HTTP (Sem HTTPS): " + countMsg);
                for (String url : extractedHttpUrls) {
                    String host = UrlAnalyzer.extractHost(url);
                    result.addTechnicalEvidence("  • URL HTTP: " + url);

                    // Cruzamento offline com lista local de domínios adultos (adult_domains.txt)
                    if (assetAdultDomains != null && assetAdultDomains.contains(host.toLowerCase(Locale.US))) {
                        tracker.addScore(2);
                        result.addTechnicalEvidence("CRUZAMENTO OFFLINE: O domínio de CONTEÚDO ADULTO ('" + host + "') foi identificado no código interno do APK.");
                    }

                    // Cruzamento offline com marcas/domínios de engenharia social (deceptive lookalike)
                    if (UrlAnalyzer.checkDeceptiveOrLookalikeTarget(host)) {
                        tracker.addScore(3);
                        tracker.setModOrTampered(true);
                        result.addTechnicalEvidence("CRUZAMENTO OFFLINE (DOMÍNIO SUSPEITO EMBUTIDO): O APK contém referência interna para o domínio de engenharia social/golpe ('" + host + "').");
                    }
                }
            }

            if (!extractedCertUrls.isEmpty()) {
                int count = extractedCertUrls.size();
                String countMsg = (count == 1) ?
                        "Identificado 1 endereço de infraestrutura de certificados/revogação (CRL/OCSP) separado para auditoria." :
                        "Identificados " + count + " endereços de infraestrutura de certificados/revogação (CRL/OCSP) separados para auditoria.";
                result.addTechnicalEvidence("INFRAESTRUTURA DE CERTIFICADOS (CRL/OCSP): " + countMsg);
            }

            if (!extractedStandardSchemas.isEmpty()) {
                int count = extractedStandardSchemas.size();
                String countMsg = (count == 1) ?
                        "Identificado 1 schema padrão XML/Android (ex.: schemas.android.com, w3.org, purl.org/dc) separado de URLs de risco." :
                        "Identificados " + count + " schemas padrão XML/Android (ex.: schemas.android.com, w3.org, purl.org/dc) separados de URLs de risco.";
                result.addTechnicalEvidence("SCHEMAS PADRÃO DO SISTEMA: " + countMsg);
            }

            if (!extractedLiteralIps.isEmpty()) {
                tracker.addScore(1);
                int count = extractedLiteralIps.size();
                String countMsg = (count == 1) ?
                        "Identificado 1 endereço IP literal público no código do APK: " :
                        "Identificados " + count + " endereços IP literais públicos no código do APK: ";
                result.addTechnicalEvidence("EXTRAÇÃO DE IP LITERAL: " + countMsg + extractedLiteralIps);
            }

            if (!detectedLoaders.isEmpty()) {
                tracker.addScore(2);
                result.addTechnicalEvidence("CARREGAMENTO DINÂMICO DE CÓDIGO: Identificadas referências a carregadores dinâmicos de bytecode (" + detectedLoaders + "). Recurso que permite carregar executáveis de fontes externas em tempo de execução.");
            }

            if (!detectedCommands.isEmpty()) {
                tracker.addScore(2);
                result.addTechnicalEvidence("EXECUÇÃO DE COMANDOS EXTERNOS: Identificadas referências a execução de comandos nativos do sistema/shell (" + detectedCommands + ").");
            }

            // Verificação de Poluição de Anúncios no APK
            for (String url : extractedHttpUrls) {
                String lowerUrl = url.toLowerCase(Locale.US);
                if (lowerUrl.contains("popads") || lowerUrl.contains("adsterra") || lowerUrl.contains("doubleclick") ||
                    lowerUrl.contains("exoclick") || lowerUrl.contains("juicyads") || lowerUrl.contains("propellerads") ||
                    lowerUrl.contains("clickadu") || lowerUrl.contains("adservice") || lowerUrl.contains("popunder")) {
                    result.setAdPollutionObservation("⚠️ Observação sobre anúncios: O aplicativo contém integração ou referências a redes de exibição de anúncios ou pop-ups.");
                    result.addTechnicalEvidence("POLUIÇÃO DE ANÚNCIOS (LOG TÉCNICO): Identificada referência a rede de anúncios no código do APK: " + url);
                    break;
                }
            }

        } catch (Exception e) {
            result.addTechnicalEvidence("ATENÇÃO: Exceção ao inspecionar a estrutura interna ZIP do APK: " + e.getMessage());
        }
    }

    /**
     * FASE 3: Lê o fluxo de dados de entradas de código/recursos e extrai URLs HTTP, IPs literais, ClassLoaders e comandos.
     */
    private static void scanStreamContentForPhase3(InputStream is, Set<String> extractedHttpUrls, Set<String> extractedCertUrls, Set<String> extractedStandardSchemas, Set<String> extractedLiteralIps, Set<String> detectedLoaders, Set<String> detectedCommands) {
        try {
            byte[] buffer = new byte[131072]; // Lê até 128KB por fluxo
            int read = is.read(buffer);
            if (read <= 0) return;

            String text = new String(buffer, 0, read, StandardCharsets.ISO_8859_1);
            String textLower = text.toLowerCase(Locale.US);

            // 1. Extração e limpeza de URLs HTTP sem criptografia
            Matcher httpMatcher = HTTP_URL_PATTERN.matcher(text);
            while (httpMatcher.find() && (extractedHttpUrls.size() + extractedCertUrls.size() + extractedStandardSchemas.size()) < 50) {
                String rawUrl = httpMatcher.group();
                String cleanUrl = cleanExtractedUrl(rawUrl);
                if (cleanUrl.length() >= 10 && cleanUrl.toLowerCase(Locale.US).startsWith("http://")) {
                    if (isStandardSchemaDomain(cleanUrl)) {
                        extractedStandardSchemas.add(cleanUrl);
                    } else if (isCertOrCrlUrl(cleanUrl)) {
                        extractedCertUrls.add(cleanUrl);
                    } else if (isFontOrTypeUrl(cleanUrl)) {
                        extractedStandardSchemas.add(cleanUrl);
                    } else {
                        extractedHttpUrls.add(cleanUrl);
                    }
                }
            }

            // 2. Extração de IPs literais IPv4 válidos (0 a 255)
            Matcher ipMatcher = LITERAL_IP_PATTERN.matcher(text);
            while (ipMatcher.find() && extractedLiteralIps.size() < 15) {
                String ip = ipMatcher.group();
                if (isValidIpv4(ip) && !isPrivateOrStandardIp(ip)) {
                    extractedLiteralIps.add(ip);
                }
            }

            // 3. Carregadores Dinâmicos de Código
            if (text.contains("DexClassLoader")) detectedLoaders.add("DexClassLoader");
            if (text.contains("InMemoryDexClassLoader")) detectedLoaders.add("InMemoryDexClassLoader");
            if (text.contains("PathClassLoader")) detectedLoaders.add("PathClassLoader");
            if (text.contains("DelegateLastClassLoader")) detectedLoaders.add("DelegateLastClassLoader");

            // 4. Execução de Comandos / ProcessBuilder / Shell
            if (text.contains("Runtime.getRuntime().exec") || text.contains("getRuntime().exec")) detectedCommands.add("Runtime.exec");
            if (text.contains("ProcessBuilder")) detectedCommands.add("ProcessBuilder");
            if (textLower.contains("/system/bin/sh") || textLower.contains("/system/xbin/su") || text.contains("su -c")) detectedCommands.add("su / shell exec");

        } catch (Exception ignored) {
        }
    }

    public static boolean isCertOrCrlUrl(String urlOrHost) {
        if (urlOrHost == null || urlOrHost.trim().isEmpty()) return false;
        String lower = urlOrHost.toLowerCase(Locale.US);
        return lower.contains(".crl") || lower.contains(".crt") || lower.contains(".cer") ||
                lower.contains("ocsp") || lower.contains("cacerts") || lower.contains("verisign") ||
                lower.contains("digicert") || lower.contains("letsencrypt") || lower.contains("globalsign") ||
                lower.contains("godaddy") || lower.contains("sectigo") || lower.contains("usertrust") ||
                lower.contains("entrust") || lower.contains("comodo") || lower.contains("comodoca") ||
                lower.contains("symauth") || lower.contains("symcb") || lower.contains("thawte") ||
                lower.contains("geotrust") || lower.contains("identrust") || lower.contains("pki") ||
                lower.contains("cert") || lower.contains("certificat");
    }

    public static boolean isFontOrTypeUrl(String urlOrHost) {
        if (urlOrHost == null || urlOrHost.trim().isEmpty()) return false;
        String lower = urlOrHost.toLowerCase(Locale.US);
        return lower.contains("fonts.gstatic.com") || lower.contains("fonts.googleapis.com") ||
                lower.contains("use.typekit.net") || lower.contains("typography.com") ||
                lower.contains(".ttf") || lower.contains(".woff") || lower.contains(".otf") || lower.contains(".eot");
    }

    private static String cleanExtractedUrl(String rawUrl) {
        if (rawUrl == null) return "";
        String clean = rawUrl;
        int secondScheme = clean.toLowerCase(Locale.US).indexOf("http", 4);
        if (secondScheme > 0) {
            clean = clean.substring(0, secondScheme);
        }
        int httpsScheme = clean.toLowerCase(Locale.US).indexOf("https", 4);
        if (httpsScheme > 0) {
            clean = clean.substring(0, httpsScheme);
        }
        String lower = clean.toLowerCase(Locale.US);
        String[] gluedWords = {"copyright", "this", "all", "rights", "reserved", "licensed", "license", "see", "for", "xmlns", "www"};
        for (String word : gluedWords) {
            int wordIdx = lower.lastIndexOf(word);
            if (wordIdx > 10) {
                clean = clean.substring(0, wordIdx);
                lower = clean.toLowerCase(Locale.US);
            }
        }
        while (!clean.isEmpty()) {
            char last = clean.charAt(clean.length() - 1);
            if (last == '.' || last == ',' || last == ';' || last == ':' || last == '!' || last == '?' ||
                last == ')' || last == ']' || last == '>' || last == '"' || last == '\'' || last == '\\' ||
                last <= 32 || last >= 127) {
                clean = clean.substring(0, clean.length() - 1);
            } else {
                break;
            }
        }
        return clean;
    }

    private static boolean entryHasApkStructure(ZipFile zip, ZipEntry entry) {
        if (zip == null || entry == null || entry.isDirectory() || entry.getSize() < 30) return false;
        try (InputStream is = zip.getInputStream(entry)) {
            byte[] buf = new byte[65536];
            int read = is.read(buf);
            if (read > 0) {
                String text = new String(buf, 0, read, StandardCharsets.ISO_8859_1);
                return text.contains("AndroidManifest.xml") || text.contains("classes.dex");
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    private static boolean isPrivateOrStandardIp(String ip) {
        if (ip == null || ip.trim().isEmpty()) return true;
        String cleanIp = ip.trim();
        if (cleanIp.startsWith("127.") || cleanIp.startsWith("10.") || cleanIp.startsWith("169.254.") || cleanIp.equals("0.0.0.0") || cleanIp.equals("255.255.255.255")) return true;
        if (cleanIp.equals("10.0.2.2") || cleanIp.equals("10.0.2.15") || cleanIp.equals("1.1.1.1") || cleanIp.equals("8.8.8.8") || cleanIp.equals("8.8.4.4")) return true;
        if (cleanIp.startsWith("192.168.")) return true;
        if (cleanIp.startsWith("172.")) {
            try {
                String[] parts = cleanIp.split("\\.");
                if (parts.length >= 2) {
                    int second = Integer.parseInt(parts[1]);
                    if (second >= 16 && second <= 31) return true;
                }
            } catch (Exception ignored) {}
        }
        if (cleanIp.startsWith("224.") || cleanIp.startsWith("239.") || cleanIp.startsWith("192.0.2.") || cleanIp.startsWith("198.51.100.") || cleanIp.startsWith("203.0.113.")) return true;
        return false;
    }

    private static boolean isStandardSchemaDomain(String urlOrHost) {
        if (urlOrHost == null || urlOrHost.trim().isEmpty()) return true;
        String lower = urlOrHost.toLowerCase(Locale.US);
        return lower.contains("schemas.android.com") ||
                lower.contains("w3.org") ||
                lower.contains("purl.org") ||
                lower.contains("schemas.xmlsoap.org") ||
                lower.contains("schema.org") ||
                lower.contains("xmlns.com") ||
                lower.contains("ns.adobe.com") ||
                lower.contains("json.org") ||
                lower.contains("apache.org") ||
                lower.contains("android.com") ||
                lower.contains("googlesource.com") ||
                lower.contains("localhost") ||
                lower.contains("example.com") ||
                lower.contains("google.com") ||
                lower.contains("googleapis.com") ||
                lower.contains("gstatic.com") ||
                lower.contains("github.com") ||
                lower.contains("githubusercontent.com") ||
                lower.contains("facebook.com") ||
                lower.contains("instagram.com") ||
                lower.contains("whatsapp.com") ||
                lower.contains("whatsapp.net");
    }

    /**
     * Inspeção de Magic Bytes para detectar arquivos executáveis mascarados com extensões de imagem/mídia ou sem extensão.
     */
    private static void inspectEntryMagicBytes(ZipFile zip, ZipEntry entry, AnalysisResult result, RiskTracker tracker) {
        String name = entry.getName();
        String nameLower = name.toLowerCase(Locale.US);

        boolean shouldInspect = nameLower.startsWith("assets/") || nameLower.startsWith("res/raw/") ||
                nameLower.endsWith(".png") || nameLower.endsWith(".jpg") || nameLower.endsWith(".jpeg") ||
                nameLower.endsWith(".mp3") || nameLower.endsWith(".dat") || nameLower.endsWith(".bin") ||
                nameLower.endsWith(".asset") || !name.contains(".");

        if (!shouldInspect || entry.isDirectory() || entry.getSize() < 4) return;

        try (InputStream is = zip.getInputStream(entry)) {
            byte[] magic = new byte[8];
            int read = is.read(magic);
            if (read >= 4) {
                // PK\x03\x04 (ZIP/APK)
                boolean isZipMagic = (magic[0] == 0x50 && magic[1] == 0x4b && magic[2] == 0x03 && magic[3] == 0x04);
                // dex\n (0x64 0x65 0x78 0x0a) ou dey\n (0x64 0x65 0x79 0x0a)
                boolean isDexMagic = (magic[0] == 0x64 && magic[1] == 0x65 && (magic[2] == 0x78 || magic[2] == 0x79) && magic[3] == 0x0a);
                // \x7fELF (0x7f 0x45 0x4c 0x46)
                boolean isElfMagic = (magic[0] == 0x7f && magic[1] == 0x45 && magic[2] == 0x4c && magic[3] == 0x46);
                // #! (0x23 0x21)
                boolean isScriptMagic = (magic[0] == 0x23 && magic[1] == 0x21);

                if (isZipMagic) {
                    if (!nameLower.endsWith(".apk") && !nameLower.endsWith(".zip") && !nameLower.endsWith(".xapk") && !nameLower.endsWith(".apks") && !nameLower.endsWith(".jar")) {
                        tracker.addScore(3);
                        tracker.setModOrTampered(true);
                        boolean hasApkStruct = entryHasApkStructure(zip, entry);
                        if (hasApkStruct) {
                            result.addTechnicalEvidence("CARGA MASCARADA (APK EMBUTIDO EM MÍDIA): O arquivo '" + name + "' possui extensão não executável, mas seus magic bytes (PK\\x03\\x04) e estrutura interna (AndroidManifest.xml/classes.dex) indicam ser um APK embutido oculto.");
                        } else {
                            result.addTechnicalEvidence("CARGA MASCARADA (ARQUIVO COMPACTADO ZIP EM MÍDIA): O arquivo '" + name + "' possui extensão não executável, mas seus magic bytes (PK\\x03\\x04) indicam ser um arquivo compactado (ZIP) oculto.");
                        }
                    }
                } else if (isDexMagic) {
                    if (!nameLower.endsWith(".dex")) {
                        tracker.addScore(3);
                        tracker.setModOrTampered(true);
                        result.addTechnicalEvidence("CARGA MASCARADA (DEX OCULTO): O arquivo '" + name + "' tem extensão não executável, mas contém cabeçalho de código Android DEX/ODEX (dex\\n).");
                    }
                } else if (isElfMagic) {
                    if (!nameLower.endsWith(".so")) {
                        tracker.addScore(3);
                        tracker.setModOrTampered(true);
                        result.addTechnicalEvidence("CARGA MASCARADA (EXECUTÁVEL ELF OCULTO): O arquivo '" + name + "' está disfarçado em pasta/extensão interna, mas é um executável binário ELF (\\x7fELF).");
                    }
                } else if (isScriptMagic) {
                    tracker.addScore(2);
                    result.addTechnicalEvidence("SCRIPT EMBUTIDO: O arquivo '" + name + "' contém cabeçalho de script executável (#!).");
                }
            }
        } catch (Exception ignored) {
        }
    }

    private static String checkPackerSignatures(String nameLower) {
        if (nameLower.contains("jiagu") || nameLower.contains("com.qihoo")) return "Jiagu (Qihoo 360)";
        if (nameLower.contains("dexhelper")) return "DexHelper";
        if (nameLower.contains("secneo") || nameLower.contains("secshell")) return "SecNeo";
        if (nameLower.contains("ijiami")) return "Ijiami";
        if (nameLower.contains("txshell") || nameLower.contains("tup.so") || nameLower.contains("stubshell")) return "Legu / Tencent Shell";
        if (nameLower.contains("baiduprotect")) return "Baidu Protect";
        if (nameLower.contains("secexe") || nameLower.contains("secmain") || nameLower.contains("bangcle")) return "Bangcle";
        if (nameLower.contains("apkprotect")) return "APKProtect";
        if (nameLower.contains("mobisec") || nameLower.contains("alipay")) return "AliPay Protect";
        return null;
    }

    private static void inspectNetworkSecurityConfigXml(ZipFile zip, ZipEntry entry, AnalysisResult result, RiskTracker tracker) {
        try (InputStream is = zip.getInputStream(entry)) {
            byte[] buffer = new byte[(int) Math.min(entry.getSize(), 16384)];
            int read = is.read(buffer);
            if (read > 0) {
                String content = new String(buffer, 0, read, StandardCharsets.UTF_8).toLowerCase(Locale.US);
                boolean allowsUserCerts = content.contains("src=\"user\"") || content.contains("src='user'") || content.contains("<certificates src=\"user\"") || content.contains("<certificates src='user'");
                boolean allowsCleartext = content.contains("cleartexttrafficpermitted=\"true\"") || content.contains("cleartexttrafficpermitted='true'");

                if (allowsUserCerts || allowsCleartext) {
                    tracker.addScore(1);
                    result.addTechnicalEvidence("SEGURANÇA DE REDE (Network Security Config): Configuração XML (" + entry.getName() + ") autoriza certificados instalados pelo usuário (src=\"user\") ou tráfego HTTP em texto claro.");
                }
            }
        } catch (Exception ignored) {
        }
    }

    /**
     * FASE 2: Inspeciona flags do manifesto (debuggable, allowBackup, targetSdk), componentes exportados e receptores de alta prioridade.
     */
    private static void inspectManifestAndComponents(PackageInfo pi, File tempApkFile, AnalysisResult result, RiskTracker tracker) {
        if (pi == null) return;

        if (pi.applicationInfo != null) {
            int targetSdk = pi.applicationInfo.targetSdkVersion;
            result.addTechnicalEvidence("targetSdkVersion: " + targetSdk);
            if (targetSdk < 29) {
                tracker.addScore(1);
                result.addTechnicalEvidence("VERSÃO ALVO DEFASADA: targetSdkVersion = " + targetSdk + ". Apps direcionados a versões antigas do Android contornam restrições modernas de privacidade e permissões em tempo de execução.");
            }

            int flags = pi.applicationInfo.flags;
            boolean isDebuggable = (flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
            boolean isAllowBackup = (flags & ApplicationInfo.FLAG_ALLOW_BACKUP) != 0;

            if (isDebuggable) {
                tracker.addScore(1);
                result.addTechnicalEvidence("CONFIGURAÇÃO DE MANIFESTO: android:debuggable=true ativado no manifesto. Permite depuração e inspeção externa de memória.");
            }

            if (isAllowBackup && tracker.hasSensitivePermissions()) {
                tracker.addScore(1);
                result.addTechnicalEvidence("CONFIGURAÇÃO DE MANIFESTO: android:allowBackup=true ativado em app com permissões sensíveis. Permite extração de dados locais via backup ADB.");
            }
        }

        inspectBinaryManifestFile(tempApkFile, result, tracker);

        int exportedCount = 0;
        int highPriorityReceivers = 0;

        if (pi.activities != null) {
            for (ActivityInfo act : pi.activities) {
                if (act.exported && act.permission == null) {
                    exportedCount++;
                }
            }
        }

        if (pi.services != null) {
            for (ServiceInfo srv : pi.services) {
                if (srv.exported && srv.permission == null) {
                    exportedCount++;
                }
            }
        }

        if (pi.receivers != null) {
            for (ActivityInfo rcv : pi.receivers) {
                if (rcv.exported && rcv.permission == null) {
                    exportedCount++;
                }
                if (rcv.name != null && (rcv.name.toLowerCase(Locale.US).contains("boot") || rcv.name.toLowerCase(Locale.US).contains("sms") || rcv.name.toLowerCase(Locale.US).contains("call"))) {
                    highPriorityReceivers++;
                }
            }
        }

        tracker.setExportedUnprotectedCount(exportedCount);

        if (exportedCount > 0) {
            boolean isWeakOrUnknownSig = tracker.isSelfSignedOrUnknownCert() || tracker.hasLegacyV1Only();
            boolean isKnownIssuer = tracker.isCertValidAndKnownIssuer();
            boolean isHighExposure = exportedCount >= 6 || (exportedCount >= 3 && !isKnownIssuer);

            if (isWeakOrUnknownSig || isHighExposure) {
                tracker.addScore(2);
                result.addTechnicalEvidence("COMPONENTES EXPORTADOS SEM PROTEÇÃO (ALTO RISCO): Identificados " + exportedCount + " componentes exportados sem permissão em pacote com " + (isWeakOrUnknownSig ? "assinatura não confirmada/autofirmada/legada" : "exposição elevada de componentes") + ". Superfície potencial de ataque.");
            } else if (isKnownIssuer) {
                tracker.addScore(1);
                result.addTechnicalEvidence("COMPONENTES EXPORTADOS SEM PROTEÇÃO (AVISO MODERADO): Identificados " + exportedCount + " componentes (Activities/Services/Receivers) exportados em pacote com certificado X.509 válido de emissor conhecido. Superfície de integração com outras aplicações.");
            } else {
                tracker.addScore(1);
                result.addTechnicalEvidence("COMPONENTES EXPORTADOS SEM PROTEÇÃO: Identificados " + exportedCount + " componentes (Activities/Services/Receivers) exportados (exported=true) sem exigência de permissão de acesso.");
            }
        }

        if (highPriorityReceivers > 0) {
            result.addTechnicalEvidence("RECEIVERS DE ALTA PRIORIDADE: Registrados " + highPriorityReceivers + " receivers para eventos de inicialização, SMS ou chamadas.");
        }
    }

    private static void inspectBinaryManifestFile(File tempApkFile, AnalysisResult result, RiskTracker tracker) {
        if (tempApkFile == null || !tempApkFile.exists()) return;

        try (ZipFile zip = new ZipFile(tempApkFile)) {
            ZipEntry manifestEntry = zip.getEntry("AndroidManifest.xml");
            if (manifestEntry != null) {
                try (InputStream is = zip.getInputStream(manifestEntry)) {
                    byte[] buffer = new byte[(int) Math.min(manifestEntry.getSize(), 65536)];
                    int read = is.read(buffer);
                    if (read > 0) {
                        String manifestText = new String(buffer, 0, read, StandardCharsets.UTF_8).toLowerCase(Locale.US);
                        String cleanManifestText = manifestText.replace("\0", "");

                        boolean hasLauncher = cleanManifestText.contains("android.intent.category.launcher") || cleanManifestText.contains("category.launcher");
                        boolean hasActivityAlias = cleanManifestText.contains("activity-alias");
                        boolean hasCleartext = cleanManifestText.contains("usescleartexttraffic") || cleanManifestText.contains("cleartexttrafficpermitted");

                        if (!hasLauncher) {
                            if (tracker.isCertValidAndKnownIssuer()) {
                                result.addTechnicalEvidence("COMPONENTE SEM LAUNCHER (AVISO MODERADO/INFORMATIVO): O manifesto não declara categoria LAUNCHER. Como possui assinatura X.509 válida de emissor conhecido, trata-se de um serviço auxiliar, módulo ou widget legítimo, e não de um app oculto malicioso.");
                            } else {
                                tracker.addScore(1);
                                result.addTechnicalEvidence("COMPONENTE SEM LAUNCHER (ALERTA): O manifesto não declara categoria LAUNCHER. Pode ser um serviço auxiliar/widget ou app oculto sem ícone na gaveta.");
                            }
                        }

                        if (hasActivityAlias) {
                            result.addTechnicalEvidence("MÚLTIPLOS ACTIVITY-ALIAS: Manifesto contém definições de activity-alias (recurso por vezes utilizado para alterar ícones dinamicamente).");
                        }

                        if (hasCleartext) {
                            tracker.addScore(1);
                            result.addTechnicalEvidence("SEGURANÇA DE REDE: android:usesCleartextTraffic=true (Tráfego HTTP sem criptografia permitido no manifesto).");
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }
    }

    private static boolean hasControlCharsOrBackslash(String str) {
        if (str == null) return false;
        for (int i = 0; i < str.length(); i++) {
            char c = str.charAt(i);
            if ((c < 32 && c != '\n' && c != '\r') || c == '\\') {
                return true;
            }
        }
        return false;
    }

    /**
     * Inspeciona certificados X.509, validade, algoritmos, chaves de depuração e esquemas v1 vs v2/v3/v4.
     */
    private static void inspectCertificatesAndSignatures(PackageInfo pi, File tempApkFile, AnalysisResult result, RiskTracker tracker, boolean isKnownPopularApp) {
        Signature[] signatures = null;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && pi.signingInfo != null) {
            signatures = pi.signingInfo.getApkContentsSigners();
        } else {
            signatures = pi.signatures;
        }

        if (signatures == null || signatures.length == 0) {
            result.addTechnicalEvidence("ESTRUTURA/ASSINATURA CRÍTICA: Nenhuma assinatura digital válida foi identificada no arquivo APK.");
            tracker.addScore(3);
            tracker.setModOrTampered(true);
            tracker.setSelfSignedOrUnknownCert(true);
            return;
        }

        if (signatures.length > 1 || (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && pi.signingInfo != null && pi.signingInfo.hasMultipleSigners())) {
            result.addTechnicalEvidence("MÚLTIPLOS CERTIFICADOS: O pacote APK é assinado por " + signatures.length + " certificados digitais simultaneamente.");
            tracker.addScore(1);
        }

        SignatureSchemeResult schemeResult = checkSignatureSchemes(tempApkFile);
        if (schemeResult.hasV1 && !schemeResult.hasV2V3V4) {
            tracker.setHasLegacyV1Only(true);
            tracker.addScore(1);
            result.addTechnicalEvidence("ESQUEMA DE ASSINATURA (RISCO ESTRUTURAL): Assinatura v1 legada (JAR signing) sem assinaturas modernas v2/v3/v4. Pacotes modernos sem v2/v3 possuem proteção reduzida contra alterações no APK (vulnerabilidade Janus).");
        } else if (schemeResult.hasV2V3V4) {
            tracker.setHasModernSignature(true);
            result.addTechnicalEvidence("ESQUEMA DE ASSINATURA: Presença de esquema de assinatura moderna v2/v3/v4 identificada no pacote APK.");
        }

        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            Date now = new Date();

            for (int i = 0; i < signatures.length; i++) {
                Signature sig = signatures[i];
                byte[] rawCert = sig.toByteArray();
                X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(rawCert));

                String issuer = cert.getIssuerX500Principal().getName();
                String subject = cert.getSubjectX500Principal().getName();
                Date notBefore = cert.getNotBefore();
                Date notAfter = cert.getNotAfter();
                String certSha256 = calculateBytesSha256(cert.getEncoded());

                result.addTechnicalEvidence("CERTIFICADO X.509 [" + (i + 1) + "] - Emissor: " + issuer);
                result.addTechnicalEvidence("CERTIFICADO X.509 [" + (i + 1) + "] - Sujeito: " + subject);
                result.addTechnicalEvidence("CERTIFICADO X.509 [" + (i + 1) + "] - Fingerprint SHA-256: " + certSha256);
                result.addTechnicalEvidence("CERTIFICADO X.509 [" + (i + 1) + "] - Validade: De " + notBefore + " até " + notAfter);

                String issuerUpper = issuer.toUpperCase(Locale.US);
                String subjectUpper = subject.toUpperCase(Locale.US);

                boolean isDebugKey = issuerUpper.contains("ANDROID DEBUG") || issuerUpper.contains("CN=ANDROID DEBUG") ||
                        subjectUpper.contains("ANDROID DEBUG") || subjectUpper.contains("CN=ANDROID DEBUG") ||
                        issuerUpper.contains("TESTKEY") || subjectUpper.contains("TESTKEY") ||
                        issuerUpper.contains("AOSP") || subjectUpper.contains("AOSP") ||
                        (issuerUpper.contains("CN=ANDROID") && issuerUpper.contains("O=ANDROID"));

                if (isDebugKey) {
                    tracker.setSelfSignedOrUnknownCert(true);
                    if (isKnownPopularApp) {
                        tracker.addScore(3);
                        tracker.setModOrTampered(true);
                        result.addTechnicalEvidence("ADULTERAÇÃO CRÍTICA: O aplicativo declara ser um app oficial/conhecido, mas possui certificado de depuração (Android Debug Certificate / AOSP Test Key). Trata-se de um MOD ou clone adulterado!");
                    } else {
                        tracker.addScore(2);
                        tracker.setModOrTampered(true);
                        result.addTechnicalEvidence("ADULTERAÇÃO/TESTE: Assinado com Chave de Depuração / Teste (" + issuer + "). Aplicativos de produção legítimos não usam chaves de teste.");
                    }
                }

                PublicKey pk = cert.getPublicKey();
                String keyAlg = pk.getAlgorithm();
                int keySize = -1;
                if (pk instanceof RSAPublicKey) {
                    keySize = ((RSAPublicKey) pk).getModulus().bitLength();
                } else if (pk instanceof DSAPublicKey) {
                    keySize = ((DSAPublicKey) pk).getParams().getP().bitLength();
                }

                if (keySize > 0 && keySize < 2048) {
                    tracker.addScore(1);
                    result.addTechnicalEvidence("CHAVE FRACA: O certificado utiliza chave " + keyAlg + " de apenas " + keySize + " bits (inferior ao recomendado de 2048 bits).");
                }

                boolean isValidPeriod = true;
                if (now.before(notBefore)) {
                    isValidPeriod = false;
                    tracker.addScore(1);
                    result.addTechnicalEvidence("CERTIFICADO AINDA NÃO VÁLIDO: A data de início de validade do certificado (" + notBefore + ") é futura.");
                } else if (now.after(notAfter)) {
                    isValidPeriod = false;
                    tracker.addScore(1);
                    result.addTechnicalEvidence("CERTIFICADO EXPIRADO: O certificado expirou em " + notAfter + ".");
                }

                long durationMs = notAfter.getTime() - notBefore.getTime();
                long durationYears = durationMs / (1000L * 60 * 60 * 24 * 365);
                if (durationYears > 30) {
                    tracker.addScore(1);
                    result.addTechnicalEvidence("VALIDADE ANÔMALA: Certificado com período de validade de aproximadamente " + durationYears + " anos (datas anômalas de 30 a 100 anos são atípicas em apps comerciais).");
                }

                boolean isGenericIdentity = subjectUpper.contains("CN=UNKNOWN") || subjectUpper.contains("O=UNKNOWN") ||
                        subjectUpper.contains("CN=TEST") || subjectUpper.contains("C=XX") ||
                        subject.trim().isEmpty() || issuer.trim().isEmpty();

                if (isGenericIdentity) {
                    tracker.addScore(1);
                    result.addTechnicalEvidence("IDENTIDADE GENÉRICA: Os campos do certificado X.509 possuem identificação genérica ou vazia (" + subject + ").");
                }

                String sigAlg = cert.getSigAlgName();
                if (sigAlg != null) {
                    String sigAlgUpper = sigAlg.toUpperCase(Locale.US);
                    if (sigAlgUpper.contains("MD5") || sigAlgUpper.contains("MD2") || sigAlgUpper.contains("SHA1WITH")) {
                        tracker.addScore(1);
                        result.addTechnicalEvidence("ALGORITMO OBSOLETO/FRACO: O certificado utiliza algoritmo de assinatura " + sigAlg + ", propenso a colisões de segurança.");
                    }
                }

                // Identificação do certificado X.509 de emissor/organização conhecida e legítima
                boolean isSelfSigned = issuer.equalsIgnoreCase(subject) || cert.getIssuerX500Principal().equals(cert.getSubjectX500Principal());
                boolean isKnownIssuer = isKnownLegitimateIssuer(issuerUpper, subjectUpper, pi.packageName);

                if (isValidPeriod && !isDebugKey && !isGenericIdentity && isKnownIssuer) {
                    tracker.setCertValidAndKnownIssuer(true);
                    result.addTechnicalEvidence("CERTIFICADO X.509 RECONHECIDO: Certificado digital válido no período atual, pertencente a emissor/organização conhecida e legítima.");
                } else {
                    if (isSelfSigned || isGenericIdentity || !isKnownIssuer) {
                        tracker.setSelfSignedOrUnknownCert(true);
                        result.addTechnicalEvidence("CERTIFICADO AUTOFIRMADO/DESCONHECIDO (RISCO ESTRUTURAL): Certificado autofirmado ou de emissor/organização não cadastrada no repositório de emissores conhecidos.");
                    }
                }
            }
        } catch (Exception e) {
            result.addTechnicalEvidence("ATENÇÃO: Não foi possível analisar detalhadamente o certificado X.509: " + e.getMessage());
        }
    }

    private static boolean isKnownLegitimateIssuer(String issuerUpper, String subjectUpper, String packageName) {
        if (issuerUpper == null || subjectUpper == null) return false;

        String[] knownOrgs = {
                "META PLATFORMS", "FACEBOOK", "INSTAGRAM", "WHATSAPP",
                "GOOGLE", "TELEGRAM", "SPOTIFY", "NETFLIX", "TIKTOK", "BYTEDANCE",
                "MICROSOFT", "AMAZON", "TWITTER", "X CORP",
                "NUBANK", "NU PAGAMENTOS", "BANCO DO BRASIL", "ITAU", "ITAÚ",
                "BRADESCO", "SANTANDER", "BANCO INTER", "CAIXA ECONOMICA", "CAIXA ECONÔMICA",
                "MERCADO PAGO", "MERCADO LIBRE", "MERCADO LIVRE",
                "SERPRO", "DATAPREV", "GOVERNO FEDERAL", "GOV.BR",
                "DIGICERT", "VERISIGN", "SECTIGO", "GLOBALSIGN", "ENTRUST", "LET'S ENCRYPT", "GODADDY", "COMODO"
        };

        for (String org : knownOrgs) {
            if (issuerUpper.contains(org) || subjectUpper.contains(org)) {
                return true;
            }
        }

        if (packageName != null) {
            String lowerPkg = packageName.toLowerCase(Locale.US);
            if (KNOWN_POPULAR_APPS.containsKey(lowerPkg) || isPackageOfficialForAnyBrand(lowerPkg)) {
                boolean isGenericOrDebug = issuerUpper.contains("ANDROID DEBUG") || issuerUpper.contains("TESTKEY") ||
                        subjectUpper.contains("UNKNOWN") || subjectUpper.contains("TEST");
                if (!isGenericOrDebug) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Detector offline de impostor de marca e engenharia social com cautela heurística.
     */
    private static void checkImpostorAndSocialEngineering(PackageInfo pi, String appLabel, AnalysisResult result, RiskTracker tracker) {
        String pkgName = pi.packageName != null ? pi.packageName.toLowerCase(Locale.US) : "";
        String label = appLabel != null ? appLabel.toLowerCase(Locale.US) : "";
        String combinedText = pkgName + " " + label;

        for (OfficialBrand brand : OFFICIAL_BRANDS) {
            boolean matchesKeyword = false;
            for (String kw : brand.brandKeywords) {
                String kwLower = kw.toLowerCase(Locale.US);
                if (combinedText.contains(kwLower)) {
                    matchesKeyword = true;
                    break;
                }
            }

            if (matchesKeyword) {
                boolean isOfficialPkg = false;
                for (String officialPkg : brand.officialPackages) {
                    if (pkgName.equals(officialPkg.toLowerCase(Locale.US)) || pkgName.startsWith(officialPkg.toLowerCase(Locale.US) + ".")) {
                        isOfficialPkg = true;
                        break;
                    }
                }

                if (isOfficialPkg) {
                    result.addTechnicalEvidence("VERIFICAÇÃO DE MARCA: Pacote reconhecido como oficial da instituição '" + brand.brandName + "'.");
                } else {
                    tracker.addScore(3);
                    tracker.setModOrTampered(true);
                    result.addTechnicalEvidence("IMPOSTOR DETECTADO: O aplicativo exibe nome/rótulo imitando a marca oficial '" + brand.brandName + "', mas seu nome de pacote ('" + pi.packageName + "') DIVERGE dos pacotes oficiais esperados.");
                }
            }
        }

        List<String> matchedScamTerms = new ArrayList<>();
        for (String scamTerm : SCAM_TERMS) {
            String scamLower = scamTerm.toLowerCase(Locale.US);
            Pattern pattern = Pattern.compile("\\b" + Pattern.quote(scamLower) + "\\b", Pattern.CASE_INSENSITIVE);
            if (pattern.matcher(combinedText).find()) {
                matchedScamTerms.add(scamTerm);
            }
        }

        if (!matchedScamTerms.isEmpty()) {
            boolean isOfficialPackage = isPackageOfficialForAnyBrand(pkgName);
            if (!isOfficialPackage && tracker.hasSensitivePermissions()) {
                if (tracker.isCertValidAndKnownIssuer()) {
                    tracker.addScore(1);
                    result.addTechnicalEvidence("TERMOS DE ALERTA E PERMISSÕES SENSÍVEIS (AVISO MODERADO): O aplicativo possui termos de atendimento/suporte (" + matchedScamTerms + ") com permissões sensíveis em app de emissor conhecido.");
                } else {
                    tracker.addScore(3);
                    tracker.setModOrTampered(true);
                    result.addTechnicalEvidence("ENGENHARIA SOCIAL E PERMISSÕES SENSÍVEIS: O aplicativo combina termos de apelo/urgência (" + matchedScamTerms + ") com permissões sensíveis fora do pacote oficial.");
                }
            } else if (!isOfficialPackage && matchedScamTerms.size() >= 3) {
                tracker.addScore(1);
                result.addTechnicalEvidence("ENGENHARIA SOCIAL: Presença de múltiplos termos comuns em campanhas de atração (" + matchedScamTerms + "). Recomendada atenção.");
            }
        }
    }

    private static boolean isPackageOfficialForAnyBrand(String pkgName) {
        if (pkgName == null) return false;
        String lowerPkg = pkgName.toLowerCase(Locale.US);
        for (OfficialBrand brand : OFFICIAL_BRANDS) {
            for (String officialPkg : brand.officialPackages) {
                if (lowerPkg.equals(officialPkg.toLowerCase(Locale.US)) || lowerPkg.startsWith(officialPkg.toLowerCase(Locale.US) + ".")) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Identificação avançada de combinações tóxicas de permissões e abuso de APIs.
     */
    private static void checkToxicPermissions(PackageInfo pi, AnalysisResult result, RiskTracker tracker) {
        if (pi.requestedPermissions == null) return;

        Set<String> perms = new HashSet<>(Arrays.asList(pi.requestedPermissions));

        boolean hasAccessibility = perms.contains("android.permission.BIND_ACCESSIBILITY_SERVICE");
        boolean hasNotificationListener = perms.contains("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE");
        boolean hasOverlay = perms.contains("android.permission.SYSTEM_ALERT_WINDOW");
        boolean hasInternet = perms.contains("android.permission.INTERNET");
        boolean hasQueryAll = perms.contains("android.permission.QUERY_ALL_PACKAGES");
        boolean hasReceiveSms = perms.contains("android.permission.RECEIVE_SMS");
        boolean hasReadSms = perms.contains("android.permission.READ_SMS");
        boolean hasSendSms = perms.contains("android.permission.SEND_SMS");

        boolean hasCallPhone = perms.contains("android.permission.CALL_PHONE");
        boolean hasReadPhoneState = perms.contains("android.permission.READ_PHONE_STATE");
        boolean hasProcessOutgoingCalls = perms.contains("android.permission.PROCESS_OUTGOING_CALLS");
        boolean hasAnswerPhoneCalls = perms.contains("android.permission.ANSWER_PHONE_CALLS");
        boolean hasReadCallLog = perms.contains("android.permission.READ_CALL_LOG");
        boolean hasWriteCallLog = perms.contains("android.permission.WRITE_CALL_LOG");
        boolean hasSendRespondViaMessage = perms.contains("android.permission.SEND_RESPOND_VIA_MESSAGE");

        boolean hasRequestInstall = perms.contains("android.permission.REQUEST_INSTALL_PACKAGES");
        boolean hasDeviceAdmin = perms.contains("android.permission.BIND_DEVICE_ADMIN");

        boolean hasBoot = perms.contains("android.permission.RECEIVE_BOOT_COMPLETED") ||
                perms.contains("android.intent.action.BOOT_COMPLETED") ||
                perms.contains("android.permission.QUICKBOOT_POWERON");
        boolean hasBatteryOpt = perms.contains("android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS");
        boolean hasFgs = perms.contains("android.permission.FOREGROUND_SERVICE") ||
                perms.contains("android.permission.FOREGROUND_SERVICE_SPECIAL_USE") ||
                perms.contains("android.permission.FOREGROUND_SERVICE_DATA_SYNC") ||
                perms.contains("android.permission.FOREGROUND_SERVICE_CAMERA") ||
                perms.contains("android.permission.FOREGROUND_SERVICE_MICROPHONE") ||
                perms.contains("android.permission.FOREGROUND_SERVICE_LOCATION");

        boolean hasAudio = perms.contains("android.permission.RECORD_AUDIO");
        boolean hasCamera = perms.contains("android.permission.CAMERA");
        boolean hasFineLocation = perms.contains("android.permission.ACCESS_FINE_LOCATION");
        boolean hasBgLocation = perms.contains("android.permission.ACCESS_BACKGROUND_LOCATION");

        boolean hasContacts = perms.contains("android.permission.READ_CONTACTS");
        boolean hasStorageRead = perms.contains("android.permission.READ_EXTERNAL_STORAGE") ||
                perms.contains("android.permission.READ_MEDIA_IMAGES") ||
                perms.contains("android.permission.READ_MEDIA_VIDEO") ||
                perms.contains("android.permission.READ_MEDIA_AUDIO");
        boolean hasStorageManage = perms.contains("android.permission.MANAGE_EXTERNAL_STORAGE");

        if (hasAccessibility || hasOverlay || hasReceiveSms || hasReadSms || hasNotificationListener || hasQueryAll || hasRequestInstall || hasDeviceAdmin) {
            tracker.setHasSensitivePermissions(true);
            if (hasAccessibility) {
                result.addTechnicalEvidence("EXPLICAÇÃO DE PERMISSÃO SENSÍVEL (Acessibilidade): A permissão de Acessibilidade permite ao aplicativo ler textos e informações na tela, capturar senhas digitadas e realizar ações automáticas no celular.");
            }
            if (hasOverlay) {
                result.addTechnicalEvidence("EXPLICAÇÃO DE PERMISSÃO SENSÍVEL (Sobreposição de Tela): A permissão de Sobreposição de Tela permite desenhar janelas ou telas falsas por cima de outros aplicativos para tentar capturar dados.");
            }
            if (hasRequestInstall) {
                result.addTechnicalEvidence("EXPLICAÇÃO DE PERMISSÃO SENSÍVEL (Instalar Pacotes Desconhecidos): A permissão de Instalar Pacotes Desconhecidos permite baixar e solicitar a instalação de outros aplicativos fora da loja oficial Google Play.");
            }
            if (hasReceiveSms || hasReadSms || hasSendSms) {
                result.addTechnicalEvidence("EXPLICAÇÃO DE PERMISSÃO SENSÍVEL (SMS): A permissão de SMS permite ler ou enviar mensagens de texto, incluindo códigos de verificação de segurança (OTP/2FA) recebidos de bancos ou serviços.");
            }
        }

        boolean isCertKnown = tracker.isCertValidAndKnownIssuer();
        boolean isStructuralRisk = tracker.isSelfSignedOrUnknownCert() || tracker.hasLegacyV1Only() || tracker.getExportedUnprotectedCount() > 0;

        // 1. Accessibility + Internet
        if (hasAccessibility && hasInternet) {
            if (isCertKnown) {
                tracker.addScore(2);
                result.addTechnicalEvidence("PERMISSÃO DE ACESSIBILIDADE SENSÍVEL: BIND_ACCESSIBILITY_SERVICE + INTERNET" +
                        (hasOverlay ? " + SYSTEM_ALERT_WINDOW" : "") +
                        (hasBoot ? " + RECEIVE_BOOT_COMPLETED" : "") +
                        ". Permissão solicitada por app com certificado reconhecido. Requer atenção do usuário para automações.");
            } else {
                tracker.addScore(3);
                tracker.setModOrTampered(true);
                result.addTechnicalEvidence("COMBINAÇÃO TÓXICA: BIND_ACCESSIBILITY_SERVICE + INTERNET" +
                        (hasOverlay ? " + SYSTEM_ALERT_WINDOW" : "") +
                        (hasBoot ? " + RECEIVE_BOOT_COMPLETED" : "") +
                        ". Padrão típico de Trojan Bancário: permite capturar senhas, ler a tela e realizar automações sem consentimento.");
            }
        }

        // 2. Notification Listener + Internet
        if (hasNotificationListener && hasInternet) {
            if (isCertKnown) {
                tracker.addScore(1);
                result.addTechnicalEvidence("PERMISSÃO DE NOTIFICAÇÃO (AVISO MODERADO): BIND_NOTIFICATION_LISTENER_SERVICE + INTERNET. Certificado reconhecido. Sinal estático de funcionalidade de integração de notificações.");
            } else {
                tracker.addScore(3);
                tracker.setModOrTampered(true);
                result.addTechnicalEvidence("COMBINAÇÃO TÓXICA: BIND_NOTIFICATION_LISTENER_SERVICE + INTERNET. Permite interceptar o conteúdo de notificações (incluindo códigos 2FA de bancos/SMS) em pacote não verificado.");
            }
        }

        // 3. Query All Packages + Overlay
        if (hasQueryAll && hasOverlay) {
            if (isCertKnown) {
                tracker.addScore(1);
                result.addTechnicalEvidence("SOBREPOSIÇÃO E CONSULTA DE PACOTES (AVISO MODERADO): QUERY_ALL_PACKAGES + SYSTEM_ALERT_WINDOW em aplicativo com certificado de emissor conhecido.");
            } else {
                tracker.addScore(2);
                tracker.setModOrTampered(true);
                result.addTechnicalEvidence("COMBINAÇÃO TÓXICA: QUERY_ALL_PACKAGES + SYSTEM_ALERT_WINDOW. Padrão de ataque por sobreposição (Overlay Attack) para desenhar janelas falsas de login.");
            }
        }

        // 4. SMS + Internet
        if ((hasReceiveSms || hasReadSms) && hasInternet) {
            if (isCertKnown) {
                tracker.addScore(1);
                result.addTechnicalEvidence("LEITURA DE SMS (AVISO MODERADO): SMS (" + (hasSendSms ? "RECEIVE/READ/SEND_SMS" : "RECEIVE/READ_SMS") + ") + INTERNET em app de emissor conhecido.");
            } else {
                tracker.addScore(2);
                result.addTechnicalEvidence("COMBINAÇÃO TÓXICA: SMS (" + (hasSendSms ? "RECEIVE/READ/SEND_SMS" : "RECEIVE/READ_SMS") + ") + INTERNET. Permite ler e enviar códigos de verificação (OTP/2FA) recebidos por SMS.");
            }
        }

        // 5. Telephony + Internet
        boolean hasTelephony = hasCallPhone || hasReadPhoneState || hasProcessOutgoingCalls || hasAnswerPhoneCalls || hasReadCallLog || hasWriteCallLog || hasSendRespondViaMessage;
        if (hasTelephony && hasInternet) {
            if (isStructuralRisk || !isCertKnown) {
                tracker.addScore(2);
                if (isStructuralRisk) {
                    tracker.addScore(1);
                }
                result.addTechnicalEvidence("COMBINAÇÃO TÓXICA (SEVERIDADE PRESERVADA): TELEFONIA / CHAMADAS + INTERNET em pacote com certificado autofirmado/desconhecido, assinatura v1 legada ou componentes exportados sem proteção. Risco de interceptação de chamadas e extração de IMEI.");
            } else {
                tracker.addScore(1);
                result.addTechnicalEvidence("PERMISSÕES DE TELEFONIA (AVISO MODERADO): TELEFONIA / CHAMADAS + INTERNET. Certificado válido de emissor conhecido. Sinal estático de funcionalidade de discagem/gerenciamento de chamadas.");
            }
        }

        // 6. Request Install Packages + Internet
        if (hasRequestInstall && hasInternet) {
            if (isCertKnown) {
                tracker.addScore(1);
                result.addTechnicalEvidence("INSTALAÇÃO DE PACOTES (AVISO MODERADO): REQUEST_INSTALL_PACKAGES + INTERNET em aplicativo com certificado verificado.");
            } else {
                tracker.addScore(2);
                result.addTechnicalEvidence("COMBINAÇÃO TÓXICA: REQUEST_INSTALL_PACKAGES + INTERNET. Permite baixar e solicitar a instalação de outros aplicativos instaladores (Dropper) sem passar pela loja oficial.");
            }
        }

        // 7. Device Admin + Boot
        if (hasDeviceAdmin && hasBoot) {
            tracker.addScore(3);
            tracker.setModOrTampered(true);
            result.addTechnicalEvidence("COMBINAÇÃO TÓXICA: BIND_DEVICE_ADMIN + RECEIVE_BOOT_COMPLETED. Solicita autoridade de Administrador do Dispositivo com inicialização automática, dificultando a desinstalação.");
        }

        // 8. Ignore Battery Opt + Boot + FGS
        if (hasBatteryOpt && hasBoot && hasFgs) {
            tracker.addScore(2);
            result.addTechnicalEvidence("COMBINAÇÃO TÓXICA: ISENÇÃO DE BATERIA + BOOT + FOREGROUND_SERVICE. Permite execução ininterrupta e persistente imune a economias de bateria do Android.");
        }

        // 9. Mic/Camera/Location + FGS + Internet
        boolean hasSensors = hasAudio || hasCamera || hasFineLocation || hasBgLocation;
        if (hasSensors && hasFgs && hasInternet) {
            if (isCertKnown) {
                tracker.addScore(1);
                result.addTechnicalEvidence("SENSORES E SERVIÇO EM SEGUNDO PLANO (AVISO MODERADO): SENSORES PRIVADOS (Áudio/Câmera/Localização) + FOREGROUND_SERVICE + INTERNET. Certificado X.509 válido de emissor/organização conhecida. Trata-se de sinal estático/heurístico e funcionalidade comum em apps legítimos (ex.: chamadas, navegação GPS, streaming), não de comprovação de malware.");
            } else {
                tracker.addScore(3);
                tracker.setModOrTampered(true);
                result.addTechnicalEvidence("COMBINAÇÃO TÓXICA: SENSORES PRIVADOS (Áudio/Câmera/Localização) + FOREGROUND_SERVICE + INTERNET em pacote com certificado autofirmado/desconhecido ou assinatura v1 legada. Permite gravação em segundo plano ou rastreamento (Spyware) transmitido via rede.");
            }
        }

        // 10. Contacts + Media + Internet
        if (hasContacts && hasStorageRead && hasInternet) {
            if (isCertKnown) {
                tracker.addScore(1);
                result.addTechnicalEvidence("ACESSO A CONTATOS E MÍDIA (AVISO MODERADO): CONTATOS + MÍDIA/FOTOS + INTERNET em app com certificado verificado.");
            } else {
                tracker.addScore(2);
                result.addTechnicalEvidence("COMBINAÇÃO TÓXICA: CONTATOS + MÍDIA/FOTOS + INTERNET. Padrão de exfiltração de dados pessoais e contatos para servidores remotos em pacote não verificado.");
            }
        }

        // 11. Manage External Storage + Internet / Install
        if (hasStorageManage && (hasInternet || hasRequestInstall)) {
            tracker.addScore(2);
            result.addTechnicalEvidence("COMBINAÇÃO TÓXICA: MANAGE_EXTERNAL_STORAGE + INTERNET/INSTALAÇÃO. Acesso irrestrito a todo o armazenamento do dispositivo com capacidade de comunicação com a rede.");
        }
    }

    private static boolean checkModPackagePatterns(String packageName, AnalysisResult result) {
        if (packageName == null) return false;
        String lowerPkg = packageName.toLowerCase(Locale.US);
        boolean foundMod = false;

        String[] modTokens = {"mod", "gbwhatsapp", "whatsappmod", "instamod", "honista", "instander", "aero", "yowhatwhatsapp", "fmwhatsapp", "spotifymod", "crack", "unlocked", "premiummod", "cloner"};
        for (String token : modTokens) {
            Pattern pattern = Pattern.compile("\\b" + Pattern.quote(token) + "\\b", Pattern.CASE_INSENSITIVE);
            Matcher matcher = pattern.matcher(lowerPkg);
            if (matcher.find()) {
                String match = matcher.group().toLowerCase(Locale.US);
                if (!BENIGN_WHITELIST.contains(match)) {
                    result.addTechnicalEvidence("ADULTERAÇÃO: Nome do pacote contém termo de aplicativo modificado (MOD): \"" + match + "\".");
                    foundMod = true;
                }
            }
        }
        return foundMod;
    }

    private static class SignatureSchemeResult {
        boolean hasV1 = false;
        boolean hasV2V3V4 = false;
    }

    private static SignatureSchemeResult checkSignatureSchemes(File apkFile) {
        SignatureSchemeResult schemeResult = new SignatureSchemeResult();
        if (apkFile == null || !apkFile.exists()) return schemeResult;

        try (ZipFile zip = new ZipFile(apkFile)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName().toUpperCase(Locale.US);
                if (name.startsWith("META-INF/") && (name.endsWith(".SF") || name.endsWith(".RSA") || name.endsWith(".DSA") || name.endsWith(".EC") || name.equals("META-INF/MANIFEST.MF"))) {
                    schemeResult.hasV1 = true;
                    break;
                }
            }
        } catch (Exception ignored) {
        }

        try (RandomAccessFile raf = new RandomAccessFile(apkFile, "r")) {
            long fileLength = raf.length();
            if (fileLength > 32) {
                byte[] magic = "APK Sig Block 42".getBytes(StandardCharsets.US_ASCII);
                int bufferSize = (int) Math.min(fileLength, 65536);
                byte[] buffer = new byte[bufferSize];
                raf.seek(fileLength - bufferSize);
                raf.readFully(buffer);

                for (int i = 0; i <= bufferSize - magic.length; i++) {
                    boolean match = true;
                    for (int j = 0; j < magic.length; j++) {
                        if (buffer[i + j] != magic[j]) {
                            match = false;
                            break;
                        }
                    }
                    if (match) {
                        schemeResult.hasV2V3V4 = true;
                        break;
                    }
                }
            }
        } catch (Exception ignored) {
        }

        return schemeResult;
    }

    private static File createTempApkFile(Context context, Uri uri) {
        try {
            File cacheDir = context.getCacheDir();
            File tempFile = File.createTempFile("temp_check_", ".apk", cacheDir);
            try (InputStream is = context.getContentResolver().openInputStream(uri);
                 FileOutputStream fos = new FileOutputStream(tempFile)) {
                if (is == null) return null;
                byte[] buffer = new byte[8192];
                int bytesRead;
                while ((bytesRead = is.read(buffer)) != -1) {
                    fos.write(buffer, 0, bytesRead);
                }
                fos.flush();
            }
            return tempFile;
        } catch (Exception e) {
            return null;
        }
    }

    private static String calculateSha256(File file) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (InputStream is = new java.io.FileInputStream(file)) {
                byte[] buffer = new byte[8192];
                int read;
                while ((read = is.read(buffer)) != -1) {
                    digest.update(buffer, 0, read);
                }
            }
            return calculateBytesSha256(digest.digest());
        } catch (Exception e) {
            return null;
        }
    }

    private static String calculateBytesSha256(byte[] bytes) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest(bytes);
            StringBuilder sb = new StringBuilder();
            for (byte b : hashBytes) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return "Indisponível";
        }
    }

    private static void populateOfflineSources(AnalysisResult result) {
        result.addOfflineSource(new SourceStatus(
                "Google Play Protect & Inspeção Local",
                SourceStatus.StatusType.INFO,
                "Critério local de referência (sem consulta externa ao vivo) para validação estática de assinatura, hash SHA-256 e permissões sensíveis."
        ));

        result.addOfflineSource(new SourceStatus(
                "CERT.br",
                SourceStatus.StatusType.INFO,
                "Critério local de referência (sem consulta externa ao vivo) para recomendações de segurança móvel e Trojans."
        ));

        result.addOfflineSource(new SourceStatus(
                "Consumidor.gov.br / Senacon",
                SourceStatus.StatusType.INFO,
                "Critério local de referência (sem consulta externa ao vivo) para denúncias de softwares enganosos e cobranças indevidas."
        ));

        result.addOfflineSource(new SourceStatus(
                "Anatel",
                SourceStatus.StatusType.INFO,
                "Critério local de referência (sem consulta externa ao vivo) para homologação de dispositivos e bloqueio de apps modificados."
        ));

        result.addOfflineSource(new SourceStatus(
                "Banco Central do Brasil (BCB)",
                SourceStatus.StatusType.INFO,
                "Critério local de referência (sem consulta externa ao vivo) para prevenção a malwares leitores de SMS/OTP."
        ));

        result.addOfflineSource(new SourceStatus(
                "Polícia Federal / Delegacias Cibernéticas",
                SourceStatus.StatusType.INFO,
                "Critério local de referência (sem consulta externa ao vivo) para preservação de provas de invasão e espionagem."
        ));
    }
}
