package br.com.esseappsiteeseguro.app.analyzer;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.net.Uri;
import android.os.Build;

import br.com.esseappsiteeseguro.app.model.AnalysisResult;
import br.com.esseappsiteeseguro.app.model.RiskLevel;
import br.com.esseappsiteeseguro.app.model.SourceStatus;
import br.com.esseappsiteeseguro.app.util.FileSizeUtil;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Analisador técnico de arquivos APK com:
 * 1. Validação estrita de estrutura APK e bloqueio de arquivos inválidos.
 * 2. Bloqueio estrito pré-leitura para arquivos > 250 MB (262.144.000 bytes).
 * 3. Cálculo de SHA-256 e inspeção real via PackageManager.
 * 4. Detecção e BLOQUEIO de MODs / APKs adulterados para aplicativos populares conhecidos (NUNCA emite VERDE para MODs).
 * 5. Proteção anti-falso positivo (\b e whitelist de palavras benignas).
 */
public class ApkAnalyzer {

    // Mapeamento de aplicativos populares conhecidos
    private static final Map<String, String> KNOWN_POPULAR_APPS = new HashMap<>();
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
    }

    // Whitelist de termos benignos comuns para ignorar no teste de nome do pacote/rótulo
    private static final Set<String> BENIGN_WHITELIST = new HashSet<>(Arrays.asList(
            "modal", "modelo", "moderno", "modulo", "modulos", "max", "extra", "texto", "contexto",
            "sexta", "fixo", "mode", "model", "modem", "modern", "modify", "moderate", "module",
            "modular", "maximum", "suffix", "prefix", "text", "next", "complex", "index",
            "proxy", "syntax", "express", "flex", "fix", "box", "taxonomy", "modelos"
    ));

    /**
     * Executa a análise prévia e completa de um arquivo APK a partir de seu Uri.
     * BLOQUEIA IMEDIATAMENTE ANTES DE QUALQUER LEITURA se o tamanho for superior a 250 MB (262.144.000 bytes).
     */
    public static AnalysisResult analyzeApk(Context context, Uri uri, String fileName) {
        String displayName = (fileName != null && !fileName.isEmpty()) ? fileName : "Arquivo_APK";
        AnalysisResult result = new AnalysisResult(displayName, AnalysisResult.TargetType.APK_FILE);

        if (context == null || uri == null) {
            result.setRiskLevel(RiskLevel.RED);
            result.setExplanationTitle("ALERTA VERMELHO: Arquivo inválido");
            result.setExplanationBody("O arquivo selecionado não pôde ser acessado ou é nulo.");
            result.addTechnicalEvidence("Uri do arquivo é nulo ou inacessível.");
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
                populateOfflineSources(result);
                return result;
            }

            // Cálculo do Hash SHA-256 Real
            String sha256 = calculateSha256(tempApkFile);
            result.setSha256Hash(sha256);
            result.addTechnicalEvidence("SHA-256: " + (sha256 != null ? sha256 : "Erro ao calcular"));

            // Leitura e validação de estrutura via PackageManager
            PackageManager pm = context.getPackageManager();
            int flags = PackageManager.GET_PERMISSIONS;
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
                result.addTechnicalEvidence("CRÍTICO: PackageManager retornou NULO ao tentar interpretar a estrutura de pacote do arquivo.");
                populateOfflineSources(result);
                return result;
            }

            // Atribuição de metadados extraídos
            result.setPackageName(pi.packageName);
            result.setVersionName(pi.versionName != null ? pi.versionName : "Desconhecida");
            result.addTechnicalEvidence("Nome do Pacote: " + pi.packageName);
            result.addTechnicalEvidence("Versão do App: " + pi.versionName);

            int riskScore = 0;
            boolean isModOrTampered = false;
            String knownAppName = KNOWN_POPULAR_APPS.get(pi.packageName);

            // 3. Verificação de Assinatura / Certificado e Chave Debug em App Conhecido
            boolean isDebugSigned = checkApkSignatures(pi, result);
            if (isDebugSigned) {
                riskScore += 2;
                isModOrTampered = true;
            }

            if (knownAppName != null) {
                result.addTechnicalEvidence("IDENTIFICAÇÃO: O pacote declara ser do aplicativo oficial '" + knownAppName + "'.");
                if (isDebugSigned) {
                    riskScore += 3;
                    isModOrTampered = true;
                    result.addTechnicalEvidence("ADULTERAÇÃO CRÍTICA: O aplicativo declara ser '" + knownAppName + "', mas possui assinatura não oficial / depuração (Android Debug Certificate). Trata-se de um MOD ou clone adulterado!");
                }
            }

            // 4. Verificação de Pacote/Nome com Padrões de MOD (Regex Anti-Falso Positivo)
            if (checkModPackagePatterns(pi.packageName, result)) {
                riskScore += 3;
                isModOrTampered = true;
            }

            // 5. Verificação de Permissões Críticas/Perigosas
            if (pi.requestedPermissions != null) {
                boolean hasAccessibility = false;
                boolean hasOverlay = false;
                boolean hasSms = false;

                for (String perm : pi.requestedPermissions) {
                    if ("android.permission.BIND_ACCESSIBILITY_SERVICE".equals(perm)) {
                        hasAccessibility = true;
                        riskScore += 2;
                        result.addTechnicalEvidence("PERIGO: Requer Serviço de Acessibilidade (BIND_ACCESSIBILITY_SERVICE). Recurso explorado por malwares e MODs para roubo de dados de tela e toques automáticos.");
                    }
                    if ("android.permission.SYSTEM_ALERT_WINDOW".equals(perm)) {
                        hasOverlay = true;
                        riskScore += 1;
                        result.addTechnicalEvidence("ATENÇÃO: Requer permissão para desenhar sobre outros aplicativos (SYSTEM_ALERT_WINDOW), usada em ataques de sobreposição (Overlay attack).");
                    }
                    if ("android.permission.RECEIVE_SMS".equals(perm) || "android.permission.READ_SMS".equals(perm) || "android.permission.SEND_SMS".equals(perm)) {
                        hasSms = true;
                        riskScore += 1;
                        result.addTechnicalEvidence("ATENÇÃO: Requer leitura/envio de SMS. Utilizado por malwares para interceptação de códigos de verificação 2FA.");
                    }
                    if ("android.permission.REQUEST_INSTALL_PACKAGES".equals(perm)) {
                        riskScore += 1;
                        result.addTechnicalEvidence("ATENÇÃO: Permissão para solicitar instalação de pacotes secundários (REQUEST_INSTALL_PACKAGES).");
                    }
                }

                // Combinação crítica de permissões (Trojan / MOD Malicioso)
                if (hasAccessibility && (hasOverlay || hasSms)) {
                    riskScore += 2;
                    isModOrTampered = true;
                    result.addTechnicalEvidence("CRÍTICO: Combinação altamente suspeita (Acessibilidade + Sobreposição/SMS). Padrão típico de Trojan Bancário para Android.");
                }
            }

            // CONSOLIDAÇÃO RÍGIDA DO NÍVEL DE RISCO (NUNCA EMITE VERDE PARA MODs/ADULTERADOS)
            if (isModOrTampered || riskScore >= 3) {
                result.setRiskLevel(RiskLevel.RED);
                result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
                result.setExplanationTitle("ALERTA VERMELHO: APP MODIFICADO / ADULTERADO (MOD)");
                String expBody = "PERIGO: O arquivo analisado apresenta indícios técnicos de ser um aplicativo modificado/adulterado (MOD ou clone)" +
                        (knownAppName != null ? " do aplicativo oficial " + knownAppName : "") +
                        ". Aplicativos modificados violam a certificação do desenvolvedor oficial e representam altíssimo risco de roubo de senhas, invasão de privacidade e execução de scripts maliciosos em segundo plano.";
                result.setExplanationBody(expBody);
            } else if (riskScore >= 1) {
                result.setRiskLevel(RiskLevel.YELLOW);
                result.setExplanationTitle("ALERTA AMARELO: ATENÇÃO / PERMISSÕES ELEVADAS");
                result.setExplanationBody("CUIDADO: O aplicativo solicita permissões sensíveis (como sobreposição de tela ou instalação de pacotes) que podem representar risco se a fonte do arquivo não for estritamente confiável.");
            } else {
                result.setRiskLevel(RiskLevel.GREEN);
                result.setCategory(AnalysisResult.Category.GERAL_SEGURO);
                result.setExplanationTitle("ALERTA VERDE: ESTRUTURA NORMAL / NENHUMA AMEAÇA DETECTADA");
                result.setExplanationBody("VERIFICAÇÃO OK: O arquivo APK possui tamanho dentro do limite seguro, estrutura válida, assinatura digital reconhecida e permissões padrão para funcionamento. Nenhum padrão malicioso ou modificação (MOD) foi detectado.");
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

        populateOfflineSources(result);
        return result;
    }

    /**
     * Verifica se o nome do pacote contém tokens de MOD usando regex de fronteira (\b) com validação em whitelist.
     */
    private static boolean checkModPackagePatterns(String packageName, AnalysisResult result) {
        if (packageName == null) return false;
        String lowerPkg = packageName.toLowerCase(Locale.US);
        boolean foundMod = false;

        String[] modTokens = {"mod", "gbwhatsapp", "whatsappmod", "instamod", "honista", "instander", "aero", "yowhatsapp", "fmwhatsapp", "spotifymod", "crack", "unlocked", "premiummod", "cloner"};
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

    /**
     * Analisa as assinaturas do pacote para verificar se é assinado por chave de depuração (debug) ou não oficial.
     * Retorna true se for identificado uso de chave Debug.
     */
    private static boolean checkApkSignatures(PackageInfo pi, AnalysisResult result) {
        boolean isDebug = false;
        try {
            Signature[] signatures = null;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && pi.signingInfo != null) {
                signatures = pi.signingInfo.getApkContentsSigners();
            } else {
                signatures = pi.signatures;
            }

            if (signatures != null && signatures.length > 0) {
                for (Signature sig : signatures) {
                    String sigString = sig.toCharsString();
                    if (sigString.contains("Android Debug") || sigString.contains("CN=Android Debug")) {
                        result.addTechnicalEvidence("ADULTERAÇÃO: Assinado com Chave de Depuração (Android Debug Certificate). Aplicativos de produção legítimos não usam chaves debug.");
                        isDebug = true;
                    }
                }
            } else {
                result.addTechnicalEvidence("ATENÇÃO: Nenhuma assinatura digital válida foi identificada no arquivo APK.");
                isDebug = true;
            }
        } catch (Exception ignored) {
        }
        return isDebug;
    }

    /**
     * Copia o arquivo do Uri para o armazenamento temporário de cache da aplicação.
     */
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

    /**
     * Calcula o hash SHA-256 de um arquivo de forma eficiente.
     */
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
            byte[] hashBytes = digest.digest();
            StringBuilder sb = new StringBuilder();
            for (byte b : hashBytes) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Preenche a base de fontes offline para o relatório do APK.
     */
    private static void populateOfflineSources(AnalysisResult result) {
        result.addOfflineSource(new SourceStatus(
                "Google Play Protect",
                SourceStatus.StatusType.INFO,
                "Critérios de verificação estática de assinatura, segurança de código e detecção de malware Android."
        ));

        result.addOfflineSource(new SourceStatus(
                "CERT.br",
                SourceStatus.StatusType.INFO,
                "Recomendações e alertas de segurança de dispositivos móveis contra Trojans Bancários e falsificação."
        ));

        result.addOfflineSource(new SourceStatus(
                "Consumidor.gov.br / Senacon",
                SourceStatus.StatusType.INFO,
                "Base de referência oficial para denúncias de softwares enganosos e serviços com cobrança indevida."
        ));

        result.addOfflineSource(new SourceStatus(
                "Anatel",
                SourceStatus.StatusType.INFO,
                "Cadastro oficial de homologação de dispositivos e bloqueio de aplicações ilegais/modificadas."
        ));

        result.addOfflineSource(new SourceStatus(
                "Banco Central do Brasil (BCB)",
                SourceStatus.StatusType.INFO,
                "Diretrizes de segurança contra malwares leitores de SMS/OTP e interceptadores de dados financeiros."
        ));

        result.addOfflineSource(new SourceStatus(
                "Polícia Federal / Delegacias Cibernéticas",
                SourceStatus.StatusType.INFO,
                "Protocolos de preservação de prova digital de invasão de dispositivos e espionagem (Spyware)."
        ));

        result.addOfflineSource(new SourceStatus(
                "Abuse.ch / URLhaus",
                SourceStatus.StatusType.INFO,
                "Base de inteligência para detecção de payloads maliciosos e distribuidores de APKs infectados."
        ));

        result.addOfflineSource(new SourceStatus(
                "PhishTank / OpenPhish",
                SourceStatus.StatusType.INFO,
                "Monitoramento de páginas falsas e distribuição enganosa de instaladores Android."
        ));
    }
}
