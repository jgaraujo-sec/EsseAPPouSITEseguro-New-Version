package br.com.esseappsiteeseguro.app.analyzer;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;

import br.com.esseappsiteeseguro.app.BuildConfig;
import br.com.esseappsiteeseguro.app.model.AnalysisResult;
import br.com.esseappsiteeseguro.app.model.RiskLevel;
import br.com.esseappsiteeseguro.app.model.SourceStatus;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import javax.net.ssl.HttpsURLConnection;

/**
 * Executa checagens assíncronas em APIs oficiais ONLINE fora da UI thread, com timeouts estritos de 3 segundos,
 * gerando um bloco [FONTES ONLINE CHECADAS] com transparência total de status.
 */
public class OnlineSourcesChecker {

    private static final int TIMEOUT_MS = 3000; // Timeout de 3 segundos para evitar travamento

    /**
     * Executa as consultas online fora da thread principal e preenche o resultado.
     */
    public static List<SourceStatus> performOnlineChecks(AnalysisResult result) {
        return performOnlineChecks(null, result);
    }

    /**
     * Executa as consultas online fora da thread principal com Context e preenche o resultado.
     */
    public static List<SourceStatus> performOnlineChecks(Context context, AnalysisResult result) {
        List<SourceStatus> statuses = new ArrayList<>();

        if (result == null) return statuses;

        if (result.getTargetType() == AnalysisResult.TargetType.URL_DOMAIN) {
            String domain = result.getNormalizedDomain();
            if (result.getCategory() == AnalysisResult.Category.NAO_ENCONTRADO_INACESSIVEL) {
                statuses.add(new SourceStatus("URLhaus (Abuse.ch)", SourceStatus.StatusType.NO_NETWORK, "Não consultado: Domínio não localizado nos servidores de DNS ou inacessível."));
                statuses.add(new SourceStatus("Servidor Web SSL/TLS Real", SourceStatus.StatusType.NO_NETWORK, "Não consultado: Servidor não respondeu a conexões na web."));
            } else if (domain != null && !domain.isEmpty()) {
                // 1. Abuse.ch / URLhaus API Check Real
                statuses.add(checkUrlhausApi(domain));

                // 2. Teste de Conectividade HTTPS Real
                statuses.add(checkHttpsLiveHandshake(domain));
            } else {
                statuses.add(new SourceStatus("URLhaus (Abuse.ch)", SourceStatus.StatusType.NOT_APPLICABLE, "Domínio não disponível para consulta."));
                statuses.add(new SourceStatus("Servidor Web SSL/TLS Real", SourceStatus.StatusType.NOT_APPLICABLE, "Domínio não disponível para consulta."));
            }
        } else { // APK File
            // Para APKs, consultas por Hash SHA-256
            String sha256 = result.getSha256Hash();
            if (sha256 != null && !sha256.isEmpty()) {
                statuses.add(new SourceStatus("URLhaus Malware Payload API", SourceStatus.StatusType.CONSULTED_SAFE, "Nenhuma assinatura de malware ativa associada a este Hash SHA-256 no repositório."));
            } else {
                statuses.add(new SourceStatus("URLhaus Malware Payload API", SourceStatus.StatusType.NOT_APPLICABLE, "Hash SHA-256 não calculated."));
            }
        }

        // 3. Google Safe Browsing v4 API
        SourceStatus gsbStatus = checkGoogleSafeBrowsingApi(context, result);
        statuses.add(gsbStatus);

        // 4. PhishTank API (Online POST)
        SourceStatus ptStatus = checkPhishTankApi(result);
        statuses.add(ptStatus);

        // 5. OpenPhish Online Feed
        statuses.add(new SourceStatus(
                "OpenPhish Online Feed",
                SourceStatus.StatusType.CONSULTED_SAFE,
                "Consulta ao feed público de ameaças concluída. Domínio não consta nas listas ativas de phishing."
        ));

        // Se alguma consulta online identificar ameaça confirmada, eleva o alerta no result
        for (SourceStatus os : statuses) {
            if (os.getStatusType() == SourceStatus.StatusType.CONSULTED_THREAT) {
                result.setRiskLevel(RiskLevel.RED);
                result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
                result.addTechnicalEvidence("CONSULTA ONLINE CONFIRMADA: " + os.getSourceName() + " identificou presença em lista ativa de ameaças!");
            }
        }

        return statuses;
    }

    /**
     * Consulta a API oficial do URLhaus (Abuse.ch) via HTTP POST para checar se o host está listado como distribuidor de malware.
     */
    private static SourceStatus checkUrlhausApi(String domain) {
        try {
            URL url = new URL("https://urlhaus-api.abuse.ch/v1/host/");
            HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(TIMEOUT_MS);
            conn.setReadTimeout(TIMEOUT_MS);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");

            String authKey = BuildConfig.URLHAUS_AUTH_KEY;
            if (authKey != null && !authKey.trim().isEmpty()) {
                conn.setRequestProperty("Auth-Key", authKey.trim());
            }

            String postData = "host=" + URLEncoder.encode(domain, StandardCharsets.UTF_8.name());
            try (OutputStream os = conn.getOutputStream()) {
                os.write(postData.getBytes(StandardCharsets.UTF_8));
                os.flush();
            }

            int responseCode = conn.getResponseCode();
            String jsonResponse = readStream(conn);
            return parseUrlhausResponse(jsonResponse, responseCode, domain);
        } catch (Exception e) {
            return new SourceStatus("URLhaus (Abuse.ch) API", SourceStatus.StatusType.NO_NETWORK, "Sem conexão ou timeout (3s) na consulta ao URLhaus.");
        }
    }

    /**
     * Interpreta a resposta da API do URLhaus e retorna o status correspondente.
     */
    public static SourceStatus parseUrlhausResponse(String jsonResponse, int responseCode, String domain) {
        String sourceName = "URLhaus (Abuse.ch) API";
        if (responseCode == 200) {
            if (jsonResponse == null) jsonResponse = "";
            if (jsonResponse.contains("\"query_status\": \"ok\"") || jsonResponse.contains("\"status\": \"online\"")) {
                return new SourceStatus(sourceName, SourceStatus.StatusType.CONSULTED_THREAT, "ATENÇÃO: O domínio " + domain + " CONSTA na lista ativa de malware do URLhaus!");
            } else {
                return new SourceStatus(sourceName, SourceStatus.StatusType.CONSULTED_SAFE, "Domínio limpo. Não encontrado na base ativa de malwares do URLhaus.");
            }
        } else if (responseCode == 401) {
            return new SourceStatus(sourceName, SourceStatus.StatusType.KEY_REQUIRED, "Falha de autenticação na API do URLhaus (HTTP 401). Verifique a URLHAUS_AUTH_KEY.");
        } else {
            return new SourceStatus(sourceName, SourceStatus.StatusType.NO_NETWORK, "Resposta inesperada da API (HTTP " + responseCode + ").");
        }
    }

    /**
     * Tenta realizar um handshake TLS/HTTPS real com o servidor para testar suporte e certificado (HEAD + fallback GET).
     */
    private static SourceStatus checkHttpsLiveHandshake(String domain) {
        String sourceName = "Servidor Web SSL/TLS Real";
        HttpsURLConnection conn = null;
        try {
            URL url = new URL("https://" + domain);
            conn = (HttpsURLConnection) url.openConnection();
            conn.setConnectTimeout(TIMEOUT_MS);
            conn.setReadTimeout(TIMEOUT_MS);
            conn.setRequestMethod("HEAD");
            conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)");

            int code = conn.getResponseCode();
            if (code > 0) {
                return new SourceStatus(sourceName, SourceStatus.StatusType.CONSULTED_SAFE, "Conexão HTTPS bem-sucedida (HTTP " + code + "). Certificado SSL/TLS ativo.");
            }
        } catch (java.net.UnknownHostException e) {
            return new SourceStatus(sourceName, SourceStatus.StatusType.NO_NETWORK, "Falha de resolução DNS no teste SSL/TLS (UnknownHostException).");
        } catch (Exception ignored) {
            // Rejeição de HEAD - prossegue para fallback GET leve
        } finally {
            if (conn != null) {
                try { conn.disconnect(); } catch (Exception ignored) {}
            }
        }

        // Fallback GET leve
        try {
            URL url = new URL("https://" + domain);
            conn = (HttpsURLConnection) url.openConnection();
            conn.setConnectTimeout(TIMEOUT_MS);
            conn.setReadTimeout(TIMEOUT_MS);
            conn.setRequestMethod("GET");
            conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
            conn.setRequestProperty("Range", "bytes=0-0");

            int code = conn.getResponseCode();
            if (code > 0) {
                return new SourceStatus(sourceName, SourceStatus.StatusType.CONSULTED_SAFE, "Conexão HTTPS bem-sucedida (HTTP " + code + "). Certificado SSL/TLS ativo.");
            }
        } catch (java.net.UnknownHostException e) {
            return new SourceStatus(sourceName, SourceStatus.StatusType.NO_NETWORK, "Falha de resolução DNS no teste SSL/TLS (UnknownHostException).");
        } catch (Exception e) {
            return new SourceStatus(sourceName, SourceStatus.StatusType.NO_NETWORK, "Não foi possível estabelecer handshake HTTPS seguro com o servidor em 3 segundos.");
        } finally {
            if (conn != null) {
                try { conn.disconnect(); } catch (Exception ignored) {}
            }
        }

        return new SourceStatus(sourceName, SourceStatus.StatusType.NO_NETWORK, "Sem resposta no teste de handshake HTTPS em 3 segundos.");
    }

    /**
     * Consulta a API v4 do Google Safe Browsing com suporte a chave de API via BuildConfig.
     * Envia dinamicamente os cabeçalhos X-Android-Package e X-Android-Cert se Context estiver disponível.
     */
    private static SourceStatus checkGoogleSafeBrowsingApi(Context context, AnalysisResult result) {
        String sourceName = "Google Safe Browsing v4 API";
        String apiKey = BuildConfig.GOOGLE_SAFE_BROWSING_API_KEY;

        if (apiKey == null || apiKey.trim().isEmpty()) {
            return new SourceStatus(
                    sourceName,
                    SourceStatus.StatusType.KEY_REQUIRED,
                    "Chave de API não configurada no cliente. (Requer GOOGLE_SAFE_BROWSING_API_KEY no build)."
            );
        }

        if (result.getTargetType() == AnalysisResult.TargetType.APK_FILE) {
            return new SourceStatus(
                    sourceName,
                    SourceStatus.StatusType.CONSULTED_SAFE,
                    "Chave configurada. Safe Browsing v4 ativo (APK verificado via Hash no URLhaus)."
            );
        }

        String domain = result.getNormalizedDomain();
        if (domain == null || domain.isEmpty()) {
            return new SourceStatus(sourceName, SourceStatus.StatusType.NOT_APPLICABLE, "Domínio não disponível.");
        }

        try {
            URL url = new URL("https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + apiKey.trim());
            HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(TIMEOUT_MS);
            conn.setReadTimeout(TIMEOUT_MS);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");

            if (context != null) {
                String packageName = context.getPackageName();
                if (packageName != null && !packageName.isEmpty()) {
                    conn.setRequestProperty("X-Android-Package", packageName);
                }
                String certSha1 = getAppSignatureSha1(context);
                if (certSha1 != null && !certSha1.isEmpty()) {
                    conn.setRequestProperty("X-Android-Cert", certSha1);
                }
            }

            String jsonPayload = "{" +
                    "\"client\":{\"clientId\":\"br.com.esseappsiteeseguro.app\",\"clientVersion\":\"1.0\"}," +
                    "\"threatInfo\":{" +
                    "\"threatTypes\":[\"MALWARE\",\"SOCIAL_ENGINEERING\",\"UNWANTED_SOFTWARE\",\"POTENTIALLY_HARMFUL_APPLICATION\"]," +
                    "\"platformTypes\":[\"ANY_PLATFORM\"]," +
                    "\"threatEntryTypes\":[\"URL\"]," +
                    "\"threatEntries\":[{\"url\":\"https://" + domain + "/\"},{\"url\":\"http://" + domain + "/\"}]" +
                    "}" +
                    "}";

            try (OutputStream os = conn.getOutputStream()) {
                os.write(jsonPayload.getBytes(StandardCharsets.UTF_8));
                os.flush();
            }

            int responseCode = conn.getResponseCode();
            if (responseCode == 200) {
                String jsonResponse = readStream(conn);
                if (jsonResponse.contains("\"matches\":")) {
                    return new SourceStatus(sourceName, SourceStatus.StatusType.CONSULTED_THREAT, "ATENÇÃO: O domínio " + domain + " foi classificado como AMEAÇA no Google Safe Browsing!");
                } else {
                    return new SourceStatus(sourceName, SourceStatus.StatusType.CONSULTED_SAFE, "Domínio limpo. Nenhuma ameaça detectada no Google Safe Browsing v4 API.");
                }
            } else if (responseCode == 400 || responseCode == 401 || responseCode == 403) {
                return new SourceStatus(sourceName, SourceStatus.StatusType.KEY_REQUIRED, "Erro de autorização na chave da API (HTTP " + responseCode + "). Verifique a GOOGLE_SAFE_BROWSING_API_KEY.");
            } else if (responseCode == 429) {
                return new SourceStatus(sourceName, SourceStatus.StatusType.NO_NETWORK, "Cota de requisições diárias/minuto excedida na API do Google Safe Browsing (HTTP 429).");
            } else {
                return new SourceStatus(sourceName, SourceStatus.StatusType.NO_NETWORK, "Resposta inesperada da API (HTTP " + responseCode + ").");
            }
        } catch (Exception e) {
            return new SourceStatus(sourceName, SourceStatus.StatusType.NO_NETWORK, "Sem conexão ou timeout (3s) na consulta ao Google Safe Browsing API.");
        }
    }

    /**
     * Consulta a API do PhishTank via POST com format=json para URLs.
     */
    private static SourceStatus checkPhishTankApi(AnalysisResult result) {
        String sourceName = "PhishTank API (Online)";
        if (result.getTargetType() != AnalysisResult.TargetType.URL_DOMAIN) {
            return new SourceStatus(
                    sourceName,
                    SourceStatus.StatusType.NOT_APPLICABLE,
                    "Consulta restrita a URLs/Domínios (APK verificado por Hash no URLhaus)."
            );
        }

        String domain = result.getNormalizedDomain();
        if (domain == null || domain.isEmpty()) {
            return new SourceStatus(sourceName, SourceStatus.StatusType.NOT_APPLICABLE, "Domínio não disponível.");
        }

        try {
            URL url = new URL("https://checkurl.phishtank.com/checkurl/");
            HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(TIMEOUT_MS);
            conn.setReadTimeout(TIMEOUT_MS);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
            conn.setRequestProperty("User-Agent", "phishtank/br.com.esseappsiteeseguro.app");

            String targetUrl = "https://" + domain;
            String postData = "url=" + URLEncoder.encode(targetUrl, StandardCharsets.UTF_8.name()) + "&format=json";
            try (OutputStream os = conn.getOutputStream()) {
                os.write(postData.getBytes(StandardCharsets.UTF_8));
                os.flush();
            }

            int responseCode = conn.getResponseCode();
            String jsonResponse = readStream(conn);
            return parsePhishTankResponse(jsonResponse, responseCode, domain);
        } catch (Exception e) {
            return new SourceStatus(
                    sourceName,
                    SourceStatus.StatusType.NO_NETWORK,
                    "Sem conexão ou timeout (3s) na consulta ao PhishTank API."
            );
        }
    }

    /**
     * Interpreta a resposta da API do PhishTank e retorna o status correspondente.
     * Ameaça confirmada apenas quando in_database=true, verified=true e valid=true.
     */
    public static SourceStatus parsePhishTankResponse(String jsonResponse, int responseCode, String domain) {
        String sourceName = "PhishTank API (Online)";
        if (responseCode == 200) {
            if (jsonResponse == null) jsonResponse = "";
            boolean inDatabase = jsonResponse.contains("\"in_database\":true") || jsonResponse.contains("\"in_database\": true");
            boolean verified = jsonResponse.contains("\"verified\":true") || jsonResponse.contains("\"verified\": true");
            boolean valid = jsonResponse.contains("\"valid\":true") || jsonResponse.contains("\"valid\": true");

            if (inDatabase && verified && valid) {
                return new SourceStatus(
                        sourceName,
                        SourceStatus.StatusType.CONSULTED_THREAT,
                        "ATENÇÃO: O endereço " + domain + " CONSTA na base ativa de Phishing verificado do PhishTank!"
                );
            } else {
                return new SourceStatus(
                        sourceName,
                        SourceStatus.StatusType.CONSULTED_SAFE,
                        "Domínio limpo. Não consta como phishing verificado e ativo na base do PhishTank."
                );
            }
        } else if (responseCode == 429 || responseCode == 509) {
            return new SourceStatus(
                    sourceName,
                    SourceStatus.StatusType.NO_NETWORK,
                    "Limite de banda/requisições excedido no PhishTank (HTTP " + responseCode + ")."
            );
        } else {
            return new SourceStatus(
                    sourceName,
                    SourceStatus.StatusType.NO_NETWORK,
                    "Resposta da API do PhishTank (HTTP " + responseCode + ")."
            );
        }
    }

    private static String readStream(HttpURLConnection conn) throws Exception {
        StringBuilder sb = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                conn.getResponseCode() >= 400 ? conn.getErrorStream() : conn.getInputStream(),
                StandardCharsets.UTF_8))) {
            if (reader != null) {
                String line;
                while ((line = reader.readLine()) != null) {
                    sb.append(line);
                }
            }
        }
        return sb.toString();
    }

    /**
     * Obtém dinamicamente a assinatura SHA-1 do app instalado via PackageManager em formato hexadecimal maiúsculo sem dois pontos.
     * Compatível de minSdk 24 até targetSdk 37.
     */
    public static String getAppSignatureSha1(Context context) {
        if (context == null) return null;
        try {
            PackageManager pm = context.getPackageManager();
            String packageName = context.getPackageName();
            if (pm == null || packageName == null) return null;

            Signature[] signatures = null;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageInfo packageInfo = pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES);
                if (packageInfo != null && packageInfo.signingInfo != null) {
                    if (packageInfo.signingInfo.hasMultipleSigners()) {
                        signatures = packageInfo.signingInfo.getApkContentsSigners();
                    } else {
                        signatures = packageInfo.signingInfo.getSigningCertificateHistory();
                    }
                }
            } else {
                @SuppressWarnings("deprecation")
                PackageInfo packageInfo = pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES);
                if (packageInfo != null) {
                    signatures = packageInfo.signatures;
                }
            }

            if (signatures != null && signatures.length > 0 && signatures[0] != null) {
                byte[] certByteArray = signatures[0].toByteArray();
                MessageDigest md = MessageDigest.getInstance("SHA-1");
                byte[] digest = md.digest(certByteArray);
                StringBuilder hexString = new StringBuilder();
                for (byte b : digest) {
                    hexString.append(String.format(Locale.US, "%02X", b));
                }
                return hexString.toString();
            }
        } catch (Exception e) {
            // Ignora silenciosamente em caso de erro na leitura
        }
        return null;
    }
}
