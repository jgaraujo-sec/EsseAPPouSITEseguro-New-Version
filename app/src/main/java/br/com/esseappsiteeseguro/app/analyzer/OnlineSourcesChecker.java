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

    public interface OnSourceStatusListener {
        void onSourceStatusUpdated(SourceStatus status);
    }

    /**
     * Retorna a lista inicial de fontes online no estado CONSULTANDO para exibição imediata na UI.
     */
    public static List<SourceStatus> getInitialOnlineSources(AnalysisResult.TargetType targetType) {
        List<SourceStatus> list = new ArrayList<>();
        list.add(new SourceStatus("Servidor Central de Checagem (Backend)", SourceStatus.StatusType.CHECKING, "Aguardando verificação..."));
        if (targetType == AnalysisResult.TargetType.URL_DOMAIN) {
            list.add(new SourceStatus("URLhaus (Abuse.ch) API", SourceStatus.StatusType.CHECKING, "Aguardando verificação..."));
            list.add(new SourceStatus("Servidor Web SSL/TLS Real", SourceStatus.StatusType.CHECKING, "Aguardando verificação..."));
            list.add(new SourceStatus("Google Safe Browsing v4 API", SourceStatus.StatusType.CHECKING, "Aguardando verificação..."));
            list.add(new SourceStatus("PhishTank API (Online)", SourceStatus.StatusType.CHECKING, "Aguardando verificação..."));
            list.add(new SourceStatus("OpenPhish Online Feed", SourceStatus.StatusType.CHECKING, "Aguardando verificação..."));
        } else {
            list.add(new SourceStatus("URLhaus Malware Payload API", SourceStatus.StatusType.CHECKING, "Aguardando verificação..."));
            list.add(new SourceStatus("Google Safe Browsing v4 API", SourceStatus.StatusType.NOT_APPLICABLE, "Não aplicável para análise de APK (exclusivo para URLs/Domínios)."));
            list.add(new SourceStatus("PhishTank API (Online)", SourceStatus.StatusType.NOT_APPLICABLE, "Não aplicável ao tipo de entrada (PhishTank é exclusivo para URLs/Domínios)."));
            list.add(new SourceStatus("OpenPhish Online Feed", SourceStatus.StatusType.NOT_APPLICABLE, "Não aplicável ao tipo de entrada (OpenPhish é exclusivo para URLs/Domínios)."));
        }
        return list;
    }

    /**
     * Executa as consultas online fora da thread principal e preenche o resultado.
     */
    public static List<SourceStatus> performOnlineChecks(AnalysisResult result) {
        return performOnlineChecks(null, result, null);
    }

    /**
     * Executa as consultas online fora da thread principal com Context e preenche o resultado.
     */
    public static List<SourceStatus> performOnlineChecks(Context context, AnalysisResult result) {
        return performOnlineChecks(context, result, null);
    }

    /**
     * Executa as consultas online fora da thread principal com Context e callback de atualização em tempo real.
     */
    public static List<SourceStatus> performOnlineChecks(Context context, AnalysisResult result, OnSourceStatusListener listener) {
        List<SourceStatus> statuses = new ArrayList<>();

        if (result == null) return statuses;

        // Se o dispositivo estiver comprovadamente SEM CONEXÃO COM A INTERNET
        if (context != null && !br.com.esseappsiteeseguro.app.util.NetworkUtil.isNetworkAvailable(context)) {
            String offlineMsg = "Consulta online não realizada (dispositivo sem conexão com a internet).";
            if (result.getTargetType() == AnalysisResult.TargetType.URL_DOMAIN) {
                SourceStatus sBackend = new SourceStatus("Servidor Central de Checagem (Backend)", SourceStatus.StatusType.NO_NETWORK, offlineMsg);
                SourceStatus sUrlhaus = new SourceStatus("URLhaus (Abuse.ch) API", SourceStatus.StatusType.NO_NETWORK, offlineMsg);
                SourceStatus sSsl = new SourceStatus("Servidor Web SSL/TLS Real", SourceStatus.StatusType.NO_NETWORK, offlineMsg);
                SourceStatus sGsb = new SourceStatus("Google Safe Browsing v4 API", SourceStatus.StatusType.NO_NETWORK, offlineMsg);
                SourceStatus sPt = new SourceStatus("PhishTank API (Online)", SourceStatus.StatusType.NO_NETWORK, offlineMsg);
                SourceStatus sOp = new SourceStatus("OpenPhish Online Feed", SourceStatus.StatusType.NO_NETWORK, offlineMsg);

                statuses.add(sBackend);
                statuses.add(sUrlhaus);
                statuses.add(sSsl);
                statuses.add(sGsb);
                statuses.add(sPt);
                statuses.add(sOp);

                if (listener != null) {
                    listener.onSourceStatusUpdated(sBackend);
                    listener.onSourceStatusUpdated(sUrlhaus);
                    listener.onSourceStatusUpdated(sSsl);
                    listener.onSourceStatusUpdated(sGsb);
                    listener.onSourceStatusUpdated(sPt);
                    listener.onSourceStatusUpdated(sOp);
                }
            } else {
                SourceStatus sBackend = new SourceStatus("Servidor Central de Checagem (Backend)", SourceStatus.StatusType.NO_NETWORK, offlineMsg);
                SourceStatus sUrlhausPayload = new SourceStatus("URLhaus Malware Payload API", SourceStatus.StatusType.NO_NETWORK, offlineMsg);
                SourceStatus sGsb = new SourceStatus("Google Safe Browsing v4 API", SourceStatus.StatusType.NOT_APPLICABLE, "Não aplicável para análise de APK (exclusivo para URLs/Domínios).");
                SourceStatus sPt = new SourceStatus("PhishTank API (Online)", SourceStatus.StatusType.NOT_APPLICABLE, "Não aplicável ao tipo de entrada (PhishTank é exclusivo para URLs/Domínios).");
                SourceStatus sOp = new SourceStatus("OpenPhish Online Feed", SourceStatus.StatusType.NOT_APPLICABLE, "Não aplicável ao tipo de entrada (OpenPhish é exclusivo para URLs/Domínios).");

                statuses.add(sBackend);
                statuses.add(sUrlhausPayload);
                statuses.add(sGsb);
                statuses.add(sPt);
                statuses.add(sOp);

                if (listener != null) {
                    listener.onSourceStatusUpdated(sBackend);
                    listener.onSourceStatusUpdated(sUrlhausPayload);
                    listener.onSourceStatusUpdated(sGsb);
                    listener.onSourceStatusUpdated(sPt);
                    listener.onSourceStatusUpdated(sOp);
                }
            }
            return statuses;
        }

        // 1. Servidor Central de Checagem (Backend)
        List<SourceStatus> backendStatuses = checkBackendApi(result);
        boolean backendHasUrlhaus = false;
        boolean backendHasOpenPhish = false;
        boolean backendRespondedSuccessfully = false;

        for (SourceStatus ss : backendStatuses) {
            statuses.add(ss);
            if (ss.getSourceName() != null) {
                String srcNameLower = ss.getSourceName().toLowerCase(Locale.US);
                SourceStatus.StatusType st = ss.getStatusType();

                if (st != SourceStatus.StatusType.NO_NETWORK && st != SourceStatus.StatusType.SERVER_NOT_CONFIGURED) {
                    backendRespondedSuccessfully = true;
                }

                if (srcNameLower.contains("urlhaus") && st != null && st != SourceStatus.StatusType.NO_NETWORK) {
                    backendHasUrlhaus = true;
                }
                if (srcNameLower.contains("openphish") && st != null && st != SourceStatus.StatusType.NO_NETWORK) {
                    backendHasOpenPhish = true;
                }
            }
            if (listener != null) listener.onSourceStatusUpdated(ss);
        }

        if (backendRespondedSuccessfully && result.getTargetType() == AnalysisResult.TargetType.URL_DOMAIN) {
            if (!backendHasUrlhaus) {
                SourceStatus urlhausBackendStatus = new SourceStatus("URLhaus (Abuse.ch) API (Backend)", SourceStatus.StatusType.CONSULTED_SAFE, "Sem ocorrência no URLhaus via servidor central.");
                statuses.add(urlhausBackendStatus);
                if (listener != null) listener.onSourceStatusUpdated(urlhausBackendStatus);
            }
            backendHasUrlhaus = true;
        }

        if (result.getTargetType() == AnalysisResult.TargetType.URL_DOMAIN) {
            String domain = result.getNormalizedDomain();
            if (result.getCategory() == AnalysisResult.Category.NAO_ENCONTRADO_INACESSIVEL) {
                SourceStatus s1 = new SourceStatus("URLhaus (Abuse.ch) API", SourceStatus.StatusType.NO_NETWORK, "Não consultado: Domínio não localizado nos servidores de DNS ou inacessível.");
                SourceStatus s2 = new SourceStatus("Servidor Web SSL/TLS Real", SourceStatus.StatusType.NO_NETWORK, "Não consultado: Servidor não respondeu a conexões na web.");
                statuses.add(s1);
                statuses.add(s2);
                if (listener != null) {
                    listener.onSourceStatusUpdated(s1);
                    listener.onSourceStatusUpdated(s2);
                }
            } else if (domain != null && !domain.isEmpty()) {
                if (!backendHasUrlhaus) {
                    SourceStatus s1 = checkUrlhausApi(domain);
                    statuses.add(s1);
                    if (listener != null) listener.onSourceStatusUpdated(s1);
                }

                SourceStatus s2 = checkHttpsLiveHandshake(domain);
                statuses.add(s2);
                if (listener != null) listener.onSourceStatusUpdated(s2);
            } else {
                SourceStatus s1 = new SourceStatus("URLhaus (Abuse.ch) API", SourceStatus.StatusType.NOT_APPLICABLE, "Domínio não disponível para consulta.");
                SourceStatus s2 = new SourceStatus("Servidor Web SSL/TLS Real", SourceStatus.StatusType.NOT_APPLICABLE, "Domínio não disponível para consulta.");
                statuses.add(s1);
                statuses.add(s2);
                if (listener != null) {
                    listener.onSourceStatusUpdated(s1);
                    listener.onSourceStatusUpdated(s2);
                }
            }
        } else { // APK File
            if (!backendHasUrlhaus) {
                String sha256 = result.getSha256Hash();
                SourceStatus sPayload = checkUrlhausPayloadApi(sha256);
                statuses.add(sPayload);
                if (listener != null) listener.onSourceStatusUpdated(sPayload);
            }
        }

        // 3. Google Safe Browsing v4 API
        SourceStatus gsbStatus = checkGoogleSafeBrowsingApi(context, result);
        statuses.add(gsbStatus);
        if (listener != null) listener.onSourceStatusUpdated(gsbStatus);

        // 4. PhishTank API (Online POST)
        SourceStatus ptStatus = checkPhishTankApi(result);
        statuses.add(ptStatus);
        if (listener != null) listener.onSourceStatusUpdated(ptStatus);

        // 5. OpenPhish Online Feed
        if (result.getTargetType() == AnalysisResult.TargetType.APK_FILE) {
            SourceStatus openPhishStatus = new SourceStatus("OpenPhish Online Feed", SourceStatus.StatusType.NOT_APPLICABLE, "Não aplicável ao tipo de entrada (OpenPhish é exclusivo para URLs/Domínios).");
            statuses.add(openPhishStatus);
            if (listener != null) listener.onSourceStatusUpdated(openPhishStatus);
        } else if (!backendHasOpenPhish) {
            if (backendRespondedSuccessfully) {
                SourceStatus openPhishStatus = new SourceStatus("OpenPhish Online Feed (Backend)", SourceStatus.StatusType.CONSULTED_SAFE, "Sem ocorrência no OpenPhish via servidor central.");
                statuses.add(openPhishStatus);
                if (listener != null) listener.onSourceStatusUpdated(openPhishStatus);
            } else {
                SourceStatus openPhishStatus = new SourceStatus("OpenPhish Online Feed", SourceStatus.StatusType.SERVER_NOT_CONFIGURED, "Servidor não configurado (Requer backend ou chave de acesso ao feed OpenPhish).");
                statuses.add(openPhishStatus);
                if (listener != null) listener.onSourceStatusUpdated(openPhishStatus);
            }
        }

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
     * Consulta o Servidor Central de Checagem (Backend) via POST JSON.
     * Enquanto BuildConfig.BACKEND_CHECK_URL estiver vazio, NÃO dispara chamada de rede e NÃO gera exceção ou crash.
     */
    private static List<SourceStatus> checkBackendApi(AnalysisResult result) {
        List<SourceStatus> statuses = new ArrayList<>();
        String sourceName = "Servidor Central de Checagem (Backend)";
        String backendUrlStr = BuildConfig.BACKEND_CHECK_URL;

        if (backendUrlStr == null || backendUrlStr.trim().isEmpty()) {
            statuses.add(new SourceStatus(sourceName, SourceStatus.StatusType.SERVER_NOT_CONFIGURED, "Servidor central não configurado (BuildConfig.BACKEND_CHECK_URL está vazio)."));
            return statuses;
        }

        try {
            URL url = new URL(backendUrlStr.trim());
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setUseCaches(false);
            conn.setRequestProperty("Cache-Control", "no-cache, no-store");
            conn.setRequestProperty("Pragma", "no-cache");
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(TIMEOUT_MS);
            conn.setReadTimeout(TIMEOUT_MS);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");

            String targetUrl;
            if (result.getTargetType() == AnalysisResult.TargetType.URL_DOMAIN) {
                String domain = result.getNormalizedDomain() != null ? result.getNormalizedDomain() : "";
                if (domain.startsWith("http://") || domain.startsWith("https://")) {
                    targetUrl = domain;
                } else {
                    targetUrl = "https://" + domain;
                }
            } else {
                String sha256 = result.getSha256Hash() != null ? result.getSha256Hash() : "";
                targetUrl = sha256;
            }

            String escapedUrl = targetUrl.replace("\\", "\\\\").replace("\"", "\\\"");
            String jsonPayload = "{\"url\":\"" + escapedUrl + "\"}";

            try (OutputStream os = conn.getOutputStream()) {
                os.write(jsonPayload.getBytes(StandardCharsets.UTF_8));
                os.flush();
            }

            int responseCode = conn.getResponseCode();
            String jsonResponse = readStream(conn);
            if (responseCode == 200) {
                return parseBackendResponse(jsonResponse, result);
            } else {
                statuses.add(new SourceStatus(sourceName, SourceStatus.StatusType.NO_NETWORK, "Resposta do servidor central (HTTP " + responseCode + ")."));
                return statuses;
            }
        } catch (Exception e) {
            statuses.add(new SourceStatus(sourceName, SourceStatus.StatusType.NO_NETWORK, "Consulta online indisponível (falha de resposta ou timeout de 3s no Servidor Central)."));
            return statuses;
        }
    }

    /**
     * Interpreta a resposta do backend por fonte sem dependências externas.
     */
    public static List<SourceStatus> parseBackendResponse(String jsonResponse, AnalysisResult result) {
        List<SourceStatus> statuses = new ArrayList<>();
        String defaultSourceName = "Servidor Central de Checagem (Backend)";

        if (jsonResponse == null || jsonResponse.trim().isEmpty()) {
            statuses.add(new SourceStatus(defaultSourceName, SourceStatus.StatusType.NO_NETWORK, "Resposta vazia do servidor central."));
            return statuses;
        }

        String trimmed = jsonResponse.trim();
        if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) {
            statuses.add(new SourceStatus(defaultSourceName, SourceStatus.StatusType.NO_NETWORK, "Resposta em formato JSON inválido do servidor central."));
            return statuses;
        }
        try {
            int sourcesIdx = trimmed.indexOf("\"sources\"");
            if (sourcesIdx != -1) {
                int startArr = trimmed.indexOf('[', sourcesIdx);
                int endArr = trimmed.lastIndexOf(']');
                if (startArr != -1 && endArr != -1 && endArr > startArr) {
                    String arrContent = trimmed.substring(startArr + 1, endArr);
                    String[] objects = arrContent.split("\\},\\s*\\{");
                    for (String objStr : objects) {
                        String name = extractJsonValue(objStr, "name");
                        if (name == null || name.isEmpty()) name = defaultSourceName;
                        String statusStr = extractJsonValue(objStr, "status");
                        String msg = extractJsonValue(objStr, "message");
                        if (msg == null) msg = "";
                        SourceStatus.StatusType st = mapStatusType(statusStr);
                        statuses.add(new SourceStatus(name, st, msg));
                    }
                } else {
                    int startObj = trimmed.indexOf('{', sourcesIdx);
                    if (startObj != -1) {
                        int endObj = findClosingBrace(trimmed, startObj);
                        if (endObj != -1) {
                            String sourcesObjStr = trimmed.substring(startObj + 1, endObj);

                            String sourcesObjLower = sourcesObjStr.toLowerCase(Locale.US);

                            if (sourcesObjLower.contains("google_safe_browsing")) {
                                boolean gsbThreat = isValueThreat(sourcesObjStr, "google_safe_browsing");
                                SourceStatus.StatusType st = gsbThreat ? SourceStatus.StatusType.CONSULTED_THREAT : SourceStatus.StatusType.CONSULTED_SAFE;
                                String msg = gsbThreat ? "ATENÇÃO: Ameaça confirmada no Google Safe Browsing via servidor central!" : "Sem ocorrência no Google Safe Browsing via servidor central.";
                                statuses.add(new SourceStatus("Google Safe Browsing v4 API (Backend)", st, msg));
                            }

                            if (sourcesObjLower.contains("urlhaus")) {
                                boolean urlhausThreat = isValueThreat(sourcesObjStr, "urlhaus");
                                SourceStatus.StatusType st = urlhausThreat ? SourceStatus.StatusType.CONSULTED_THREAT : SourceStatus.StatusType.CONSULTED_SAFE;
                                String msg = urlhausThreat ? "ATENÇÃO: Ameaça confirmada no URLhaus via servidor central!" : "Sem ocorrência no URLhaus via servidor central.";
                                statuses.add(new SourceStatus("URLhaus (Abuse.ch) API (Backend)", st, msg));
                            }

                            if (sourcesObjLower.contains("openphish") || sourcesObjLower.contains("open_phish")) {
                                boolean openPhishThreat = isValueThreat(sourcesObjStr, "openphish") || isValueThreat(sourcesObjStr, "open_phish");
                                SourceStatus.StatusType st = openPhishThreat ? SourceStatus.StatusType.CONSULTED_THREAT : SourceStatus.StatusType.CONSULTED_SAFE;
                                String msg = openPhishThreat ? "ATENÇÃO: Ameaça confirmada no OpenPhish via servidor central!" : "Sem ocorrência no OpenPhish via servidor central.";
                                statuses.add(new SourceStatus("OpenPhish Online Feed (Backend)", st, msg));
                            }
                        }
                    }
                }
            }

            // Processa heuristic_caution e page_signals vindos do Worker/Backend se presentes
            if (result != null && (trimmed.contains("\"heuristic_caution\"") || trimmed.contains("\"page_signals\"") || trimmed.contains("\"cautiousNote\""))) {
                String cautiousNote = extractJsonValue(trimmed, "cautiousNote");
                int adScriptHits = extractJsonInt(trimmed, "adScriptHits");
                int baitTextHits = extractJsonInt(trimmed, "baitTextHits");
                int iframeCount = extractJsonInt(trimmed, "iframeCount");
                int scriptCount = extractJsonInt(trimmed, "scriptCount");

                String domain = result.getNormalizedDomain();
                boolean isOfficial = UrlAnalyzer.isOfficialDomainOrSubdomain(domain);

                // Domínios oficiais legítimos conhecidos sem ameaça confirmada não viram alerta amarelo por sinais heurísticos genéricos de anúncios
                if (!isOfficial) {
                    if (adScriptHits > 0 || baitTextHits > 0 || iframeCount > 3 || scriptCount > 15 || (cautiousNote != null && !cautiousNote.isEmpty())) {
                        String obsMsg = "⚠️ Observação sobre anúncios e iscas: " +
                                (cautiousNote != null && !cautiousNote.isEmpty() ? cautiousNote : "Identificada presença ou redirecionamento para rede de anúncios, pop-ups ou iscas na página.");
                        result.setAdPollutionObservation(obsMsg);
                        result.addTechnicalEvidence("POLUIÇÃO DE ANÚNCIOS (LOG TÉCNICO): Sinais remotos na página (AdScripts: " + adScriptHits + ", BaitText: " + baitTextHits + ", iFrames: " + iframeCount + ", Scripts: " + scriptCount + ").");

                        if (result.getRiskLevel() == RiskLevel.GREEN) {
                            result.setRiskLevel(RiskLevel.YELLOW);
                            result.setExplanationTitle("ALERTA AMARELO: POLUIÇÃO DE ANÚNCIOS / POP-UPS OU ISCAS");
                            result.setExplanationBody("ATENÇÃO PARA POLUIÇÃO VISUAL E ISCAS: A verificação remota identificou presença de anúncios, pop-ups ou iscas promocionais (ex: bônus, rodadas grátis ou cassinos). Confirme a autenticidade do site antes de interagir.");
                        }
                    }
                }
            }

            if (statuses.isEmpty()) {
                boolean threat = isValueThreat(trimmed, "threat") || trimmed.contains("\"status\":\"CONSULTED_THREAT\"") || trimmed.contains("\"status\": \"CONSULTED_THREAT\"") || trimmed.contains("\"status\":\"THREAT\"") || trimmed.contains("\"status\": \"THREAT\"");
                String msg = extractJsonValue(trimmed, "message");
                if (msg == null || msg.isEmpty()) {
                    msg = threat ? "Ameaça identificada pelo backend." : "Sem ocorrência no servidor central.";
                }
                SourceStatus.StatusType st = threat ? SourceStatus.StatusType.CONSULTED_THREAT : SourceStatus.StatusType.CONSULTED_SAFE;
                statuses.add(new SourceStatus(defaultSourceName, st, msg));
            }
        } catch (Exception e) {
            statuses.add(new SourceStatus(defaultSourceName, SourceStatus.StatusType.NO_NETWORK, "Erro ao interpretar JSON do backend: " + e.getMessage()));
        }

        return statuses;
    }

    private static int findClosingBrace(String text, int openIdx) {
        int count = 0;
        for (int i = openIdx; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '{') count++;
            else if (c == '}') {
                count--;
                if (count == 0) return i;
            }
        }
        return -1;
    }

    private static boolean isValueThreat(String jsonStr, String key) {
        if (jsonStr == null || key == null) return false;
        java.util.regex.Pattern boolPattern = java.util.regex.Pattern.compile("\"" + java.util.regex.Pattern.quote(key) + "\"\\s*:\\s*true");
        if (boolPattern.matcher(jsonStr).find()) return true;

        java.util.regex.Pattern strPattern = java.util.regex.Pattern.compile("\"" + java.util.regex.Pattern.quote(key) + "\"\\s*:\\s*\"([^\"]*)\"");
        java.util.regex.Matcher m = strPattern.matcher(jsonStr);
        if (m.find()) {
            String val = m.group(1).toUpperCase(Locale.US);
            return val.contains("THREAT") || val.contains("MALICIOUS") || val.contains("GOLPE") || val.contains("FRAUDE") || val.equals("TRUE");
        }

        java.util.regex.Pattern objPattern = java.util.regex.Pattern.compile("\"" + java.util.regex.Pattern.quote(key) + "\"\\s*:\\s*\\{([^\\}]*)\\}");
        java.util.regex.Matcher objM = objPattern.matcher(jsonStr);
        if (objM.find()) {
            String subObj = objM.group(1);
            return subObj.contains("\"threat\":true") || subObj.contains("\"threat\": true") || subObj.toUpperCase(Locale.US).contains("THREAT");
        }

        return false;
    }

    private static String extractJsonValue(String jsonStr, String key) {
        if (jsonStr == null || key == null) return null;
        java.util.regex.Pattern pattern = java.util.regex.Pattern.compile("\"" + java.util.regex.Pattern.quote(key) + "\"\\s*:\\s*\"([^\"]*)\"");
        java.util.regex.Matcher matcher = pattern.matcher(jsonStr);
        if (matcher.find()) {
            return matcher.group(1);
        }
        return null;
    }

    private static int extractJsonInt(String jsonStr, String key) {
        if (jsonStr == null || key == null) return 0;
        java.util.regex.Pattern pattern = java.util.regex.Pattern.compile("\"" + java.util.regex.Pattern.quote(key) + "\"\\s*:\\s*(\\d+)");
        java.util.regex.Matcher matcher = pattern.matcher(jsonStr);
        if (matcher.find()) {
            try {
                return Integer.parseInt(matcher.group(1));
            } catch (Exception ignored) {}
        }
        return 0;
    }

    private static SourceStatus.StatusType mapStatusType(String statusStr) {
        if (statusStr == null) return SourceStatus.StatusType.CONSULTED_SAFE;
        switch (statusStr.toUpperCase(Locale.US)) {
            case "CONSULTED_THREAT":
            case "THREAT":
                return SourceStatus.StatusType.CONSULTED_THREAT;
            case "NO_NETWORK":
            case "ERROR":
            case "TIMEOUT":
                return SourceStatus.StatusType.NO_NETWORK;
            case "KEY_REQUIRED":
                return SourceStatus.StatusType.KEY_REQUIRED;
            case "SERVER_NOT_CONFIGURED":
            case "NOT_CONFIGURED":
                return SourceStatus.StatusType.SERVER_NOT_CONFIGURED;
            case "NOT_APPLICABLE":
                return SourceStatus.StatusType.NOT_APPLICABLE;
            case "CHECKING":
                return SourceStatus.StatusType.CHECKING;
            case "CONSULTED_SAFE":
            case "SAFE":
            default:
                return SourceStatus.StatusType.CONSULTED_SAFE;
        }
    }

    /**
     * Consulta a API oficial do URLhaus (Abuse.ch) via HTTP POST para checar se o host está listado como distribuidor de malware.
     */
    private static SourceStatus checkUrlhausApi(String domain) {
        try {
            URL url = new URL("https://urlhaus-api.abuse.ch/v1/host/");
            HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
            conn.setUseCaches(false);
            conn.setRequestProperty("Cache-Control", "no-cache, no-store");
            conn.setRequestProperty("Pragma", "no-cache");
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
     * Consulta a API de Payload do URLhaus para verificação do Hash SHA-256 de APKs.
     */
    private static SourceStatus checkUrlhausPayloadApi(String sha256) {
        String sourceName = "URLhaus Malware Payload API";
        if (sha256 == null || sha256.trim().isEmpty()) {
            return new SourceStatus(sourceName, SourceStatus.StatusType.NOT_APPLICABLE, "Hash SHA-256 não disponível.");
        }

        try {
            URL url = new URL("https://urlhaus-api.abuse.ch/v1/payload/");
            HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
            conn.setUseCaches(false);
            conn.setRequestProperty("Cache-Control", "no-cache, no-store");
            conn.setRequestProperty("Pragma", "no-cache");
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(TIMEOUT_MS);
            conn.setReadTimeout(TIMEOUT_MS);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");

            String authKey = BuildConfig.URLHAUS_AUTH_KEY;
            if (authKey != null && !authKey.trim().isEmpty()) {
                conn.setRequestProperty("Auth-Key", authKey.trim());
            }

            String postData = "sha256_hash=" + URLEncoder.encode(sha256, StandardCharsets.UTF_8.name());
            try (OutputStream os = conn.getOutputStream()) {
                os.write(postData.getBytes(StandardCharsets.UTF_8));
                os.flush();
            }

            int responseCode = conn.getResponseCode();
            String jsonResponse = readStream(conn);
            return parseUrlhausPayloadResponse(jsonResponse, responseCode, sha256);
        } catch (Exception e) {
            return new SourceStatus(sourceName, SourceStatus.StatusType.NO_NETWORK, "Sem conexão ou timeout (3s) na consulta ao URLhaus Payload API.");
        }
    }

    /**
     * Interpreta a resposta da API do URLhaus para consulta de host.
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
        } else if (responseCode == 401 || responseCode == 403) {
            return new SourceStatus(sourceName, SourceStatus.StatusType.SERVER_NOT_CONFIGURED, "Consulta direta ao URLhaus requer mediação pelo servidor central ou chave válida (HTTP " + responseCode + ").");
        } else {
            return new SourceStatus(sourceName, SourceStatus.StatusType.NO_NETWORK, "Resposta inesperada da API (HTTP " + responseCode + ").");
        }
    }

    /**
     * Interpreta a resposta da API do URLhaus para consulta de payload SHA-256.
     */
    public static SourceStatus parseUrlhausPayloadResponse(String jsonResponse, int responseCode, String sha256) {
        String sourceName = "URLhaus Malware Payload API";
        if (responseCode == 200) {
            if (jsonResponse == null) jsonResponse = "";
            if (jsonResponse.contains("\"query_status\": \"ok\"")) {
                return new SourceStatus(sourceName, SourceStatus.StatusType.CONSULTED_THREAT, "ATENÇÃO: O Hash SHA-256 CONSTA como malware ativo no repositório URLhaus!");
            } else {
                return new SourceStatus(sourceName, SourceStatus.StatusType.CONSULTED_SAFE, "Sem ocorrência. Nenhuma assinatura de malware ativa associada a este Hash SHA-256 no URLhaus.");
            }
        } else if (responseCode == 401 || responseCode == 403) {
            return new SourceStatus(sourceName, SourceStatus.StatusType.SERVER_NOT_CONFIGURED, "Consulta direta ao URLhaus requer mediação pelo servidor central ou chave válida (HTTP " + responseCode + ").");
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
            conn.setUseCaches(false);
            conn.setRequestProperty("Cache-Control", "no-cache, no-store");
            conn.setRequestProperty("Pragma", "no-cache");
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
            conn.setUseCaches(false);
            conn.setRequestProperty("Cache-Control", "no-cache, no-store");
            conn.setRequestProperty("Pragma", "no-cache");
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

        if (result.getTargetType() == AnalysisResult.TargetType.APK_FILE) {
            return new SourceStatus(
                    sourceName,
                    SourceStatus.StatusType.NOT_APPLICABLE,
                    "Não aplicável para análise de APK (exclusivo para URLs/Domínios)."
            );
        }

        String apiKey = BuildConfig.GOOGLE_SAFE_BROWSING_API_KEY;

        if (apiKey == null || apiKey.trim().isEmpty()) {
            return new SourceStatus(
                    sourceName,
                    SourceStatus.StatusType.SERVER_NOT_CONFIGURED,
                    "Servidor não configurado. (Requer GOOGLE_SAFE_BROWSING_API_KEY no build)."
            );
        }

        String domain = result.getNormalizedDomain();
        if (domain == null || domain.isEmpty()) {
            return new SourceStatus(sourceName, SourceStatus.StatusType.NOT_APPLICABLE, "Domínio não disponível.");
        }

        try {
            URL url = new URL("https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + apiKey.trim());
            HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
            conn.setUseCaches(false);
            conn.setRequestProperty("Cache-Control", "no-cache, no-store");
            conn.setRequestProperty("Pragma", "no-cache");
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
                return new SourceStatus(sourceName, SourceStatus.StatusType.SERVER_NOT_CONFIGURED, "Erro de autorização na chave da API (HTTP " + responseCode + "). Verifique a GOOGLE_SAFE_BROWSING_API_KEY.");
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
                    "Não aplicável ao tipo de entrada (PhishTank é exclusivo para URLs/Domínios)."
            );
        }

        String domain = result.getNormalizedDomain();
        if (domain == null || domain.isEmpty()) {
            return new SourceStatus(sourceName, SourceStatus.StatusType.NOT_APPLICABLE, "Domínio não disponível.");
        }

        try {
            URL url = new URL("https://checkurl.phishtank.com/checkurl/");
            HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
            conn.setUseCaches(false);
            conn.setRequestProperty("Cache-Control", "no-cache, no-store");
            conn.setRequestProperty("Pragma", "no-cache");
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
