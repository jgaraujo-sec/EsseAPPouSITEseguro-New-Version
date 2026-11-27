package br.com.esseappsiteeseguro.app.analyzer;

import br.com.esseappsiteeseguro.app.model.AnalysisResult;
import br.com.esseappsiteeseguro.app.model.RiskLevel;
import br.com.esseappsiteeseguro.app.model.SourceStatus;

import java.net.HttpURLConnection;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.HttpsURLConnection;

/**
 * Analisador técnico de URLs e Domínios com:
 * 1. Suporte a entrada simples (ex: www.site.com ou dominio.com.br sem http/https).
 * 2. Teste de conectividade e existência real em segundo plano com timeout (3s).
 * 3. Diferenciação precisa de status: DNS Failure (UnknownHostException), HTTP/Bloqueio (403/405/redirects) e Falha de Rede/Timeout.
 * 4. Detecção de Punycode (xn--), IP direto, '@' na URL e excesso de subdomínios.
 * 5. Proteção estrita anti-falso positivo (\b e whitelist de palavras benignas).
 */
public class UrlAnalyzer {

    private static final int NETWORK_TIMEOUT_MS = 3000;

    // Encurtadores de URL conhecidos
    private static final Set<String> SHORTENERS = new HashSet<>(Arrays.asList(
            "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy",
            "shorturl.at", "linktr.ee", "ow.ly", "goo.gl", "v.gd", "s.id", "rebrand.ly"
    ));

    // TLDs estatisticamente abusados em campanhas de golpe/malware
    private static final Set<String> ABUSED_TLDS = new HashSet<>(Arrays.asList(
            "top", "xyz", "biz", "tk", "ml", "ga", "cf", "gq", "work",
            "click", "zip", "mov", "cc", "icu", "monster", "fit", "rest", "buzz", "cam", "sbs", "vip"
    ));

    // TLDs explicitamente de Conteúdo Adulto / Pornográfico
    private static final Set<String> ADULT_TLDS = new HashSet<>(Arrays.asList(
            "porn", "xxx", "sex", "adult", "strip", "tube", "cam"
    ));

    // Multi-part TLDs comuns para cálculo preciso de subdomínios
    private static final Set<String> DOUBLE_TLDS = new HashSet<>(Arrays.asList(
            "com.br", "net.br", "org.br", "gov.br", "edu.br", "co.uk", "com.au", "co.jp"
    ));

    // Whitelist de palavras benignas comuns contendo sub-strings como mod, xx, xxx, text, sex
    private static final Set<String> BENIGN_WHITELIST = new HashSet<>(Arrays.asList(
            "modal", "modelo", "moderno", "modulo", "modulos", "max", "extra", "texto", "contexto",
            "sexta", "fixo", "mode", "model", "modem", "modern", "modify", "moderate", "module",
            "modular", "maximum", "suffix", "prefix", "text", "next", "complex", "index",
            "proxy", "syntax", "express", "flex", "fix", "box", "taxonomy", "bissexto", "unissex",
            "modelos", "secular", "secundario", "secao"
    ));

    // Regex para IPv4 e IPv6
    private static final Pattern IPV4_PATTERN = Pattern.compile("^(\\d{1,3}\\.){3}\\d{1,3}$");
    private static final Pattern IPV6_PATTERN = Pattern.compile("^\\[?[0-9a-fA-F:]+]?$");

    /**
     * Resultado interno do teste real de conectividade web.
     */
    public static class ConnectivityInfo {
        public boolean exists = false;
        public boolean dnsResolved = false;
        public boolean hasHttps = false;
        public boolean hasHttp = false;
        public int statusCode = -1;
        public String errorMessage = "";
        public Reason reason = Reason.OK;

        public enum Reason {
            OK,
            DNS_FAILURE,
            HTTP_BLOCKED_OR_RESPONDED,
            NETWORK_TIMEOUT_OR_FAILURE
        }
    }

    private static class ProbeResult {
        boolean responded = false;
        boolean dnsFailed = false;
        boolean timedOut = false;
        int statusCode = -1;
    }

    /**
     * Analisa a URL ou domínio fornecido.
     */
    public static AnalysisResult analyzeUrl(String inputRaw) {
        if (inputRaw == null) inputRaw = "";
        String trimmed = inputRaw.trim();
        AnalysisResult result = new AnalysisResult(trimmed, AnalysisResult.TargetType.URL_DOMAIN);

        if (trimmed.isEmpty()) {
            result.setRiskLevel(RiskLevel.RED);
            result.setExplanationTitle("ALERTA VERMELHO: Entrada vazia");
            result.setExplanationBody("Nenhum endereço ou domínio foi fornecido para análise.");
            result.addTechnicalEvidence("Nenhuma URL ou domínio inserido.");
            populateOfflineSources(result);
            return result;
        }

        // Normalização do host e domínio
        String host = extractHost(trimmed);
        String hostWithoutWww = host.startsWith("www.") ? host.substring(4) : host;
        String normalizedDomain = hostWithoutWww.isEmpty() ? host : hostWithoutWww;
        result.setNormalizedDomain(normalizedDomain);

        int riskScore = 0;

        // 1. Verificação de Punycode (xn--) -> IDN Spoofing
        if (host.contains("xn--")) {
            riskScore += 3;
            result.addTechnicalEvidence("CRÍTICO: Domínio contém Punycode (xn--), indicando alto risco de ataque por homografia (IDN spoofing / imitação de domínio legítimo).");
        }

        // 2. Verificação de Endereço IP Direto
        if (isDirectIpAddress(host)) {
            riskScore += 2;
            result.addTechnicalEvidence("ATENÇÃO: A URL utiliza um endereço IP direto (" + host + ") em vez de um nome de domínio. Prática frequentemente associada a servidores de phishing ou comando e controle (C2) sem registro DNS.");
        }

        // 3. Verificação de Caractere '@' na URL
        if (trimmed.contains("@")) {
            riskScore += 3;
            result.addTechnicalEvidence("CRÍTICO: Presença do caractere '@' na URL. Técnica de engenharia social usada para ofuscar o destino real (o navegador ignora o texto antes do '@' e conecta ao host que segue).");
        }

        // 4. Verificação de Encurtadores de URL
        if (SHORTENERS.contains(hostWithoutWww)) {
            riskScore += 1;
            result.addTechnicalEvidence("ATENÇÃO: O domínio pertence a um serviço de encurtamento de URL (" + hostWithoutWww + "). Encurtadores ocultam o destino real final.");
        }

        // 5. Verificação de Excesso de Subdomínios (spoofing de marcas)
        String[] hostParts = hostWithoutWww.split("\\.");
        if (isExcessiveSubdomains(hostWithoutWww, hostParts)) {
            riskScore += 1;
            result.addTechnicalEvidence("ATENÇÃO: Estrutura excessiva de subdomínios (" + hostParts.length + " níveis). Técnica comum para simular marcas em subdomínios (ex: marca.banco.login.site-falso.com).");
        }

        // 6. Verificação de TLDs abusados
        String tld = "";
        if (hostParts.length >= 2) {
            tld = hostParts[hostParts.length - 1].toLowerCase(Locale.US);
            if (ABUSED_TLDS.contains(tld)) {
                riskScore += 1;
                result.addTechnicalEvidence("ATENÇÃO: Utiliza TLD de topo (." + tld + ") com alto histórico estatístico de registros maliciosos.");
            }
        }

        // 7. DISTINÇÃO ESTREITA DE CATEGORIA: GOLPE / FRAUDE / MALWARE vs CONTEÚDO ADULTO / PORNOGRÁFICO
        boolean isScam = checkScamPatternsWithAntiFalsePositive(trimmed, result);
        boolean isAdult = checkAdultContentPatternsWithAntiFalsePositive(trimmed, tld, result);

        if (isScam) {
            riskScore += 2;
            result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
        } else if (isAdult) {
            result.setCategory(AnalysisResult.Category.CONTEUDO_ADULTO_PORNOGRAFICO);
        }

        // 8. TESTE DE CONECTIVIDADE E EXISTÊNCIA REAL EM SEGUNDO PLANO (TIMEOUT 3s)
        ConnectivityInfo connInfo = checkRealConnectivity(host);

        if (!connInfo.exists) {
            result.setCategory(AnalysisResult.Category.NAO_ENCONTRADO_INACESSIVEL);
            result.setRiskLevel(RiskLevel.YELLOW);

            if (connInfo.reason == ConnectivityInfo.Reason.DNS_FAILURE) {
                result.setExplanationTitle("ALERTA AMARELO: FALHA DE RESOLUÇÃO DNS");
                result.setExplanationBody("ENDEREÇO NÃO LOCALIZADO: O domínio/site informado '" + normalizedDomain +
                        "' não foi localizado nos servidores de DNS (UnknownHostException). Verifique se o endereço foi digitado corretamente.");
                result.addTechnicalEvidence("CONEXÃO REAL: " + connInfo.errorMessage);
                result.addTechnicalEvidence("VERIFICAÇÃO DNS: O domínio não possui registro DNS ativo ou expirou.");
            } else {
                result.setExplanationTitle("ALERTA AMARELO: FALHA DE REDE / TIMEOUT");
                result.setExplanationBody("SEM RESPOSTA DE REDE: O servidor do endereço '" + normalizedDomain +
                        "' não respondeu a conexões na web dentro do limite de 3 segundos (Timeout / Falha de rede).");
                result.addTechnicalEvidence("CONEXÃO REAL: " + connInfo.errorMessage);
                result.addTechnicalEvidence("VERIFICAÇÃO REDE: O site não respondeu a requisições HTTPS nem HTTP no tempo limite de 3 segundos.");
            }
            populateOfflineSources(result);
            return result;
        }

        // Registra detalhes da resposta ativa do servidor
        if (connInfo.hasHttps) {
            if (connInfo.statusCode == 403 || connInfo.statusCode == 405) {
                result.addTechnicalEvidence("CONEXÃO HTTPS ATIVA: O servidor respondeu com código HTTP " + connInfo.statusCode +
                        " (Acesso restrito / Bloqueio de sonda automatizada). O site encontra-se ATIVO.");
            } else if (connInfo.statusCode >= 300 && connInfo.statusCode < 400) {
                result.addTechnicalEvidence("CONEXÃO HTTPS ATIVA: O servidor respondeu com código HTTP " + connInfo.statusCode +
                        " (Redirecionamento). O site encontra-se ATIVO.");
            } else {
                result.addTechnicalEvidence("CONEXÃO HTTPS ATIVA: O servidor respondeu com certificado SSL/TLS funcional (HTTP " + connInfo.statusCode + ").");
            }
        } else if (connInfo.hasHttp) {
            if (connInfo.statusCode == 403 || connInfo.statusCode == 405) {
                result.addTechnicalEvidence("ATENÇÃO: O servidor respondeu via HTTP com código " + connInfo.statusCode +
                        " (Acesso restrito / Bloqueio de sonda automatizada). O site encontra-se ATIVO.");
            } else {
                result.addTechnicalEvidence("ATENÇÃO: O servidor respondeu apenas em HTTP sem SSL/TLS criptografado (HTTP " + connInfo.statusCode + ").");
            }
        }

        if (!connInfo.hasHttps) {
            riskScore += 1;
        }

        // 9. CONSOLIDAÇÃO DO NÍVEL DE ALERTA E EXPLICAÇÃO
        if (result.getCategory() == AnalysisResult.Category.GOLPE_FRAUDE_MALWARE || riskScore >= 3) {
            result.setRiskLevel(RiskLevel.RED);
            if (result.getCategory() != AnalysisResult.Category.GOLPE_FRAUDE_MALWARE) {
                result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
            }
            result.setExplanationTitle("ALERTA VERMELHO: GOLPE / FRAUDE / MALWARE DETECTADO");
            result.setExplanationBody("ATENÇÃO MÁXIMA: Foram identificadas evidências concretas de engenharia social, golpe financeiro ou características maliciosas combinadas. Não insira senhas, dados bancários ou códigos de verificação neste endereço.");
        } else if (result.getCategory() == AnalysisResult.Category.CONTEUDO_ADULTO_PORNOGRAFICO) {
            result.setRiskLevel(RiskLevel.YELLOW);
            result.setExplanationTitle("ALERTA AMARELO: CONTEÚDO ADULTO / PORNOGRÁFICO");
            result.setExplanationBody("CATEGORIA CONTEÚDO ADULTO: O endereço analisado foi classificado na categoria de CONTEÚDO ADULTO / PORNOGRÁFICO. Esta rotulagem é restrita à natureza do conteúdo e se distingue expressamente de golpes bancários ou malwares, exigindo atenção quanto à privacidade e restrição de idade.");
        } else if (riskScore >= 1) {
            result.setRiskLevel(RiskLevel.YELLOW);
            result.setExplanationTitle("ALERTA AMARELO: ATENÇÃO / RISCO MÉDIO OU SUSPEITO");
            result.setExplanationBody("CUIDADO: Foram encontrados elementos que exigem cautela (ex: ausência de HTTPS, encurtador de link ou estrutura de subdomínio incomum). Confirmar a fonte antes de navegar.");
        } else {
            result.setRiskLevel(RiskLevel.GREEN);
            result.setCategory(AnalysisResult.Category.GERAL_SEGURO);
            result.setExplanationTitle("ALERTA VERDE: SEGURO / BAIXO RISCO IDENTIFICADO");
            result.setExplanationBody("VERIFICAÇÃO OK: Não foram encontrados indícios técnicos de golpes, phishing, malwares ou conteúdo adulto nas análises do domínio.");
            if (result.getTechnicalEvidences().isEmpty()) {
                result.addTechnicalEvidence("Domínio acessível, com estrutura normal e ausência de padrões suspeitos conhecidos.");
            }
        }

        populateOfflineSources(result);
        return result;
    }

    /**
     * Normaliza a entrada extraindo o host sem exigência de http:// ou https:// ao digitar.
     */
    private static String extractHost(String rawInput) {
        String lower = rawInput.toLowerCase(Locale.US).trim();
        if (lower.startsWith("https://")) {
            lower = lower.substring(8);
        } else if (lower.startsWith("http://")) {
            lower = lower.substring(7);
        }
        int userinfoIdx = lower.indexOf('@');
        if (userinfoIdx != -1) {
            lower = lower.substring(userinfoIdx + 1);
        }
        int slashIdx = lower.indexOf('/');
        if (slashIdx != -1) {
            lower = lower.substring(0, slashIdx);
        }
        int colonIdx = lower.indexOf(':');
        if (colonIdx != -1) {
            lower = lower.substring(0, colonIdx);
        }
        return lower;
    }

    /**
     * Executa teste real de conectividade em segundo plano:
     * Tenta HTTPS (HEAD + fallback GET). Se falhar sem DNS error, tenta HTTP (HEAD + fallback GET).
     */
    private static ConnectivityInfo checkRealConnectivity(String host) {
        ConnectivityInfo info = new ConnectivityInfo();
        if (host == null || host.isEmpty()) {
            info.errorMessage = "Endereço em branco";
            info.reason = ConnectivityInfo.Reason.DNS_FAILURE;
            return info;
        }

        // 1. Tenta HTTPS primeiro (HEAD e fallback GET)
        ProbeResult httpsResult = probeUrl("https://" + host);
        if (httpsResult.dnsFailed) {
            info.exists = false;
            info.dnsResolved = false;
            info.reason = ConnectivityInfo.Reason.DNS_FAILURE;
            info.errorMessage = "Domínio não encontrado nos servidores DNS (UnknownHostException)";
            return info;
        }

        if (httpsResult.responded) {
            info.exists = true;
            info.dnsResolved = true;
            info.hasHttps = true;
            info.statusCode = httpsResult.statusCode;
            if (httpsResult.statusCode == 403 || httpsResult.statusCode == 405) {
                info.reason = ConnectivityInfo.Reason.HTTP_BLOCKED_OR_RESPONDED;
            } else {
                info.reason = ConnectivityInfo.Reason.OK;
            }
            return info;
        }

        // 2. Tenta HTTP se o HTTPS não respondeu (HEAD e fallback GET)
        ProbeResult httpResult = probeUrl("http://" + host);
        if (httpResult.dnsFailed) {
            info.exists = false;
            info.dnsResolved = false;
            info.reason = ConnectivityInfo.Reason.DNS_FAILURE;
            info.errorMessage = "Domínio não encontrado nos servidores DNS (UnknownHostException)";
            return info;
        }

        if (httpResult.responded) {
            info.exists = true;
            info.dnsResolved = true;
            info.hasHttps = false;
            info.hasHttp = true;
            info.statusCode = httpResult.statusCode;
            if (httpResult.statusCode == 403 || httpResult.statusCode == 405) {
                info.reason = ConnectivityInfo.Reason.HTTP_BLOCKED_OR_RESPONDED;
            } else {
                info.reason = ConnectivityInfo.Reason.OK;
            }
            return info;
        }

        // Nem HTTPS nem HTTP responderam (e não foi erro de DNS)
        info.exists = false;
        info.dnsResolved = true; // DNS funcionou, mas a porta/servidor não respondeu
        info.reason = ConnectivityInfo.Reason.NETWORK_TIMEOUT_OR_FAILURE;
        info.errorMessage = "Servidor não respondeu a conexões na web (Timeout de 3s / Falha de rede)";
        return info;
    }

    /**
     * Sonda uma URL enviando requisição HEAD e realizando fallback para GET leve em caso de recusa/bloqueio.
     */
    private static ProbeResult probeUrl(String urlStr) {
        ProbeResult result = new ProbeResult();

        // 1. Tenta HEAD
        HttpURLConnection conn = null;
        try {
            URL url = new URL(urlStr);
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(NETWORK_TIMEOUT_MS);
            conn.setReadTimeout(NETWORK_TIMEOUT_MS);
            conn.setRequestMethod("HEAD");
            conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
            conn.setInstanceFollowRedirects(true);

            int code = conn.getResponseCode();
            if (code > 0) {
                result.responded = true;
                result.statusCode = code;
                return result;
            }
        } catch (UnknownHostException e) {
            result.dnsFailed = true;
            return result;
        } catch (SocketTimeoutException e) {
            result.timedOut = true;
        } catch (Exception ignored) {
            // Rejeição de HEAD ou falha de SSL - prossegue para fallback GET leve
        } finally {
            if (conn != null) {
                try { conn.disconnect(); } catch (Exception ignored) {}
            }
        }

        // 2. Fallback: GET leve (HEAD pode ser bloqueado por servidores ou firewalls)
        try {
            URL url = new URL(urlStr);
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(NETWORK_TIMEOUT_MS);
            conn.setReadTimeout(NETWORK_TIMEOUT_MS);
            conn.setRequestMethod("GET");
            conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
            conn.setRequestProperty("Range", "bytes=0-0");
            conn.setInstanceFollowRedirects(true);

            int code = conn.getResponseCode();
            if (code > 0) {
                result.responded = true;
                result.statusCode = code;
                return result;
            }
        } catch (UnknownHostException e) {
            result.dnsFailed = true;
            return result;
        } catch (SocketTimeoutException e) {
            result.timedOut = true;
        } catch (Exception ignored) {
        } finally {
            if (conn != null) {
                try { conn.disconnect(); } catch (Exception ignored) {}
            }
        }

        return result;
    }

    private static boolean isDirectIpAddress(String host) {
        if (host == null) return false;
        return IPV4_PATTERN.matcher(host).matches() || IPV6_PATTERN.matcher(host).matches();
    }

    private static boolean isExcessiveSubdomains(String hostWithoutWww, String[] hostParts) {
        if (hostParts == null || hostParts.length < 4) return false;
        if (isDirectIpAddress(hostWithoutWww)) return false;

        // Trata TLDs de duas partes ex: com.br
        String suffix = hostParts[hostParts.length - 2] + "." + hostParts[hostParts.length - 1];
        if (DOUBLE_TLDS.contains(suffix.toLowerCase(Locale.US))) {
            return hostParts.length >= 5;
        }
        return true;
    }

    /**
     * Verifica padrões estritos de GOLPE / FRAUDE / MALWARE com regex \b e whitelist.
     */
    private static boolean checkScamPatternsWithAntiFalsePositive(String fullInput, AnalysisResult result) {
        String lowerInput = fullInput.toLowerCase(Locale.US);
        boolean detected = false;

        String[] scamPatternsHigh = {
                "\\bpix[-_]?premiado\\b",
                "\\burubu[-_]?do[-_]?pix\\b",
                "\\bcancelamento[-_]?compra\\b",
                "\\bresgate[-_]?valores\\b",
                "\\brecadastramento[-_]?bancario\\b",
                "\\bliberacao[-_]?credito\\b",
                "\\btaxa[-_]?alfandegaria\\b",
                "\\bcorreios[-_]?taxa\\b",
                "\\banistia[-_]?divida\\b",
                "\\bipva[-_]?desconto\\b",
                "\\bsuporte[-_]?whatsapp[-_]?oficial\\b",
                "\\bsorteio[-_]?pix\\b"
        };

        for (String patternStr : scamPatternsHigh) {
            Pattern pattern = Pattern.compile(patternStr, Pattern.CASE_INSENSITIVE);
            Matcher matcher = pattern.matcher(lowerInput);
            if (matcher.find()) {
                result.addTechnicalEvidence("GOLPE / FRAUDE: Padrão textual de engenharia social identificado: \"" + matcher.group() + "\".");
                detected = true;
            }
        }

        // Tokens curtos isolados: \bmod\b, \bxx\b, \bxxx\b
        String[] shortTokens = {"mod", "xx", "xxx"};
        for (String token : shortTokens) {
            Pattern pattern = Pattern.compile("\\b" + Pattern.quote(token) + "\\b", Pattern.CASE_INSENSITIVE);
            Matcher matcher = pattern.matcher(lowerInput);
            if (matcher.find()) {
                String matchedWord = matcher.group().toLowerCase(Locale.US);
                if (!isWordInBenignWhitelist(matchedWord, lowerInput)) {
                    result.addTechnicalEvidence("SUSPEITO: Presença isolada do token \"" + matchedWord + "\" fora do contexto de palavras benignas conhecidas.");
                    detected = true;
                }
            }
        }

        return detected;
    }

    /**
     * Verifica padrões de CONTEÚDO ADULTO / PORNOGRÁFICO com distinção clara de fraudes bancárias.
     */
    private static boolean checkAdultContentPatternsWithAntiFalsePositive(String fullInput, String tld, AnalysisResult result) {
        String lowerInput = fullInput.toLowerCase(Locale.US);

        if (ADULT_TLDS.contains(tld)) {
            result.addTechnicalEvidence("CONTEÚDO ADULTO: Domínio utiliza TLD específico de conteúdo adulto (." + tld + ").");
            return true;
        }

        String[] adultPatterns = {
                "\\bporn\\b", "\\bporno\\b", "\\bxxx\\b", "\\badult\\b",
                "\\bhentai\\b", "\\berotic\\b", "\\berotica\\b", "\\bsexo\\b",
                "\\bputaria\\b", "\\bcamgirl\\b", "\\bcamgirls\\b", "\\bonlyfans\\b",
                "\\bxvideos\\b", "\\bpornhub\\b", "\\bredtube\\b", "\\byouporn\\b"
        };

        for (String patternStr : adultPatterns) {
            Pattern pattern = Pattern.compile(patternStr, Pattern.CASE_INSENSITIVE);
            Matcher matcher = pattern.matcher(lowerInput);
            if (matcher.find()) {
                String matchedWord = matcher.group().toLowerCase(Locale.US);
                if (!isWordInBenignWhitelist(matchedWord, lowerInput)) {
                    result.addTechnicalEvidence("CONTEÚDO ADULTO: Padrão textual de conteúdo adulto/pornográfico identificado: \"" + matchedWord + "\".");
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Valida se o termo encontrado faz parte de alguma palavra benigna legítima.
     */
    private static boolean isWordInBenignWhitelist(String matchedToken, String fullText) {
        String[] words = fullText.split("[^a-zA-Z0-9_]");
        for (String word : words) {
            if (word.contains(matchedToken)) {
                if (BENIGN_WHITELIST.contains(word.toLowerCase(Locale.US))) {
                    return true; // É palavra inocente como "modelo", "modal", "contexto", "sexta", "fixo", etc.
                }
            }
        }
        return false;
    }

    /**
     * Preenche a base de fontes offline oficiais.
     */
    private static void populateOfflineSources(AnalysisResult result) {
        result.addOfflineSource(new SourceStatus(
                "CERT.br",
                SourceStatus.StatusType.INFO,
                "Diretrizes e recomendações oficiais de prevenção a Phishing e Engenharia Social em domínios."
        ));

        result.addOfflineSource(new SourceStatus(
                "Consumidor.gov.br / Senacon",
                SourceStatus.StatusType.INFO,
                "Base oficial do Ministério da Justiça para verificação de registros e denúncias de estelionato comercial."
        ));

        result.addOfflineSource(new SourceStatus(
                "Anatel",
                SourceStatus.StatusType.INFO,
                "Regulamentação de bloqueio de sites/aplicativos piratas e domínios clandestinos de telecomunicações."
        ));

        result.addOfflineSource(new SourceStatus(
                "Banco Central do Brasil (BCB)",
                SourceStatus.StatusType.INFO,
                "Alertas oficiais sobre golpe do resgate de valores, falsas centrais de atendimento e chaves PIX."
        ));

        result.addOfflineSource(new SourceStatus(
                "Polícia Federal / Delegacias Cibernéticas",
                SourceStatus.StatusType.INFO,
                "Protocolos de identificação e registro de crimes virtuais, estelionato digital e invasão de dispositivo."
        ));

        result.addOfflineSource(new SourceStatus(
                "Google Safe Browsing & Play Protect",
                SourceStatus.StatusType.INFO,
                "Critérios de arquitetura e reputação oficial para avaliação de domínios e arquivos Android."
        ));

        result.addOfflineSource(new SourceStatus(
                "Abuse.ch / URLhaus",
                SourceStatus.StatusType.INFO,
                "Base global colaborativa de inteligência contra distribuição de malware e phishing ativo."
        ));

        result.addOfflineSource(new SourceStatus(
                "PhishTank / OpenPhish",
                SourceStatus.StatusType.INFO,
                "Bases oficiais de rastreamento comunitário de URLs de Phishing reportadas."
        ));
    }
}
