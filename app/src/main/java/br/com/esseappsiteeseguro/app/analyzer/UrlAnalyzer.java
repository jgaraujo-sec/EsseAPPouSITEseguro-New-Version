package br.com.esseappsiteeseguro.app.analyzer;

import br.com.esseappsiteeseguro.app.model.AnalysisResult;
import br.com.esseappsiteeseguro.app.model.RiskLevel;
import br.com.esseappsiteeseguro.app.model.SourceStatus;

import java.net.HttpURLConnection;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Analisador técnico conservador e expandido de URLs e Domínios com:
 * 1. Normalização de entrada, extração de host/IP e detecção de encadeamentos.
 * 2. Análise de Typosquatting (Distância Levenshtein), Brand Stuffing, Falso "www" e Substituição Visual/l33t.
 * 3. Detecção de Ofuscação (%25), Parâmetros de Redirecionamento Aberto, Payloads Base64 e Gatilhos de Download (.apk/.exe).
 * 4. Mapeamento de Hospedagem/Túneis Gratuitos e Portas Atípicas.
 * 5. Mapeamento de Cadeia de Redirecionamentos HTTP (301/302/307/308 via Location com limite de saltos).
 * 6. Heurística ponderada contra falsos positivos.
 */
public class UrlAnalyzer {

    private static final int NETWORK_TIMEOUT_MS = 3000;

    // Encurtadores de URL conhecidos
    private static final Set<String> SHORTENERS = new HashSet<>(Arrays.asList(
            "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy",
            "shorturl.at", "linktr.ee", "ow.ly", "goo.gl", "v.gd", "s.id", "rebrand.ly", "encurtador.com.br"
    ));

    // Domínios oficiais conhecidos no Brasil e globais (exceção para anti-falso positivo)
    private static final Set<String> OFFICIAL_DOMAINS = new HashSet<>(Arrays.asList(
            "google.com",
            "google.com.br",
            "youtube.com",
            "correios.com.br",
            "bb.com.br",
            "bancodobrasil.com.br",
            "caixa.gov.br",
            "caixa.com.br",
            "itau.com.br",
            "bradesco.com.br",
            "santander.com.br",
            "nubank.com.br",
            "bancointer.com.br",
            "c6bank.com.br",
            "pagbank.com.br",
            "pagseguro.com.br",
            "mercadopago.com.br",
            "mercadolivre.com.br",
            "inss.gov.br",
            "detran.sp.gov.br"
    ));

    // SLDs oficiais para cálculo de Typosquatting
    private static final Set<String> OFFICIAL_SLDS = new HashSet<>(Arrays.asList(
            "gov", "correios", "receita", "bb", "bancodobrasil", "caixa",
            "itau", "bradesco", "santander", "nubank", "bancointer",
            "mercadopago", "mercadolivre", "inss", "detran"
    ));

    // Termos visados no Brasil para detecção de imitação / subdomínios enganosos
    private static final Set<String> TARGETED_TERMS = new HashSet<>(Arrays.asList(
            "gov", "govbr", "receita", "inss", "detran", "correios", "pix", "caixa",
            "bradesco", "itau", "santander", "nubank", "banco"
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

    // Plataformas de Hospedagem / Túneis Gratuitos
    private static final Set<String> FREE_HOSTING_DOMAINS = new HashSet<>(Arrays.asList(
            "ngrok.io", "ngrok-free.app", "trycloudflare.com", "workers.dev",
            "pages.dev", "vercel.app", "netlify.app", "github.io", "firebaseapp.com",
            "web.app", "blogspot.com", "glitch.me", "herokuapp.com", "000webhostapp.com",
            "site123.me", "wixsite.com"
    ));

    // Conjunto de TLDs genéricos e de código de país (ccTLDs) reconhecidos e ativos na IANA
    private static final Set<String> VALID_KNOWN_TLDS = new HashSet<>(Arrays.asList(
            "com", "org", "net", "gov", "edu", "mil", "int", "br", "io", "app", "dev", "ai", "co", "me",
            "info", "biz", "online", "site", "store", "tech", "top", "xyz", "club", "live", "shop", "space",
            "link", "vip", "win", "one", "icu", "today", "work", "company", "solutions", "digital", "agency",
            "global", "group", "center", "world", "cloud", "systems", "expert", "news", "support", "services",
            "capital", "finance", "bank", "cc", "tv", "us", "uk", "ca", "de", "fr", "es", "it", "pt", "nl",
            "ru", "cn", "jp", "kr", "au", "in", "mx", "ar", "cl", "pe", "uy", "py", "bo", "ec", "ve", "gt",
            "cr", "pa", "sv", "hn", "ni", "do", "pr", "ch", "at", "be", "se", "no", "fi", "dk", "cz", "pl",
            "gr", "tr", "ua", "ro", "hu", "sk", "bg", "ie", "nz", "sg", "hk", "tw", "my", "id", "ph", "th",
            "vn", "za", "eg", "ng", "ke", "ma", "sa", "ae", "il", "qa", "kw", "om", "bh", "pro", "mobi",
            "asia", "jobs", "tel", "travel", "cat", "coop", "museum", "aero", "porn", "xxx", "sex", "adult",
            "page", "build", "media", "press", "email", "chat", "social", "blog", "design", "art", "studio"
    ));

    private static final Set<String> VALID_CCTLDS = new HashSet<>(Arrays.asList(
            "br", "us", "uk", "ca", "de", "fr", "es", "it", "pt", "nl", "ru", "cn", "jp", "kr", "au", "in",
            "mx", "ar", "cl", "pe", "uy", "py", "bo", "co", "ec", "ve", "gt", "cr", "pa", "sv", "hn", "ni",
            "do", "pr", "ch", "at", "be", "se", "no", "fi", "dk", "cz", "pl", "gr", "tr", "ua", "ro", "hu",
            "sk", "bg", "ie", "nz", "sg", "hk", "tw", "my", "id", "ph", "th", "vn", "za", "eg", "ng", "ke",
            "ma", "sa", "ae", "il", "qa", "kw", "om", "bh", "io", "ai", "me", "cc", "tv", "la", "ag", "bz",
            "so", "fm", "to", "sc", "nu", "st", "sh", "ws", "am", "by", "ee", "lv", "lt", "md", "ge", "az",
            "kz", "uz", "tm", "tj", "kg", "mn"
    ));

    /**
     * Pré-validação de domínio/TLD: verifica se a extensão de topo é uma extensão válida/reconhecida da IANA.
     * Retorna true se o TLD for inválido, inexistente, não roteável (ex: .nt, .invalid, .local) ou atípico.
     */
    public static boolean isInvalidOrAtypicalTld(String tld) {
        if (tld == null) return true;
        String cleanTld = tld.trim().toLowerCase(Locale.US);
        if (cleanTld.isEmpty()) return true;

        // TLDs explicitamente inválidos, inexistentes ou não roteáveis na web pública
        if (cleanTld.equals("nt") || cleanTld.equals("invalid") || cleanTld.equals("local") ||
            cleanTld.equals("localhost") || cleanTld.equals("test") || cleanTld.equals("example") ||
            cleanTld.equals("internal") || cleanTld.equals("lan") || cleanTld.equals("onion")) {
            return true;
        }

        if (VALID_KNOWN_TLDS.contains(cleanTld)) {
            return false;
        }

        if (cleanTld.length() == 2) {
            return !VALID_CCTLDS.contains(cleanTld);
        }

        if (!cleanTld.matches("^[a-z]{2,12}$")) {
            return true;
        }

        return false;
    }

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
     * Valida estritamente se uma string é um IP literal IPv4 válido com 4 octetos entre 0 e 255.
     */
    public static boolean isValidIpv4(String ip) {
        if (ip == null || ip.trim().isEmpty()) return false;
        String clean = ip.trim();
        if (!IPV4_PATTERN.matcher(clean).matches()) return false;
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

    public static class RedirectChainResult {
        public final List<String> hops = new ArrayList<>();
        public String finalUrl = "";
        public boolean redirectsToDifferentDomain = false;
        public boolean redirectsToIp = false;
        public boolean redirectsToInsecureHttp = false;
        public boolean redirectsToDirectDownload = false;
    }

    private static Set<String> assetAdultDomains = null;

    public static synchronized void loadAdultDomainsFromAssets(android.content.Context context) {
        if (context == null || assetAdultDomains != null) return;
        assetAdultDomains = new HashSet<>();
        try (java.io.BufferedReader br = new java.io.BufferedReader(new java.io.InputStreamReader(
                context.getAssets().open("adult_domains.txt"), java.nio.charset.StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim().toLowerCase(Locale.US);
                if (!line.isEmpty() && !line.startsWith("#")) {
                    assetAdultDomains.add(line);
                }
            }
        } catch (Exception ignored) {
        }
    }

    public static Set<String> getAssetAdultDomains() {
        return assetAdultDomains;
    }

    public static AnalysisResult analyzeUrl(android.content.Context context, String inputRaw, boolean isDeviceOffline) {
        if (context != null) {
            loadAdultDomainsFromAssets(context);
        }
        return analyzeUrl(inputRaw, isDeviceOffline);
    }

    public static AnalysisResult analyzeUrl(android.content.Context context, String inputRaw) {
        if (context != null) {
            loadAdultDomainsFromAssets(context);
        }
        boolean isOffline = (context != null && !br.com.esseappsiteeseguro.app.util.NetworkUtil.isNetworkAvailable(context));
        return analyzeUrl(inputRaw, isOffline);
    }

    /**
     * Extrai a primeira URL ou domínio válido de um texto completo.
     */
    public static String extractFirstUrlOrDomain(String text) {
        if (text == null || text.trim().isEmpty()) {
            return "";
        }
        String trimmed = text.trim();

        Pattern urlSchemePattern = Pattern.compile("https?://[a-zA-Z0-9.-]+(?:\\.[a-zA-Z]{2,})+(?::\\d+)?(?:/[^\\s<>]*)?", Pattern.CASE_INSENSITIVE);
        Matcher urlSchemeMatcher = urlSchemePattern.matcher(trimmed);
        if (urlSchemeMatcher.find()) {
            return cleanTrailingPunctuation(urlSchemeMatcher.group());
        }

        Pattern domainPattern = Pattern.compile("(?:www\\.)?[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}(?:/[^\\s<>]*)?", Pattern.CASE_INSENSITIVE);
        Matcher domainMatcher = domainPattern.matcher(trimmed);
        if (domainMatcher.find()) {
            return cleanTrailingPunctuation(domainMatcher.group());
        }

        return trimmed;
    }

    private static String cleanTrailingPunctuation(String rawUrl) {
        if (rawUrl == null) return "";
        String clean = rawUrl;
        while (!clean.isEmpty() && (clean.endsWith(".") || clean.endsWith(",") || clean.endsWith("!") ||
                clean.endsWith("?") || clean.endsWith(")") || clean.endsWith("]") || clean.endsWith(">") ||
                clean.endsWith("\"") || clean.endsWith("'"))) {
            clean = clean.substring(0, clean.length() - 1);
        }
        return clean;
    }

    /**
     * Verifica se o host é um domínio oficial conhecido ou subdomínio legítimo dele (*.gov.br e lista oficial).
     */
    public static boolean isOfficialDomainOrSubdomain(String host) {
        if (host == null || host.trim().isEmpty()) return false;
        String lower = host.trim().toLowerCase(Locale.US);
        if (lower.startsWith("www.")) {
            lower = lower.substring(4);
        }
        if (lower.equals("gov.br") || lower.endsWith(".gov.br")) {
            return true;
        }
        for (String official : OFFICIAL_DOMAINS) {
            if (lower.equals(official) || lower.endsWith("." + official)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Verifica se existe o caractere '@' na autoridade da URL (antes do caminho '/').
     */
    public static boolean isAtInUrlAuthority(String rawUrl) {
        if (rawUrl == null) return false;
        String lower = rawUrl.trim().toLowerCase(Locale.US);
        if (lower.startsWith("https://")) {
            lower = lower.substring(8);
        } else if (lower.startsWith("http://")) {
            lower = lower.substring(7);
        }
        int slashIdx = lower.indexOf('/');
        int questionIdx = lower.indexOf('?');
        int hashIdx = lower.indexOf('#');

        int endAuthority = lower.length();
        if (slashIdx != -1) endAuthority = slashIdx;
        if (questionIdx != -1) endAuthority = Math.min(endAuthority, questionIdx);
        if (hashIdx != -1) endAuthority = Math.min(endAuthority, hashIdx);

        String authority = lower.substring(0, endAuthority);
        return authority.contains("@");
    }

    public static String extractRootDomain(String hostWithoutWww) {
        if (hostWithoutWww == null || hostWithoutWww.isEmpty()) return "";
        String lower = hostWithoutWww.toLowerCase(Locale.US);
        String[] parts = lower.split("\\.");
        if (parts.length <= 2) return lower;

        boolean isDoubleTld = false;
        String lastTwo = parts[parts.length - 2] + "." + parts[parts.length - 1];
        if (DOUBLE_TLDS.contains(lastTwo)) {
            isDoubleTld = true;
        }

        int rootIndex = isDoubleTld ? parts.length - 3 : parts.length - 2;

        StringBuilder rootSb = new StringBuilder();
        for (int i = rootIndex; i < parts.length; i++) {
            if (rootSb.length() > 0) rootSb.append(".");
            rootSb.append(parts[i]);
        }
        return rootSb.toString();
    }

    public static String extractSubdomain(String hostWithoutWww) {
        String root = extractRootDomain(hostWithoutWww);
        if (root.isEmpty() || root.equalsIgnoreCase(hostWithoutWww)) return "";
        String lower = hostWithoutWww.toLowerCase(Locale.US);
        if (lower.endsWith("." + root)) {
            return lower.substring(0, lower.length() - root.length() - 1);
        }
        return "";
    }

    public static AnalysisResult analyzeUrl(String inputRaw) {
        return analyzeUrl(inputRaw, false);
    }

    private static final Set<String> FILE_HOST_DOMAINS = new HashSet<>(Arrays.asList(
            "mediafire.com", "mega.nz", "mega.co.nz", "drive.google.com",
            "dropbox.com", "4shared.com", "zippyshare.com", "workupload.com",
            "uploadhaven.com", "rapidgator.net"
    ));

    private static final String[] FILE_PKG_EXTENSIONS = {
            ".apk", ".xapk", ".apks", ".aab", ".zip", ".rar", ".exe"
    };

    private static final String[] MOD_CRACK_TERMS = {
            "instamod", "instamods", "modapk", "apkmod", "modded", "mod", "mods", "crack", "cheat", "hack", "patch"
    };

    public static boolean checkFileHostOrModLink(String rawUrl, RedirectChainResult chainResult, AnalysisResult result) {
        if (rawUrl == null || result == null) return false;

        List<String> urlsToCheck = new ArrayList<>();
        urlsToCheck.add(rawUrl);
        if (chainResult != null && chainResult.finalUrl != null && !chainResult.finalUrl.isEmpty()) {
            urlsToCheck.add(chainResult.finalUrl);
        }

        boolean isModOrFileHost = false;
        String matchDetail = null;

        for (String urlStr : urlsToCheck) {
            String lower = urlStr.toLowerCase(Locale.US);
            String host = extractHost(lower);

            // Domínios oficiais legítimos conhecidos sem extensão de pacote explícita não são sinalizados como MOD/hospedeiro
            if (isOfficialDomainOrSubdomain(host)) {
                boolean hasExplicitPkg = false;
                for (String ext : FILE_PKG_EXTENSIONS) {
                    if (lower.contains(ext)) {
                        hasExplicitPkg = true;
                        matchDetail = "Link de download de arquivo/pacote (" + ext + ")";
                        break;
                    }
                }
                if (hasExplicitPkg) {
                    isModOrFileHost = true;
                    break;
                }
                continue;
            }

            for (String fileHost : FILE_HOST_DOMAINS) {
                if (host.equals(fileHost) || host.endsWith("." + fileHost)) {
                    isModOrFileHost = true;
                    matchDetail = "Hospedeiro de arquivos externo (" + fileHost + ")";
                    break;
                }
            }
            if (isModOrFileHost) break;

            for (String ext : FILE_PKG_EXTENSIONS) {
                if (lower.contains(ext)) {
                    isModOrFileHost = true;
                    matchDetail = "Link de download de arquivo/pacote (" + ext + ")";
                    break;
                }
            }
            if (isModOrFileHost) break;

            String[] tokens = lower.split("[^a-zA-Z0-9_]");
            for (String token : tokens) {
                if (token.isEmpty()) continue;
                for (String modTerm : MOD_CRACK_TERMS) {
                    if ((token.equals(modTerm) || token.contains(modTerm)) && isSuspectNonBenignToken(token, lower)) {
                        isModOrFileHost = true;
                        matchDetail = "Termo de modificação/crack/patch ('" + token + "')";
                        break;
                    }
                }
                if (isModOrFileHost) break;
            }
            if (isModOrFileHost) break;
        }

        if (isModOrFileHost) {
            result.addTechnicalEvidence("LINK DE ARQUIVO / MOD / HOSPEDEIRO EXTERNO: " + matchDetail + ". O arquivo não foi inspecionado localmente pelo analisador de APK.");
        }
        return isModOrFileHost;
    }

    public static boolean checkWhatsAppSuspiciousLinks(String rawUrl, AnalysisResult result) {
        if (rawUrl == null || result == null) return false;
        String lower = rawUrl.toLowerCase(Locale.US);
        if (lower.contains("wa.me/") || lower.contains("api.whatsapp.com/") || lower.contains("chat.whatsapp.com/")) {
            String[] suspiciousWaTerms = {"suporte", "pix", "banco", "resgate", "cancelamento", "recadastramento", "liberacao", "auxilio", "atendimento", "sac"};
            for (String term : suspiciousWaTerms) {
                if (lower.contains("text=") && lower.contains(term)) {
                    result.addTechnicalEvidence("LINK DE WHATSAPP SUSPEITO: Mensagem pré-formatada com parâmetro de engenharia social ('" + term + "').");
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Analisa a URL ou domínio fornecido aplicando heurísticas conservadoras anti-falso positivo e suporte a Modo Offline real.
     */
    public static AnalysisResult analyzeUrl(String inputRaw, boolean isDeviceOffline) {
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

        String rootDomain = extractRootDomain(hostWithoutWww);
        String subdomain = extractSubdomain(hostWithoutWww);

        if (!subdomain.isEmpty()) {
            result.addTechnicalEvidence("ESTRUTURA DE DOMÍNIO: Domínio principal '" + rootDomain + "' | Subdomínio '" + subdomain + "'.");
        } else {
            result.addTechnicalEvidence("DOMÍNIO PRINCIPAL: " + rootDomain);
        }

        boolean isOfficial = isOfficialDomainOrSubdomain(hostWithoutWww);

        // 1. Indicadores Léxicos e Visuais
        boolean hasPunycode = host.contains("xn--");
        boolean hasAtInUrl = isAtInUrlAuthority(trimmed);
        boolean hasDirectIp = isDirectIpAddress(host);
        boolean hasShortener = SHORTENERS.contains(hostWithoutWww);
        boolean hasDeceptive = !isOfficial && checkDeceptiveOrLookalikeTarget(hostWithoutWww);
        boolean isFreeHosting = !isOfficial && isFreeHostingPlatform(hostWithoutWww);

        // Check Typosquatting / Distância Levenshtein
        String typosquattingDetail = checkTyposquatting(hostWithoutWww);
        boolean hasTyposquatting = typosquattingDetail != null;

        // Check Brand Stuffing e Falso "www"
        String brandStuffingDetail = checkBrandStuffingInSubdomain(hostWithoutWww);
        boolean hasBrandStuffing = brandStuffingDetail != null;
        boolean hasDeceptiveWww = checkDeceptiveWwwSubdomain(host);

        // Registro de Indicadores Técnicos
        if (hasPunycode) {
            result.addTechnicalEvidence("INDICADOR TÉCNICO: PUNYCODE_DOMAIN - Domínio contém caracteres Punycode (xn--), técnica de homógrafos usada para disfarçar o endereço com letras de outros alfabetos.");
        }
        if (hasDirectIp) {
            result.addTechnicalEvidence("INDICADOR TÉCNICO: LITERAL_IP_HOST - O host é um endereço IP direto numérico literal (" + host + ") em vez de um nome de domínio.");
        }
        if (hasAtInUrl) {
            result.addTechnicalEvidence("INDICADOR TÉCNICO: AT_IN_URL - Presença do caractere '@' na autoridade da URL (mascaramento de destino/credenciais). Em navegadores, o texto antes do '@' é tratado como credencial, enquanto o destino real é o que vem DEPOIS do '@'.");
        }
        if (hasShortener) {
            result.addTechnicalEvidence("INDICADOR TÉCNICO: URL_SHORTENER - O host pertence a um serviço de encurtamento de URL (" + hostWithoutWww + ") que oculta o destino.");
        }
        if (hasDeceptive) {
            result.addTechnicalEvidence("INDICADOR TÉCNICO: DECEPTIVE_SUBDOMAIN / LOOKALIKE_TARGET - Domínio não oficial contendo termos de marcas ou serviços visados no Brasil.");
        }
        if (hasTyposquatting) {
            result.addTechnicalEvidence("INDICADOR TÉCNICO: TYPOSQUATTING - Alta similaridade ortográfica com canal oficial: " + typosquattingDetail);
        }
        if (hasBrandStuffing) {
            result.addTechnicalEvidence("INDICADOR TÉCNICO: BRAND STUFFING - " + brandStuffingDetail);
        }
        if (hasDeceptiveWww) {
            result.addTechnicalEvidence("INDICADOR TÉCNICO: FALSO WWW / SUBDOMÍNIO ENGANOSO - Uso de 'www' como subdomínio de um domínio externo não oficial.");
        }
        if (isFreeHosting && (hasDeceptive || hasBrandStuffing || hasTyposquatting)) {
            result.addTechnicalEvidence("TÚNEL/HOSPEDAGEM GRATUITA: O endereço está hospedado em plataforma gratuita/descartável (" + hostWithoutWww + ") combinada com termos de marca.");
        }

        // Ofuscação, parâmetros suspeitos e portas
        checkUrlObfuscationAndPorts(trimmed, result);
        checkSuspiciousQueryParams(trimmed, result);

        // Estrutura de subdomínios e TLDs
        String[] hostParts = hostWithoutWww.split("\\.");
        boolean hasExcessiveSubdomains = isExcessiveSubdomains(hostWithoutWww, hostParts);
        if (hasExcessiveSubdomains) {
            result.addTechnicalEvidence("ATENÇÃO: Estrutura excessiva de subdomínios (" + hostParts.length + " níveis). Técnica comum para simular marcas em subdomínios.");
        }

        String tld = "";
        boolean hasAbusedTld = false;
        boolean hasInvalidOrAtypicalTld = false;
        if (hostParts.length >= 2) {
            tld = hostParts[hostParts.length - 1].toLowerCase(Locale.US);
            if (ABUSED_TLDS.contains(tld)) {
                hasAbusedTld = true;
                result.addTechnicalEvidence("ATENÇÃO: Utiliza TLD de topo (." + tld + ") com alto histórico estatístico de registros maliciosos.");
            } else if (isInvalidOrAtypicalTld(tld) && !isDirectIpAddress(hostWithoutWww)) {
                hasInvalidOrAtypicalTld = true;
                result.addTechnicalEvidence("ATENÇÃO: Utiliza TLD de topo (." + tld + ") que não é uma extensão válida, ativa ou reconhecida na internet pública.");
            }
        }

        // Padrões textuais de golpe, conteúdo adulto, links WhatsApp suspeitos e MODs/hospedeiros
        boolean isScamPattern = checkScamPatternsWithAntiFalsePositive(trimmed, result);
        boolean isAdult = checkAdultContentPatternsWithAntiFalsePositive(trimmed, tld, result);
        boolean isWaSuspicious = checkWhatsAppSuspiciousLinks(trimmed, result);
        boolean hasModOrFileHost = checkFileHostOrModLink(trimmed, null, result);

        if (isScamPattern || isWaSuspicious) {
            result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
        } else if (isAdult) {
            result.setCategory(AnalysisResult.Category.CONTEUDO_ADULTO_PORNOGRAFICO);
        }

        // TESTE DE CONECTIVIDADE E CADEIA DE REDIRECIONAMENTO HTTP (APENAS QUANDO ONLINE)
        ConnectivityInfo connInfo = new ConnectivityInfo();
        RedirectChainResult chainResult = new RedirectChainResult();

        if (isDeviceOffline) {
            result.addTechnicalEvidence("MODO OFFLINE ATIVO: Dispositivo sem conexão com a internet. Consulta online não realizada por falta de rede no aparelho. Análise realizada exclusivamente com heurísticas e listas locais do aplicativo.");
        } else {
            connInfo = checkRealConnectivity(host);
            chainResult = traceHttpRedirectChain(trimmed);

            if (!hasModOrFileHost) {
                hasModOrFileHost = checkFileHostOrModLink(trimmed, chainResult, result);
            }

            if (!chainResult.hops.isEmpty()) {
                result.addTechnicalEvidence("CADEIA DE REDIRECIONAMENTO HTTP (" + chainResult.hops.size() + " saltos, destino final: " + chainResult.finalUrl + ")");
                for (String hopMsg : chainResult.hops) {
                    result.addTechnicalEvidence("  • " + hopMsg);
                }
                if (chainResult.redirectsToDifferentDomain) {
                    result.addTechnicalEvidence("ATENÇÃO: O link redireciona para um domínio diferente do informado (" + extractHost(chainResult.finalUrl) + ").");
                }
                if (chainResult.redirectsToIp) {
                    result.addTechnicalEvidence("INDICADOR TÉCNICO: O link redireciona diretamente para um endereço IP literal (" + extractHost(chainResult.finalUrl) + ").");
                }
                if (chainResult.redirectsToInsecureHttp) {
                    result.addTechnicalEvidence("ATENÇÃO: O link redireciona de HTTPS para conexão HTTP sem criptografia (" + chainResult.finalUrl + ").");
                }
                if (chainResult.redirectsToDirectDownload) {
                    result.addTechnicalEvidence("GATILHO DE DOWNLOAD DE EXECUTÁVEL/APK: O redirecionamento leva diretamente ao download de um arquivo executável (" + chainResult.finalUrl + ").");
                }
            }
        }

        // Checagem de Poluição de Anúncios, Pop-ups e Iscas
        boolean hasAdPollutionOrBait = checkAdPollutionAndBait(trimmed, chainResult, result);

        // REGRAS ESTRITAS DE DECISÃO DE SEVERIDADE COM CAUTELA HEURÍSTICA
        boolean isStrongImpersonation = (hasTyposquatting || hasBrandStuffing || hasDeceptive || hasDeceptiveWww);
        boolean isStrongCombination = isStrongImpersonation && (hasPunycode || hasAtInUrl || hasDirectIp || chainResult.redirectsToDirectDownload || isFreeHosting);

        if (isScamPattern || isStrongCombination) {
            result.setRiskLevel(RiskLevel.RED);
            if (result.getCategory() != AnalysisResult.Category.GOLPE_FRAUDE_MALWARE) {
                result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
            }
            result.setExplanationTitle(isDeviceOffline ? "ALERTA VERMELHO: GOLPE / FRAUDE DETECTADO (MODO OFFLINE)" : "ALERTA VERMELHO: GOLPE / FRAUDE / MALWARE DETECTADO");
            result.setExplanationBody("ATENÇÃO MÁXIMA: Foram identificadas evidências concretas de engenharia social, imitação de marca, golpe financeiro ou características maliciosas combinadas. Não insira senhas, dados bancários ou códigos de verificação neste endereço.");
        } else if (isAdult) {
            result.setCategory(AnalysisResult.Category.CONTEUDO_ADULTO_PORNOGRAFICO);
            result.setRiskLevel(RiskLevel.YELLOW);
            result.setExplanationTitle(isDeviceOffline ? "ALERTA AMARELO: CONTEÚDO ADULTO / PORNOGRÁFICO (MODO OFFLINE)" : "ALERTA AMARELO: CONTEÚDO ADULTO / PORNOGRÁFICO");
            result.setExplanationBody("CATEGORIA CONTEÚDO ADULTO: O endereço analisado foi classificado na categoria de CONTEÚDO ADULTO / PORNOGRÁFICO. Esta rotulagem é restrita à natureza do conteúdo e se distingue expressamente de golpes bancários ou malwares.");
            if (!isDeviceOffline && !connInfo.exists && connInfo.errorMessage != null && !connInfo.errorMessage.isEmpty()) {
                result.addTechnicalEvidence("CONEXÃO REAL: " + connInfo.errorMessage);
            }
        } else if (hasModOrFileHost) {
            result.setRiskLevel(RiskLevel.YELLOW);
            result.setExplanationTitle("ALERTA AMARELO: LINK DE ARQUIVO / MOD OU HOSPEDEIRO EXTERNO");
            result.setExplanationBody("ATENÇÃO PARA DOWNLOAD EXTERNO: O endereço aponta para o download de um arquivo (.apk/.zip/.exe) ou MOD em hospedeiro externo. O arquivo não foi baixado nem inspecionado localmente pelo analisador de APK do aplicativo; MODs de fontes não oficiais carregam risco de alteração maliciosa.");
        } else if (hasAdPollutionOrBait) {
            result.setRiskLevel(RiskLevel.YELLOW);
            result.setExplanationTitle("ALERTA AMARELO: POLUIÇÃO DE ANÚNCIOS / POP-UPS OU ISCAS");
            result.setExplanationBody("ATENÇÃO PARA POLUIÇÃO VISUAL E ISCAS: O endereço analisado contém ou redireciona para redes de anúncios, pop-ups ou iscas promocionais (ex: bônus, rodadas grátis ou cassino). Navegue com atenção e evite clicar em banners não solicitados.");
        } else if (hasInvalidOrAtypicalTld) {
            result.setRiskLevel(RiskLevel.YELLOW);
            result.setCategory(AnalysisResult.Category.NAO_ENCONTRADO_INACESSIVEL);
            result.setExplanationTitle("ALERTA AMARELO: TLD INVÁLIDO OU DOMÍNIO ATÍPICO");
            result.setExplanationBody("ATENÇÃO PARA ENDEREÇO NÃO RECONHECIDO: O domínio/site informado utiliza a extensão '." + tld + "' que não é uma extensão de topo (TLD) válida ou reconhecida na internet pública. Verifique se o endereço foi digitado corretamente.");
        } else if (isDeviceOffline) {
            // DECISÃO DE MODO OFFLINE REAL: Se o aparelho está sem conexão e não houve indicadores de golpe/MOD/ad/adulto
            if (hasShortener || hasPunycode || hasAtInUrl || hasDirectIp || isStrongImpersonation || hasExcessiveSubdomains || hasAbusedTld) {
                result.setRiskLevel(RiskLevel.YELLOW);
                result.setExplanationTitle("ALERTA AMARELO: ATENÇÃO / RISCO MÉDIO OU SUSPEITO (MODO OFFLINE)");
                result.setExplanationBody("CUIDADO: Foram encontrados elementos que exigem atenção nas regras locais do app (ex: encurtador de link, subdomínio atípico ou IP literal). Análise realizada em Modo Offline por ausência de internet.");
            } else {
                result.setRiskLevel(RiskLevel.GREEN);
                result.setCategory(AnalysisResult.Category.GERAL_SEGURO);
                result.setExplanationTitle("ALERTA VERDE: SEGURO / BAIXO RISCO (MODO OFFLINE)");
                result.setExplanationBody("ANÁLISE EM MODO OFFLINE: A verificação foi realizada utilizando as regras e bases locais do aplicativo, pois o dispositivo está sem conexão com a internet. Nenhum indício de golpe foi identificado nas regras locais.");
                if (!subdomain.isEmpty()) {
                    result.addTechnicalEvidence("VERIFICAÇÃO PREVENTIVA DE SUBDOMÍNIO (OFFLINE): O endereço utiliza o subdomínio '" + subdomain + "' no domínio raiz '" + rootDomain + "'. A análise local está limpa, mas confirmações online requerem conexão com a internet.");
                }
            }
        } else if (!connInfo.exists) {
            // DECISÃO QUANDO ONLINE COM FALHA DE CONEXÃO: Domínios oficiais não devem virar alerta amarelo por timeout isolado de sonda
            if (isOfficial) {
                result.setRiskLevel(RiskLevel.GREEN);
                result.setCategory(AnalysisResult.Category.GERAL_SEGURO);
                result.setExplanationTitle("ALERTA VERDE: SEGURO / BAIXO RISCO IDENTIFICADO");
                result.setExplanationBody("VERIFICAÇÃO OK: Canal oficial reconhecido. O probe direto de rede temporariamente expirou em 3s, mas sem indícios de risco para o canal oficial.");
                result.addTechnicalEvidence("CONEXÃO REAL: Probe de rede expirou em 3s, porém o domínio é canal oficial conhecido e legítimo.");
            } else if (connInfo.reason == ConnectivityInfo.Reason.DNS_FAILURE) {
                result.setCategory(AnalysisResult.Category.NAO_ENCONTRADO_INACESSIVEL);
                result.setRiskLevel(RiskLevel.YELLOW);
                result.setExplanationTitle("ALERTA AMARELO: FALHA DE RESOLUÇÃO DNS");
                result.setExplanationBody("ENDEREÇO NÃO LOCALIZADO: O domínio/site informado '" + normalizedDomain +
                        "' não foi localizado nos servidores de DNS (UnknownHostException). Verifique se o endereço foi digitado corretamente.");
                result.addTechnicalEvidence("CONEXÃO REAL: " + connInfo.errorMessage);
            } else {
                result.setCategory(AnalysisResult.Category.NAO_ENCONTRADO_INACESSIVEL);
                result.setRiskLevel(RiskLevel.YELLOW);
                result.setExplanationTitle("ALERTA AMARELO: FALHA DE REDE / TIMEOUT");
                result.setExplanationBody("SEM RESPOSTA DE REDE: O servidor do endereço '" + normalizedDomain +
                        "' não respondeu a conexões na web dentro do limite de 3 segundos (Timeout / Falha de rede).");
                result.addTechnicalEvidence("CONEXÃO REAL: " + connInfo.errorMessage);
            }
        } else if (hasShortener || hasPunycode || hasAtInUrl || hasDirectIp || isStrongImpersonation ||
                 hasExcessiveSubdomains || hasAbusedTld || !connInfo.hasHttps || chainResult.redirectsToDifferentDomain) {

            result.setRiskLevel(RiskLevel.YELLOW);
            result.setExplanationTitle("ALERTA AMARELO: ATENÇÃO / RISCO MÉDIO OU SUSPEITO");
            result.setExplanationBody("CUIDADO: Foram encontrados elementos que exigem atenção (ex: encurtador de link, subdomínio atípico, ausência de HTTPS ou redirecionamentos). Confirme a fonte antes de navegar.");
        } else {
            result.setRiskLevel(RiskLevel.GREEN);
            result.setCategory(AnalysisResult.Category.GERAL_SEGURO);
            result.setExplanationTitle("ALERTA VERDE: SEGURO / BAIXO RISCO IDENTIFICADO");
            result.setExplanationBody("VERIFICAÇÃO OK: Não foram encontrados indícios técnicos de golpes, imitações, malwares ou conteúdo adulto nas análises do domínio.");
            if (!subdomain.isEmpty()) {
                result.addTechnicalEvidence("VERIFICAÇÃO PREVENTIVA DE SUBDOMÍNIO: O endereço utiliza o subdomínio '" + subdomain + "' no domínio raiz '" + rootDomain + "'. A consulta técnica atual está limpa/válida e o HTTPS está ativo, mas a análise tem caráter preventivo e não substitui a conferência da fonte/canal oficial antes de informar dados sensíveis, senhas ou pagamentos.");
            } else if (result.getTechnicalEvidences().isEmpty()) {
                result.addTechnicalEvidence("Domínio acessível, com estrutura normal e ausência de padrões suspeitos conhecidos.");
            }
        }

        // Registra detalhes da conexão HTTPS/HTTP se esteve online e probe respondeu
        if (!isDeviceOffline && connInfo.exists) {
            if (connInfo.hasHttps) {
                result.addTechnicalEvidence("CONEXÃO HTTPS ATIVA: O servidor respondeu com certificado SSL/TLS funcional (HTTP " + connInfo.statusCode + ").");
            } else if (connInfo.hasHttp) {
                result.addTechnicalEvidence("ATENÇÃO: O servidor respondeu apenas em HTTP sem SSL/TLS criptografado (HTTP " + connInfo.statusCode + ").");
            }
        }

        populateOfflineSources(result);
        return result;
    }

    /**
     * Calcula a distância Levenshtein para Typosquatting.
     */
    public static int levenshteinDistance(String s1, String s2) {
        if (s1 == null || s2 == null) return Integer.MAX_VALUE;
        int len1 = s1.length();
        int len2 = s2.length();
        int[][] dp = new int[len1 + 1][len2 + 1];

        for (int i = 0; i <= len1; i++) dp[i][0] = i;
        for (int j = 0; j <= len2; j++) dp[0][j] = j;

        for (int i = 1; i <= len1; i++) {
            for (int j = 1; j <= len2; j++) {
                int cost = (s1.charAt(i - 1) == s2.charAt(j - 1)) ? 0 : 1;
                dp[i][j] = Math.min(
                        Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1),
                        dp[i - 1][j - 1] + cost
                );
            }
        }
        return dp[len1][len2];
    }

    private static String normalizeVisualConfusables(String str) {
        if (str == null) return "";
        return str.toLowerCase(Locale.US)
                .replace('0', 'o')
                .replace('1', 'i')
                .replace('3', 'e')
                .replace('4', 'a')
                .replace('5', 's')
                .replace('@', 'a')
                .replace('$', 's');
    }

    private static String checkTyposquatting(String hostWithoutWww) {
        if (hostWithoutWww == null || hostWithoutWww.isEmpty()) return null;
        if (isOfficialDomainOrSubdomain(hostWithoutWww)) return null;

        String lower = hostWithoutWww.toLowerCase(Locale.US);
        String[] parts = lower.split("\\.");
        if (parts.length < 2) return null;

        boolean isDoubleTld = false;
        if (parts.length >= 3) {
            String lastTwo = parts[parts.length - 2] + "." + parts[parts.length - 1];
            if (DOUBLE_TLDS.contains(lastTwo)) {
                isDoubleTld = true;
            }
        }

        int sldIndex = isDoubleTld ? parts.length - 3 : parts.length - 2;

        String sld = parts[sldIndex];
        if (sld.length() < 3) return null;

        if ("com".equalsIgnoreCase(sld) || "net".equalsIgnoreCase(sld) || "org".equalsIgnoreCase(sld) || "gov".equalsIgnoreCase(sld) || "edu".equalsIgnoreCase(sld)) {
            return null;
        }

        String[] sldTokens = sld.split("[-_]");
        for (String token : sldTokens) {
            if (token.length() < 3) continue;
            String normalizedToken = normalizeVisualConfusables(token);

            for (String officialSld : OFFICIAL_SLDS) {
                if (officialSld.equals(token)) continue;

                if (normalizedToken.equals(officialSld)) {
                    return officialSld + " (Substituição visual l33t/homógrada em '" + token + "')";
                }

                int dist = levenshteinDistance(normalizedToken, officialSld);
                if (dist >= 1 && dist <= 2 && Math.abs(token.length() - officialSld.length()) <= 2) {
                    return officialSld + " (Distância Levenshtein: " + dist + " em '" + token + "')";
                }
            }
        }
        return null;
    }

    private static boolean checkDeceptiveWwwSubdomain(String host) {
        if (host == null) return false;
        String lower = host.toLowerCase(Locale.US);
        if (isOfficialDomainOrSubdomain(lower)) return false;

        return lower.contains("www.gov.br.") || lower.contains("www-gov-br") || (lower.startsWith("www.") && lower.split("\\.").length >= 4);
    }

    private static String checkBrandStuffingInSubdomain(String hostWithoutWww) {
        if (hostWithoutWww == null) return null;
        if (isOfficialDomainOrSubdomain(hostWithoutWww)) return null;

        String lower = hostWithoutWww.toLowerCase(Locale.US);
        String[] parts = lower.split("\\.");
        if (parts.length < 3) return null;

        for (int i = 0; i < parts.length - 2; i++) {
            String sub = parts[i];
            for (String brand : TARGETED_TERMS) {
                if (sub.equals(brand) || sub.contains("-" + brand) || sub.contains(brand + "-")) {
                    return brand + " em subdomínio '" + sub + "'";
                }
            }
        }
        return null;
    }

    private static boolean isFreeHostingPlatform(String hostWithoutWww) {
        if (hostWithoutWww == null) return false;
        String lower = hostWithoutWww.toLowerCase(Locale.US);
        for (String freeDom : FREE_HOSTING_DOMAINS) {
            if (lower.endsWith("." + freeDom) || lower.equals(freeDom)) {
                return true;
            }
        }
        return false;
    }

    private static void checkUrlObfuscationAndPorts(String rawInput, AnalysisResult result) {
        if (rawInput == null) return;

        if (rawInput.contains("%25") || rawInput.contains("%2520") || rawInput.contains("%252f") || rawInput.contains("%255c")) {
            result.addTechnicalEvidence("INDICADOR TÉCNICO: OFUSCAÇÃO / DUPLA CODIFICAÇÃO URL - Uso de dupla codificação (%25) para burlar filtros de segurança.");
        }

        if (rawInput.contains("%20") || rawInput.contains("\\") || hasControlChars(rawInput)) {
            result.addTechnicalEvidence("INDICADOR TÉCNICO: OFUSCAÇÃO DE CARACTERES - Uso de espaços codificados (%20), barras invertidas (\\) ou caracteres de controle.");
        }

        if (rawInput.contains(":")) {
            Pattern portPattern = Pattern.compile("https?://[^/]+:(\\d+)", Pattern.CASE_INSENSITIVE);
            Matcher portMatcher = portPattern.matcher(rawInput);
            if (portMatcher.find()) {
                String portStr = portMatcher.group(1);
                if (portStr != null) {
                    try {
                        int port = Integer.parseInt(portStr);
                        if (port != 80 && port != 443) {
                            result.addTechnicalEvidence("INDICADOR TÉCNICO: PORTA ATÍPICA - A URL especifica porta não padrão (:" + port + ").");
                        }
                    } catch (NumberFormatException ignored) {}
                }
            }
        }
    }

    private static boolean hasControlChars(String str) {
        if (str == null) return false;
        for (int i = 0; i < str.length(); i++) {
            char c = str.charAt(i);
            if (c < 32 && c != '\n' && c != '\r' && c != '\t') {
                return true;
            }
        }
        return false;
    }

    private static void checkSuspiciousQueryParams(String rawInput, AnalysisResult result) {
        if (rawInput == null || !rawInput.contains("?")) return;

        String lower = rawInput.toLowerCase(Locale.US);

        String[] redirectParams = {"redirect=", "url=", "next=", "goto=", "return=", "dest=", "link=", "to=", "target="};
        for (String param : redirectParams) {
            if (lower.contains("?" + param) || lower.contains("&" + param)) {
                result.addTechnicalEvidence("INDICADOR TÉCNICO: PARÂMETRO DE REDIRECIONAMENTO ABERTO (Open Redirect) - Parâmetro '" + param.replace("=", "") + "' detectado na URL.");
                break;
            }
        }

        Pattern base64ParamPattern = Pattern.compile("[?&](?:token|data|payload|auth|enc|user|id|ref)=([a-zA-Z0-9_-]{32,})", Pattern.CASE_INSENSITIVE);
        Matcher b64Matcher = base64ParamPattern.matcher(rawInput);
        if (b64Matcher.find()) {
            String payload = b64Matcher.group(1);
            if (payload != null) {
                String preview = payload.substring(0, Math.min(16, payload.length()));
                result.addTechnicalEvidence("INDICADOR TÉCNICO: PARÂMETRO BASE64 EXTENSO - Parâmetro de consulta contém payload/token de grande extensão (" + preview + "...).");
            }
        }

        String[] pkgExts = {".apk", ".xapk", ".apks", ".exe", ".msi", ".zip", ".scr", ".bat", ".cmd", ".pif", ".vbs", ".iso"};
        for (String ext : pkgExts) {
            if (lower.contains(ext) && (lower.contains("download") || lower.contains("get") || lower.contains("file") || lower.contains("app") || lower.contains("instal"))) {
                result.addTechnicalEvidence("INDICADOR TÉCNICO: GATILHO DE DOWNLOAD DE EXECUTÁVEL/APK - A URL aponta para download direto de arquivo executável/pacote (" + ext + ").");
                break;
            }
        }
    }

    public static RedirectChainResult traceHttpRedirectChain(String initialUrl) {
        RedirectChainResult result = new RedirectChainResult();
        if (initialUrl == null || initialUrl.trim().isEmpty()) return result;

        String currentUrl = initialUrl.trim();
        if (!currentUrl.startsWith("http://") && !currentUrl.startsWith("https://")) {
            currentUrl = "https://" + currentUrl;
        }

        String initialHost = extractHost(currentUrl);

        for (int hop = 0; hop < 5; hop++) {
            HttpURLConnection conn = null;
            try {
                URL url = new URL(currentUrl);
                conn = (HttpURLConnection) url.openConnection();
                conn.setUseCaches(false);
                conn.setRequestProperty("Cache-Control", "no-cache, no-store");
                conn.setRequestProperty("Pragma", "no-cache");
                conn.setConnectTimeout(NETWORK_TIMEOUT_MS);
                conn.setReadTimeout(NETWORK_TIMEOUT_MS);
                conn.setInstanceFollowRedirects(false);
                conn.setRequestMethod("HEAD");
                conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)");

                int responseCode = conn.getResponseCode();
                if (responseCode >= 300 && responseCode < 400) {
                    String location = conn.getHeaderField("Location");
                    if (location == null || location.isEmpty()) break;

                    URL nextUrlObj = new URL(new URL(currentUrl), location);
                    String nextUrl = nextUrlObj.toString();

                    result.hops.add("Salto " + (hop + 1) + " (HTTP " + responseCode + "): " + currentUrl + " -> " + nextUrl);

                    String nextHost = extractHost(nextUrl);

                    String initialClean = initialHost.startsWith("www.") ? initialHost.substring(4) : initialHost;
                    String nextClean = nextHost.startsWith("www.") ? nextHost.substring(4) : nextHost;
                    String initialRoot = extractRootDomain(initialClean);
                    String nextRoot = extractRootDomain(nextClean);

                    if (!initialRoot.isEmpty() && !nextRoot.isEmpty() && !initialRoot.equalsIgnoreCase(nextRoot)) {
                        result.redirectsToDifferentDomain = true;
                    }
                    if (isDirectIpAddress(nextHost)) {
                        result.redirectsToIp = true;
                    }
                    if (nextUrl.startsWith("http://") && currentUrl.startsWith("https://")) {
                        result.redirectsToInsecureHttp = true;
                    }

                    String nextLower = nextUrl.toLowerCase(Locale.US);
                    if (nextLower.endsWith(".apk") || nextLower.endsWith(".xapk") || nextLower.endsWith(".exe") || nextLower.endsWith(".msi") || nextLower.endsWith(".zip")) {
                        result.redirectsToDirectDownload = true;
                    }

                    currentUrl = nextUrl;
                } else {
                    break;
                }
            } catch (Exception e) {
                break;
            } finally {
                if (conn != null) {
                    try { conn.disconnect(); } catch (Exception ignored) {}
                }
            }
        }

        result.finalUrl = currentUrl;
        return result;
    }

    public static boolean checkDeceptiveOrLookalikeTarget(String hostWithoutWww) {
        if (hostWithoutWww == null || hostWithoutWww.isEmpty()) return false;
        if (isOfficialDomainOrSubdomain(hostWithoutWww)) return false;

        String lowerHost = hostWithoutWww.toLowerCase(Locale.US);

        String[] labels = lowerHost.split("\\.");
        for (String label : labels) {
            if (label.isEmpty()) continue;
            for (String term : TARGETED_TERMS) {
                if (containsTargetedTerm(label, term)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean containsTargetedTerm(String label, String term) {
        if (label.equals(term)) return true;

        String[] parts = label.split("[-_]");
        for (String p : parts) {
            if (p.equals(term)) return true;
        }

        if (label.contains(term)) {
            if ("pix".equals(term) && (label.contains("pixel") || label.contains("pixabay") || label.contains("pixar"))) {
                return false;
            }
            if ("banco".equals(term) && label.contains("bancodeimagens")) {
                return false;
            }
            return !"gov".equals(term) || (!label.contains("govern") && !label.contains("governor"));
        }
        return false;
    }

    public static String extractHost(String rawInput) {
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

    private static ConnectivityInfo checkRealConnectivity(String host) {
        ConnectivityInfo info = new ConnectivityInfo();
        if (host == null || host.isEmpty()) {
            info.errorMessage = "Endereço em branco";
            info.reason = ConnectivityInfo.Reason.DNS_FAILURE;
            return info;
        }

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

        info.exists = false;
        info.dnsResolved = true;
        info.reason = ConnectivityInfo.Reason.NETWORK_TIMEOUT_OR_FAILURE;
        info.errorMessage = "Servidor não respondeu a conexões na web (Timeout de 3s / Falha de rede)";
        return info;
    }

    private static ProbeResult probeUrl(String urlStr) {
        ProbeResult result = new ProbeResult();

        HttpURLConnection conn = null;
        try {
            URL url = new URL(urlStr);
            conn = (HttpURLConnection) url.openConnection();
            conn.setUseCaches(false);
            conn.setRequestProperty("Cache-Control", "no-cache, no-store");
            conn.setRequestProperty("Pragma", "no-cache");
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
        } finally {
            if (conn != null) {
                try { conn.disconnect(); } catch (Exception ignored) {}
            }
        }

        try {
            URL url = new URL(urlStr);
            conn = (HttpURLConnection) url.openConnection();
            conn.setUseCaches(false);
            conn.setRequestProperty("Cache-Control", "no-cache, no-store");
            conn.setRequestProperty("Pragma", "no-cache");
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
        return isValidIpv4(host) || IPV6_PATTERN.matcher(host).matches();
    }

    private static boolean isExcessiveSubdomains(String hostWithoutWww, String[] hostParts) {
        if (hostParts == null || hostParts.length < 4) return false;
        if (isDirectIpAddress(hostWithoutWww)) return false;

        String suffix = hostParts[hostParts.length - 2] + "." + hostParts[hostParts.length - 1];
        if (DOUBLE_TLDS.contains(suffix.toLowerCase(Locale.US))) {
            return hostParts.length >= 5;
        }
        return true;
    }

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

        String[] shortTokens = {"xx", "xxx"};
        for (String token : shortTokens) {
            Pattern pattern = Pattern.compile("\\b" + Pattern.quote(token) + "\\b", Pattern.CASE_INSENSITIVE);
            Matcher matcher = pattern.matcher(lowerInput);
            if (matcher.find()) {
                String matchedWord = matcher.group().toLowerCase(Locale.US);
                if (isSuspectNonBenignToken(matchedWord, lowerInput)) {
                    result.addTechnicalEvidence("SUSPEITO: Presença isolada do token \"" + matchedWord + "\" fora do contexto de palavras benignas conhecidas.");
                    detected = true;
                }
            }
        }

        return detected;
    }

    private static boolean checkAdultContentPatternsWithAntiFalsePositive(String fullInput, String tld, AnalysisResult result) {
        String lowerInput = fullInput.toLowerCase(Locale.US);

        if (assetAdultDomains != null && !assetAdultDomains.isEmpty()) {
            String domain = result.getNormalizedDomain();
            if (domain != null) {
                String lowerDomain = domain.toLowerCase(Locale.US);
                for (String adultDom : assetAdultDomains) {
                    if (lowerDomain.equals(adultDom) || lowerDomain.endsWith("." + adultDom)) {
                        result.addTechnicalEvidence("CONTEÚDO ADULTO: Domínio consta na lista cadastrada de domínios adultos (adult_domains.txt): " + adultDom + ".");
                        return true;
                    }
                }
            }
        }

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
                if (isSuspectNonBenignToken(matchedWord, lowerInput)) {
                    result.addTechnicalEvidence("CONTEÚDO ADULTO: Padrão textual de conteúdo adulto/pornográfico identificado: \"" + matchedWord + "\".");
                    return true;
                }
            }
        }

        return false;
    }

    private static boolean isSuspectNonBenignToken(String matchedToken, String fullText) {
        String[] words = fullText.split("[^a-zA-Z0-9_]");
        for (String word : words) {
            if (word.contains(matchedToken)) {
                if (BENIGN_WHITELIST.contains(word.toLowerCase(Locale.US))) {
                    return false;
                }
            }
        }
        return true;
    }

    private static final String[] AD_POLLUTION_PATTERNS = {
        "doubleclick.net", "googlesyndication.com", "popads.net", "adsterra.com",
        "exoclick.com", "juicyads.com", "propellerads.com", "ad-maven.com",
        "clickadu.com", "popunder", "adservice", "adsystem", "adnetwork",
        "trafficjunky.com", "hilltopads.com", "mobicow.com", "zeropark.com", "popcash.net"
    };

    private static final String[] BAIT_MARKERS = {
        "rodadas grátis", "rodadas gratis", "bônus exclusivo", "bonus exclusivo",
        "spin win", "fortune tiger", "cassino", "casino", "sportsbook", "sportbook",
        "bonus", "bônus", "spin", "spins", "roleta", "caça niquel",
        "caca niquel", "giros grátis", "giros gratis", "ganhe dinheiro fácil", "renda extra garantida"
    };

    public static boolean checkAdPollutionAndBait(String rawUrl, RedirectChainResult chainResult, AnalysisResult result) {
        if (rawUrl == null || result == null) return false;
        String lowerUrl = rawUrl.toLowerCase(Locale.US);
        String host = extractHost(lowerUrl);

        // Domínios oficiais limpos sem ameaça confirmada não são sinalizados com poluição de anúncios/iscas
        if (isOfficialDomainOrSubdomain(host)) {
            return false;
        }

        String matched = null;

        for (String pattern : AD_POLLUTION_PATTERNS) {
            if (lowerUrl.contains(pattern)) {
                matched = pattern;
                break;
            }
        }

        if (matched == null && chainResult != null && !chainResult.hops.isEmpty()) {
            for (String hop : chainResult.hops) {
                String lowerHop = hop.toLowerCase(Locale.US);
                for (String pattern : AD_POLLUTION_PATTERNS) {
                    if (lowerHop.contains(pattern)) {
                        matched = pattern;
                        break;
                    }
                }
                if (matched != null) break;
            }
        }

        if (matched == null) {
            for (String bait : BAIT_MARKERS) {
                if (lowerUrl.contains(bait)) {
                    if (isSuspectNonBenignToken(bait, lowerUrl)) {
                        matched = "iscas/promoção (" + bait + ")";
                        break;
                    }
                }
            }
        }

        if (matched != null) {
            result.setAdPollutionObservation("⚠️ Observação sobre anúncios: Identificada presença ou redirecionamento para rede de anúncios, pop-ups ou iscas.");
            result.addTechnicalEvidence("POLUIÇÃO DE ANÚNCIOS (LOG TÉCNICO): Identificada infraestrutura de rede de anúncios/pop-ups ou iscas ('" + matched + "').");
            return true;
        }
        return false;
    }

    @SuppressWarnings("unused")
    public static void checkAdPollution(String rawUrl, RedirectChainResult chainResult, AnalysisResult result) {
        checkAdPollutionAndBait(rawUrl, chainResult, result);
    }

    private static void populateOfflineSources(AnalysisResult result) {
        result.addOfflineSource(new SourceStatus(
                "CERT.br",
                SourceStatus.StatusType.INFO,
                "Critério local de referência (sem consulta externa ao vivo) para prevenção a Phishing e Engenharia Social."
        ));

        result.addOfflineSource(new SourceStatus(
                "Consumidor.gov.br / Senacon",
                SourceStatus.StatusType.INFO,
                "Critério local de referência (sem consulta externa ao vivo) para registros e denúncias de estelionato comercial."
        ));

        result.addOfflineSource(new SourceStatus(
                "Anatel",
                SourceStatus.StatusType.INFO,
                "Critério local de referência (sem consulta externa ao vivo) para diretrizes de bloqueio de domínios ilegais."
        ));

        result.addOfflineSource(new SourceStatus(
                "Banco Central do Brasil (BCB)",
                SourceStatus.StatusType.INFO,
                "Critério local de referência (sem consulta externa ao vivo) para alertas sobre golpe do resgate e falsas centrais."
        ));

        result.addOfflineSource(new SourceStatus(
                "Polícia Federal / Delegacias Cibernéticas",
                SourceStatus.StatusType.INFO,
                "Critério local de referência (sem consulta externa ao vivo) para identificação de estelionato digital e invasões."
        ));
    }
}
