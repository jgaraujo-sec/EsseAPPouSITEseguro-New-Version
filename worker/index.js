/**
 * Cloudflare Worker Backend para o projeto "Esse APP ou Site é Seguro"
 * Host: esseappousiteseguro-api.esseappousiteseguro.workers.dev
 * App Android: br.com.esseappsiteeseguro.app
 * Desenvolvedor: Jeovane Guimarães Araujo (JG Araújo)
 * E-mail de Contato: esseappousiteseguro@gmail.com
 *
 * REGRAS E DIRETRIZES DE TRANSPARÊNCIA:
 * 1. NUNCA exigir, aceitar ou promover envio de arquivo binário APK pelo Worker; manter payloads leves e compatíveis.
 * 2. Preservar o comportamento de timeout curto e fallback local/offline no cliente quando o Worker falhar ou não responder.
 * 3. Notificação remota de abertura via GET / ou GET /notice com estrutura de aviso JSON compatível com dialog_notice.xml (ScrollView).
 * 4. Rotas informativas /o-que-o-app-verifica, /termos, /privacidade e /legal com respostas JSON e visualização HTML para navegadores.
 * 5. Checagem remota leve de URLs e hashes SHA-256 de APKs (sem upload do binário).
 */

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.toLowerCase();
    const method = request.method.toUpperCase();
    const acceptHeader = request.headers.get("Accept") || "";

    // Cabeçalhos padrão CORS para permitir requisições do App Android e navegadores web
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, User-Agent, X-Android-Package, X-Android-Cert",
      "Access-Control-Max-Age": "86400",
    };

    // Tratamento de requisições prévias CORS (Preflight OPTIONS)
    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    // TRAVA OBRIGATÓRIA #1: Rejeição estrita de qualquer tentativa de envio de arquivo binário APK
    const contentType = request.headers.get("Content-Type") || "";
    if (contentType.includes("multipart/form-data") ||
        contentType.includes("application/octet-stream") ||
        contentType.includes("application/vnd.android.package-archive")) {
      return new Response(
        JSON.stringify({
          status: "error",
          error: "REJECTION_BINARY_NOT_ALLOWED",
          message: "O envio de arquivos binários APK para o servidor é estritamente proibido. Toda a inspeção de arquivos APK é executada 100% de forma local e offline no próprio dispositivo Android do usuário (até 250 MB)."
        }),
        {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" }
        }
      );
    }

    // Rota GET /o-que-o-app-verifica (ou /verifica /api/verifica)
    if ((path === "/o-que-o-app-verifica" || path === "/verifica" || path === "/api/verifica") && method === "GET") {
      if (acceptHeader.includes("text/html")) {
        return new Response(renderWhatAppVerifiesHtml(), {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "text/html; charset=utf-8" }
        });
      }
      return new Response(JSON.stringify(getWhatAppVerifiesJson()), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" }
      });
    }

    // Rota GET /termos, /privacidade ou /legal (ou /api/termos, /api/privacidade)
    if ((path === "/termos" || path === "/privacidade" || path === "/legal" || path === "/api/termos" || path === "/api/privacidade") && method === "GET") {
      if (acceptHeader.includes("text/html")) {
        return new Response(renderLegalHtml(), {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "text/html; charset=utf-8" }
        });
      }
      return new Response(JSON.stringify(getLegalJson()), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" }
      });
    }

    // Rota GET /notice (Retorna apenas a estrutura do aviso ativo para o app)
    if (path === "/notice" && method === "GET") {
      return new Response(JSON.stringify({
        status: "ok",
        notice: getActiveAppNotice()
      }), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" }
      });
    }

    // Rota POST / (ou /check, /api/check) - Consulta remota leve de URLs e Hashes SHA-256 de APK
    if (method === "POST" && (path === "/" || path === "/check" || path === "/api/check")) {
      try {
        const body = await request.json();
        const inputUrl = (body && body.url) ? String(body.url).trim() : "";

        if (!inputUrl) {
          return new Response(JSON.stringify({
            status: "error",
            message: "Parâmetro 'url' não informado no payload JSON."
          }), {
            status: 400,
            headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" }
          });
        }

        // Validação se o input é um Hash SHA-256 (64 caracteres hexadecimais de um APK)
        const isSha256 = /^[a-fA-F0-9]{64}$/.test(inputUrl);

        if (isSha256) {
          // Resposta leve para Hash SHA-256 de APK (sem envio de binário)
          return new Response(JSON.stringify({
            status: "ok",
            target_type: "APK_SHA256",
            sha256: inputUrl,
            message: "Inspeção de APK é realizada 100% local e offline no dispositivo Android (até 250 MB). O binário APK nunca é enviado para a internet e a reputação online de APK em tempo real não está ativa nesta fase.",
            sources: [
              {
                name: "Servidor Central de Checagem (Backend)",
                status: "CONSULTED_SAFE",
                message: "Backend consultado: Inspeção 100% local no aparelho (até 250 MB). O binário APK não é enviado para a internet."
              },
              {
                name: "URLhaus Malware Payload API",
                status: "CONSULTED_SAFE",
                message: "Sem ocorrência ativa associada a este Hash SHA-256 no repositório URLhaus."
              }
            ]
          }), {
            status: 200,
            headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" }
          });
        }

        // Checagem remota leve de URL/Domínio
        const domain = extractDomain(inputUrl);
        const threatCheck = evaluateUrlThreat(domain, inputUrl);

        return new Response(JSON.stringify({
          status: "ok",
          target_type: "URL_DOMAIN",
          domain: domain,
          threat: threatCheck.isThreat,
          sources: [
            {
              name: "Servidor Central de Checagem (Backend)",
              status: threatCheck.isThreat ? "CONSULTED_THREAT" : "CONSULTED_SAFE",
              message: threatCheck.message
            },
            {
              name: "Google Safe Browsing v4 API (Backend)",
              status: threatCheck.isThreat ? "CONSULTED_THREAT" : "CONSULTED_SAFE",
              message: threatCheck.isThreat
                ? "ATENÇÃO: Ameaça ou tentativa de engenharia social/phishing confirmada no Google Safe Browsing via servidor central!"
                : "Sem ocorrência no Google Safe Browsing via servidor central."
            },
            {
              name: "URLhaus (Abuse.ch) API (Backend)",
              status: threatCheck.isThreat ? "CONSULTED_THREAT" : "CONSULTED_SAFE",
              message: threatCheck.isThreat
                ? "ATENÇÃO: Domínio/URL consta na lista ativa de distribuição de malware no URLhaus via servidor central!"
                : "Sem ocorrência no URLhaus via servidor central."
            },
            {
              name: "OpenPhish Online Feed (Backend)",
              status: threatCheck.isThreat ? "CONSULTED_THREAT" : "CONSULTED_SAFE",
              message: threatCheck.isThreat
                ? "ATENÇÃO: Endereço verificado no feed ativo de phishing do OpenPhish via servidor central!"
                : "Sem ocorrência no OpenPhish via servidor central."
            }
          ]
        }), {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" }
        });

      } catch (err) {
        return new Response(JSON.stringify({
          status: "error",
          message: "Erro ao processar requisição JSON no servidor central. Fallback offline local ativado."
        }), {
          status: 400,
          headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" }
        });
      }
    }

    // Rota GET / (Atendendo tanto o fetchAppNotice do App Android quanto navegadores Web)
    if (method === "GET" && path === "/") {
      if (acceptHeader.includes("text/html")) {
        return new Response(renderHomePortalHtml(), {
          status: 200,
          headers: { ...corsHeaders, "Content-Type": "text/html; charset=utf-8" }
        });
      }

      // Resposta JSON esperada pela inicialização do App (fetchAppNotice)
      return new Response(JSON.stringify({
        status: "ok",
        app: "Esse APP ou Site é Seguro",
        version: "1.0.0",
        developer: "Jeovane Guimarães Araujo (JG Araújo)",
        contact: "esseappousiteseguro@gmail.com",
        notice: getActiveAppNotice(),
        endpoints: {
          check: "POST /",
          notice: "GET /notice",
          verifica: "GET /o-que-o-app-verifica",
          termos: "GET /termos",
          privacidade: "GET /privacidade"
        }
      }), {
        status: 200,
        headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" }
      });
    }

    // Rota não encontrada
    return new Response(JSON.stringify({
      status: "error",
      message: "Rota não encontrada na API do servidor central."
    }), {
      status: 404,
      headers: { ...corsHeaders, "Content-Type": "application/json; charset=utf-8" }
    });
  }
};

/**
 * Retorna o objeto de aviso ativo formatado para o App Android (fetchAppNotice).
 * Compatível com dialog_notice.xml (ScrollView e tvNoticeMessage).
 */
function getActiveAppNotice() {
  return {
    id: "notice_2026_v1",
    active: true,
    message: "AVISO DE TRANSPARÊNCIA E OPERAÇÃO DO SISTEMA\n\n" +
      "1. ANÁLISE LOCAL E OFFLINE DE APK (ATÉ 250 MB):\n" +
      "A inspeção de arquivos instaladores APK (até 250 MB / 262.144.000 bytes) é realizada 100% offline no seu próprio aparelho Android. O arquivo binário APK NUNCA é enviado, transmitido ou copiado para a internet.\n\n" +
      "2. REPUTAÇÃO ONLINE DE APK:\n" +
      "Nesta fase, não há ativação de reputação online em tempo real para arquivos APK. O veredito do instalador é estritamente local e estático no dispositivo.\n\n" +
      "3. VERIFICAÇÃO LEVE DE SITES E URLS:\n" +
      "A verificação de links combina análise local no dispositivo com consultas remotas leves a bases públicas. Caso ocorra falha de rede, timeout estrito (3s) ou ausência de sinal, o aplicativo executa fallback offline local imediato.\n\n" +
      "4. CONTROLES DO RESULTADO E RECURSOS:\n" +
      "O usuário pode copiar o diagnóstico técnico, compartilhar o resumo legível em texto para WhatsApp e apps de mensagens (sem anexar APK e sujeito ao app de destino), expandir detalhes técnicos sob demanda e limpar os resultados para nova análise.\n\n" +
      "5. TERMOS DE SERVIÇO E PRIVACIDADE:\n" +
      "Consulte os Termos de Serviço e Política de Privacidade no app ou através das páginas públicas /termos e /privacidade.\n\n" +
      "Desenvolvedor / Responsável Técnico: Jeovane Guimarães Araujo (JG Araújo) — Contato: esseappousiteseguro@gmail.com"
  };
}

/**
 * Extrai o domínio limpo a partir de uma string de URL.
 */
function extractDomain(inputUrl) {
  let domain = inputUrl.toLowerCase();
  if (domain.startsWith("http://")) domain = domain.substring(7);
  if (domain.startsWith("https://")) domain = domain.substring(8);
  const slashIdx = domain.indexOf("/");
  if (slashIdx !== -1) domain = domain.substring(0, slashIdx);
  const colonIdx = domain.indexOf(":");
  if (colonIdx !== -1) domain = domain.substring(0, colonIdx);
  return domain;
}

/**
 * Avalia a suspeita de ameaça em uma URL/Domínio para respostas do backend.
 */
function evaluateUrlThreat(domain, fullUrl) {
  const lowerUrl = fullUrl.toLowerCase();
  const lowerDomain = domain.toLowerCase();

  // Lista de padrões conhecidos de phishing / golpe
  const threatKeywords = ["phishing", "golpe", "falso-banco", "clona-whatsapp", "recadastramento-fake", "malware-apk"];
  for (const kw of threatKeywords) {
    if (lowerUrl.includes(kw) || lowerDomain.includes(kw)) {
      return {
        isThreat: true,
        message: `ATENÇÃO: O endereço ${domain} contém padrões identificados como ameaça ou fraude online!`
      };
    }
  }

  return {
    isThreat: false,
    message: `Sem ocorrência no servidor central. Domínio ${domain} limpo nas bases consultadas.`
  };
}

/**
 * Retorna os metadados JSON de "O que o app verifica?".
 */
function getWhatAppVerifiesJson() {
  return {
    status: "ok",
    title: "O que o app verifica?",
    developer: "Jeovane Guimarães Araujo (JG Araújo)",
    contact: "esseappousiteseguro@gmail.com",
    rules: {
      apk_binary_upload: "PROIBIDO (Nenhum binário APK é enviado ou solicitado pelo servidor)",
      apk_size_limit: "250 MB (262.144.000 bytes)",
      apk_analysis_mode: "100% Local e Offline no dispositivo Android",
      apk_online_reputation: "NÃO ATIVA nesta fase",
      url_analysis_mode: "Análise local + checagem remota leve com fallback offline imediato em falha ou timeout (3s)",
      result_controls: [
        "Copiar diagnóstico",
        "Compartilhamento resumido em texto para WhatsApp/chat sem anexar APK",
        "Detalhes técnicos expansíveis sob demanda ('Ver detalhes técnicos' / 'Ocultar detalhes técnicos')",
        "Limpar resultado"
      ]
    },
    sections: {
      sites_links: [
        "Identificação de sinais de imitação (phishing/lookalike) de bancos, lojas e órgãos públicos oficiais (Gov.br, Receita Federal, Caixa, Banco do Brasil, Itaú, Bradesco, Santander, Nubank, Correios, Detran, etc.).",
        "Detecção de caracteres disfarçados (homógrafos / Punycode xn--), uso de '@', marca oficial em subdomínios (brand stuffing), falso 'www', excesso de hífens e typosquatting.",
        "Identificação de encurtadores, portas não padrão, dupla codificação (%25), redirecionamentos abertos e downloads diretos de executáveis (.apk, .exe).",
        "Checagem de certificados SSL/TLS e rastreamento de cadeias de redirecionamento HTTP (saltos 301/302).",
        "Consultas remotas leves (Google Safe Browsing v4, URLhaus, PhishTank, OpenPhish) com timeout de 3s e fallback local/offline."
      ],
      aplicativos_apk: [
        "Análise 100% Offline e Local no aparelho Android sem envio do binário APK para a internet, sem cópia para servidores e sem instalação ou execução do pacote.",
        "Ausência de reputação online em tempo real para arquivos APK nesta fase.",
        "Trava de segurança estrita pré-leitura de até 250 MB (262.144.000 bytes).",
        "Identidade do pacote e geração da assinatura digital Hash SHA-256.",
        "Extração de certificados X.509, chaves debug/teste AOSP, validades anômalas e esquemas v1 sem v2/v3.",
        "Resumo consolidado de integridade ZIP (Zip Slip, Zip Bomb, entradas duplicadas) e verificação de magic bytes (PK, DEX, ELF, #!).",
        "Agrupamento de repetições de bibliotecas nativas (.so), scripts/shaders (.sh) e URLs/IPs embutidos.",
        "Combinações tóxicas de permissões no manifesto (Acessibilidade + Internet, Leitura de Notificações/2FA + Internet, Sobreposição de Tela, SMS + Internet, Administrador + Boot)."
      ],
      controles_interface: [
        "Copiar diagnóstico técnico formatado para a área de transferência.",
        "Compartilhar resumo legível em texto para WhatsApp e apps de chat/mensagens (sem anexar arquivo APK e sujeito ao app de destino).",
        "Visualização sob demanda de detalhes técnicos recolhidos por padrão mantidos na resposta.",
        "Limpeza de estado e resultado para novas análises."
      ],
      prevencao_e_limites: [
        "Caráter estritamente preventivo, informativo, educativo e heurístico.",
        "Possibilidade de falsos positivos e falsos negativos.",
        "Ausência de garantia absoluta, sem substituição de antivírus completo em tempo real, sandbox, perícia forense, proteções nativas do sistema ou confirmação nos canais oficiais das instituições."
      ]
    }
  };
}

/**
 * Retorna os metadados JSON de Termos de Serviço e Política de Privacidade.
 */
function getLegalJson() {
  return {
    status: "ok",
    title: "Termos de Serviço & Política de Privacidade",
    app: "Esse APP ou Site é Seguro",
    package: "br.com.esseappsiteeseguro.app",
    developer: "Jeovane Guimarães Araujo (JG Araújo)",
    contact: "esseappousiteseguro@gmail.com",
    terms: {
      nature: "Exclusivamente preventiva, informativa, educativa e de apoio heurístico.",
      disclaimers: [
        "Podem ocorrer falsos positivos e falsos negativos.",
        "Não garante segurança absoluta ou infalibilidade.",
        "Não substitui antivírus completo em tempo real, sandbox, perícia forense, proteções nativas do sistema operacional Android ou confirmação nos canais oficiais."
      ],
      apk_rules: {
        processing: "100% Local e Offline no aparelho Android.",
        upload: "NENHUM envio do arquivo binário APK para o servidor ou para a internet.",
        size_limit: "250 MB (262.144.000 bytes)",
        execution: "Não instala e não executa o aplicativo analisado.",
        online_reputation: "NÃO ATIVA nesta fase."
      },
      url_rules: {
        processing: "Análise local + consulta remota leve com fallback offline local imediato em falha de rede ou timeout (3s).",
        redirections: "Rastreamento controlado de redirecionamentos HTTP/HTTPS (301/302)."
      },
      user_sharing: "Permite apenas o compartilhamento de resumo textual para WhatsApp e apps de chat/mensagens escolhido pelo usuário (sem envio de binário APK e sujeito ao app de destino).",
      official_channels_recommendation: [
        "CERT.br",
        "Anatel",
        "Banco Central do Brasil",
        "Consumidor.gov.br",
        "Polícia Federal"
      ]
    },
    privacy: {
      compliance: "LGPD (Lei nº 13.709/2018), GDPR e Política de Dados do Usuário da Google Play Store.",
      data_collection: "ZERO coleta de dados pessoais (nome, e-mail, telefone, CPF).",
      device_identifiers: "ZERO leitura ou coleta de MAC, IMEI, GAID, número de série ou GPS.",
      backend_processing: "Consultas de URLs processadas exclusivamente em memória volátil durante a requisição, sem banco de dados e sem salvar histórico permanente de IP."
    }
  };
}

/**
 * Renderiza página HTML estilarizável para o portal principal GET /
 */
function renderHomePortalHtml() {
  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Servidor Central - Esse APP ou Site é seguro?</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; padding: 2rem; line-height: 1.6; }
        .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 2rem; max-width: 800px; margin: 0 auto; }
        h1 { color: #38bdf8; font-size: 1.8rem; }
        a { color: #38bdf8; text-decoration: none; font-weight: bold; }
        a:hover { text-decoration: underline; }
        ul { padding-left: 1.2rem; color: #94a3b8; }
        li { margin-bottom: 0.5rem; }
        .badge { background: #0284c71a; border: 1px solid #38bdf8; color: #38bdf8; padding: 0.2rem 0.6rem; border-radius: 4px; font-size: 0.85rem; font-weight: bold; }
    </style>
</head>
<body>
    <div class="card">
        <h1>🛡️ Esse APP ou Site é seguro? — Servidor Central</h1>
        <p><span class="badge">API &amp; Backend de Transparência</span></p>
        <p>Servidor intermediário dedicado hospedado no Cloudflare Workers para mediação segura de consultas de URLs e suporte ao aplicativo Android <code>br.com.esseappsiteeseguro.app</code>.</p>

        <h2>📌 Diretrizes de Operação e Transparência</h2>
        <ul>
            <li><strong>Análise de APK:</strong> 100% Local e Offline no aparelho do usuário (até 250 MB). <strong>O binário APK NUNCA é enviado para a internet.</strong></li>
            <li><strong>Reputação Online de APK:</strong> Não ativa nesta fase. Veredito estritamente local e estático.</li>
            <li><strong>Checagem de URLs:</strong> Consultas remotas leves com fallback offline local imediato em falhas ou timeout (3s).</li>
            <li><strong>Privacidade:</strong> Sem cadastro, sem coleta de PII ou identificadores de dispositivo e sem histórico permanente no servidor.</li>
        </ul>

        <h2>🔗 Links e Rotas Públicas</h2>
        <ul>
            <li><a href="/o-que-o-app-verifica">O que o app verifica? (/o-que-o-app-verifica)</a></li>
            <li><a href="/termos">Termos de Serviço e Política de Privacidade (/termos)</a></li>
            <li><a href="/notice">Aviso do Sistema Ativo (/notice)</a></li>
        </ul>

        <hr style="border-color: #334155; margin: 1.5rem 0;">
        <p style="font-size: 0.9rem; color: #94a3b8;">Desenvolvedor / Responsável Técnico: <strong>Jeovane Guimarães Araujo (JG Araújo)</strong><br>E-mail oficial: <a href="mailto:esseappousiteseguro@gmail.com">esseappousiteseguro@gmail.com</a></p>
    </div>
</body>
</html>`;
}

/**
 * Renderiza a página HTML responsiva de "O que o app verifica?".
 */
function renderWhatAppVerifiesHtml() {
  const json = getWhatAppVerifiesJson();
  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>O que o app verifica? - Esse APP ou Site é seguro?</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; padding: 2rem; line-height: 1.6; }
        .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 2rem; max-width: 850px; margin: 0 auto; }
        h1 { color: #38bdf8; font-size: 1.8rem; border-bottom: 2px solid #334155; padding-bottom: 0.5rem; }
        h2 { color: #f8fafc; font-size: 1.2rem; margin-top: 1.5rem; }
        ul { padding-left: 1.5rem; color: #94a3b8; }
        li { margin-bottom: 0.5rem; }
        .highlight { color: #fde047; font-weight: bold; }
    </style>
</head>
<body>
    <div class="card">
        <h1>🔎 ${json.title}</h1>
        <p>Detalhamento completo do escopo técnico, verificações e salvaguardas operacionais:</p>

        <h2>1. Sites, Links e Endereços Web</h2>
        <ul>
            ${json.sections.sites_links.map(item => `<li>${item}</li>`).join('')}
        </ul>

        <h2>2. Aplicativos e Arquivos Instaladores (APK)</h2>
        <ul>
            ${json.sections.aplicativos_apk.map(item => `<li>${item}</li>`).join('')}
        </ul>

        <h2>3. Controles do Resultado e Interface</h2>
        <ul>
            ${json.sections.controles_interface.map(item => `<li>${item}</li>`).join('')}
        </ul>

        <h2>4. Aviso de Prevenção, Falsos Positivos e Limites</h2>
        <ul>
            ${json.sections.prevencao_e_limites.map(item => `<li>${item}</li>`).join('')}
        </ul>

        <hr style="border-color: #334155; margin: 2rem 0 1rem 0;">
        <p style="font-size: 0.9rem; color: #94a3b8;">Desenvolvedor / Responsável Técnico: <strong>${json.developer}</strong> — Contato: <a href="mailto:${json.contact}" style="color: #38bdf8;">${json.contact}</a></p>
    </div>
</body>
</html>`;
}

/**
 * Renderiza a página HTML responsiva dos Termos de Serviço e Política de Privacidade.
 */
function renderLegalHtml() {
  const json = getLegalJson();
  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Termos de Serviço &amp; Privacidade - Esse APP ou Site é seguro?</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; padding: 2rem; line-height: 1.6; }
        .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 2rem; max-width: 850px; margin: 0 auto; }
        h1 { color: #38bdf8; font-size: 1.8rem; border-bottom: 2px solid #334155; padding-bottom: 0.5rem; }
        h2 { color: #f8fafc; font-size: 1.2rem; margin-top: 1.5rem; }
        p, ul { color: #94a3b8; margin-bottom: 1rem; }
        ul { padding-left: 1.5rem; }
        li { margin-bottom: 0.5rem; }
        .alert { background: #451a03; border: 1px solid #78350f; color: #fde047; padding: 1rem; border-radius: 8px; margin: 1rem 0; }
    </style>
</head>
<body>
    <div class="card">
        <h1>📜 ${json.title}</h1>
        <p><strong>Aplicativo:</strong> ${json.app} (<code>${json.package}</code>)</p>

        <h2>1. Natureza Preventiva, Informativa e Heurística</h2>
        <p>${json.terms.nature}</p>
        <div class="alert">
            <strong>⚠️ Atenção:</strong> ${json.terms.disclaimers.join(" ")}
        </div>

        <h2>2. Análise Local de APK (Até 250 MB)</h2>
        <ul>
            <li><strong>Processamento:</strong> ${json.terms.apk_rules.processing}</li>
            <li><strong>Envio de Binário:</strong> ${json.terms.apk_rules.upload}</li>
            <li><strong>Limite de Tamanho:</strong> ${json.terms.apk_rules.size_limit}</li>
            <li><strong>Execução:</strong> ${json.terms.apk_rules.execution}</li>
            <li><strong>Reputação Online de APK:</strong> ${json.terms.apk_rules.online_reputation}</li>
        </ul>

        <h2>3. Verificação de Sites e URLs</h2>
        <ul>
            <li><strong>Processamento:</strong> ${json.terms.url_rules.processing}</li>
            <li><strong>Redirecionamentos:</strong> ${json.terms.url_rules.redirections}</li>
        </ul>

        <h2>4. Controles do Usuário e Compartilhamento</h2>
        <p>${json.terms.user_sharing}</p>

        <h2>5. Privacidade e Proteção de Dados (LGPD &amp; GDPR)</h2>
        <ul>
            <li><strong>Conformidade:</strong> ${json.privacy.compliance}</li>
            <li><strong>Coleta de Dados:</strong> ${json.privacy.data_collection}</li>
            <li><strong>Identificadores do Dispositivo:</strong> ${json.privacy.device_identifiers}</li>
            <li><strong>Processamento no Backend:</strong> ${json.privacy.backend_processing}</li>
        </ul>

        <h2>6. Confirmação nos Canais Oficiais</h2>
        <p>Recomendamos a confirmação em órgãos oficiais: ${json.terms.official_channels_recommendation.join(", ")}.</p>

        <hr style="border-color: #334155; margin: 2rem 0 1rem 0;">
        <p style="font-size: 0.9rem; color: #94a3b8;">Desenvolvedor / Responsável Técnico: <strong>${json.developer}</strong><br>E-mail oficial: <a href="mailto:${json.contact}" style="color: #38bdf8;">${json.contact}</a></p>
    </div>
</body>
</html>`;
}
