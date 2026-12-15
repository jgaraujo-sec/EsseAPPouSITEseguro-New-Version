# 🚀 Relatório de Status do Projeto — Esse APP ou SITE é seguro?

**Aplicativo:** `br.com.esseappsiteeseguro.app`  
**Data da Última Atualização:** 15 de dezembro de 2026  
**Estado Geral do Projeto:** 100% Operacional, Compilação & Suíte de Testes Aprovados (111/111 testes)

---

## 📋 1. Estado Atual do Projeto e Melhorias Aplicadas

1. **Garantia de Não Regressão e Integridade Funcional**:
   - Preservados 100% todos os IDs de view, listeners, seletores de arquivos, diálogos e fluxos de análise.
   - **111/111 testes unitários automatizados aprovados com sucesso (`111 passed, 0 failed, 0 skipped`)**.
   - Mantida intacta a consulta remota leve via Cloudflare Workers com timeout estrito de 3000 ms e fallback local/offline imediato.
   - Mantida intacta a inspeção local e offline de arquivos APK de até 250 MB (262.144.000 bytes) sem envio de binário pela rede.

2. **Notificações em Tempo Real, Sincronização de UI e Resiliência (Blocos 1, 2 e 3)**:
   - **Notificações em Tempo Real via Firebase Cloud Messaging (FCM)**: `BulletinFirebaseMessagingService` configurado para recepcionar mensagens em segundo plano ou com o aplicativo fechado, atualizando a base SQLite local e emitindo alertas na barra do Android.
   - **Reforço Periódico em Segundo Plano via WorkManager**: `BulletinWorkScheduler` e `BulletinCheckWorker` configurados com restrição de rede conectada e intervalo periódico seguro para evitar dreno de bateria.
   - **Gerenciador Unificado `BulletinSyncManager` & `OnBulletinUpdatedListener`**: Atualização assíncrona com controle de concorrência por `AtomicBoolean`, comparação determinística por hash SHA-256 (reset de estado "dispensado" quando o conteúdo realmente muda) e ouvinte em tempo real para atualizar a interface gráfica da `MainActivity` (`loadAndDisplayActiveBulletin`) imediatamente ao salvar um boletim novo no SQLite.
   - **Desserialização JSON com Suporte a Aspas Escapadas**: O método `parseFromJson` / `extractJsonProp` em `ThreatBulletin` utiliza regex robusta (`"((?:[^"\\]|\\.)*)"`) com unboxing de caracteres escapados (`\"`), garantindo a leitura completa de conteúdos longos e títulos com aspas internas sem truncar campos.

3. **Validação Estrita de IPs IPv4 e Análise Observacional de Anúncios**:
   - **Validação de IPs IPv4 (0 a 255 por octeto)**: O método `isValidIpv4` valida estritamente os 4 octetos numéricos, eliminando falsos alarmes em números de versão de bibliotecas (ex.: `453.0.0.57.79`).
   - **Observação sobre Poluição de Anúncios (*Ad Pollution*)**: O `UrlAnalyzer` identifica redes de anúncios e *pop-ups* de forma estritamente observacional, apresentando nota explicativa sem atribuir selo verde indevido e sem confundir com *malware* ou golpe verificado.

4. **Rótulos Exatos dos Botões de Detalhes e Limpeza**:
   - Botão de detalhes técnicos ajustado para exibir exatamente `"Ver detalhes técnicos"` (quando recolhido) e `"Ocultar detalhes técnicos"` (quando expandido).
   - Botão de limpeza ajustado para exibir exatamente `"Limpar resultados"`, zerando o campo de entrada `etUrlInput`, cartões de alerta, detalhes recolhidos e o estado interno da consulta.

5. **Sanitização Unificada e Resumo Humano no Topo (Copiar / Compartilhar)**:
   - Função unificada `sanitizePlaintext(String input)` em `MainActivity.java` para remoção de caracteres de controle não imprimíveis, preservando quebras de linha (`\n`, `\r`) e espaços normais.
   - Diagnóstico em `getDiagnosticSummaryText()` iniciando com abertura humana e objetiva no topo (alvo analisado, nível de alerta e motivo principal em linguagem simples), seguida pelas seções técnicas estruturadas.
   - Envio exclusivo em `text/plain` via `Intent.ACTION_SEND` sem anexar arquivo APK, sem FileProvider e sem intents automáticas de abertura.

6. **Calibração Heurística e Transparência de Fontes Locais**:
   - Rotulagem explícita dos órgãos de referência (CERT.br, Consumidor.gov.br, Anatel, Banco Central e Polícia Federal) como `"Critério local de referência (sem consulta externa ao vivo)"` para total clareza regulatória.
   - Shaders e efeitos visuais `*.sh` localizados em pastas gráficas ou assets rotulados como `"RECURSO GRÁFICO INTERNO"` sem inflar a contagem de scripts de sistema nem pontuação de risco.

7. **Atualização dos Termos de Serviço, Aviso Legal & "O que o app verifica?"**:
   - Atualizados `WhatAppVerifiesDialog.java`, `TermsDialog.java`, `TermsDialogTest.java`, a documentação oficial (`docs/legal/index.html`) e todas as páginas HTML da pasta `static-worker-termos/` (`index.html`, `termos.html`, `privacidade.html`, `o-que-o-app-verifica.html`).
   - Registrada a data de vigência atualizada para **15 de dezembro de 2026** nos Termos de Serviço e Política de Privacidade.

---

## 🛠️ 2. Decisão Técnica sobre APIs de Inteligência

- **Manutenção da Base Atual Integrada**:
  - Mantida a estrutura atual com análise heurística local combinada a checagens remotas via Cloudflare Workers (`esseappousiteseguro-api.esseappousiteseguro.workers.dev`) integrando **Google Safe Browsing v4, abuse.ch URLhaus, OpenPhish e PhishTank**.
  - Mantido o timeout estrito de **3000 ms (3 segundos)** e o **fallback offline local imediato** em caso de ausência de sinal, sem rede ou lentidão.

---

## 🔒 3. Configurações de Build, Release e Segurança

- **Invariabilidade de Build/Release**: Configurações de compilação, `targetSdk = 36`, `compileSdk = 36`, chaves de assinatura, regras ProGuard/R8 (`proguard-rules.pro`) e geração de pacotes `.aab` mantidas **100% inalteradas**.
- **Isolamento de Segredos**: Arquivo `local.properties` e `google-services.json` mantidos estritamente privados e ignorados no `.gitignore`.
