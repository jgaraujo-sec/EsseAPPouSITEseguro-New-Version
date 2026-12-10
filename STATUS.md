# 🚀 Relatório de Status do Projeto — Esse APP ou SITE é seguro?

**Aplicativo:** `br.com.esseappsiteeseguro.app`  
**Data da Última Atualização:** 4 de dezembro de 2026  
**Estado Geral do Projeto:** 100% Operacional, Compilação & Suíte de Testes Aprovados (84/84 Passou)

---

## 📋 1. Estado Atual do Projeto e Melhorias Aplicadas

1. **Garantia de Não Regressão e Integridade Funcional**:
   - Preservados 100% todos os IDs de view, listeners, seletores de arquivos, diálogos e fluxos de análise.
   - **84/84 testes unitários automatizados aprovados com sucesso (`84 passed, 0 failed`)**.
   - Mantida intacta a consulta remota leve via Cloudflare Workers com timeout estrito de 3000 ms e fallback local/offline imediato.
   - Mantida intacta a inspeção local e offline de arquivos APK de até 250 MB (262.144.000 bytes) sem envio de binário pela rede.

2. **Rótulos Exatos dos Botões de Detalhes e Limpeza**:
   - Botão de detalhes técnicos ajustado para exibir exatamente `"Ver detalhes técnicos"` (quando recolhido) e `"Ocultar detalhes técnicos"` (quando expandido).
   - Botão de limpeza ajustado para exibir exatamente `"Limpar resultados"`, zerando o campo de entrada `etUrlInput`, cartões de alerta, detalhes recolhidos e o estado interno da consulta.

3. **Correção de Links, Caminhos Internos e Formatação de Versões/IPs**:
   - Apenas URLs HTTP/HTTPS válidas com host e protocolo completo são exibidas como link web, impedindo que caminhos de arquivos/scripts (como `*.sh` ou `assets/...`) ou placeholders crus (`%s`, `%d`) virem links clicáveis no WhatsApp ou navegador.
   - Caminhos internos e endereços IP literais (ex.: `1.1.194.126`) são explicitamente rotulados com o prefixo `"INDICADOR TÉCNICO: LITERAL_IP_HOST - Endereço IP direto..."`.
   - Números de versão do pacote (ex.: `48.1.2`) são rotulados claramente com o prefixo `"Versão do App: ..."` para evitar que o WhatsApp os interprete como números de telefone clicáveis.

4. **Sanitização Unificada e Resumo Humano no Topo (Copiar / Compartilhar)**:
   - Criada a função unificada `sanitizePlaintext(String input)` em `MainActivity.java` para remoção de caracteres de controle não imprimíveis, preservando quebras de linha (`\n`, `\r`) e espaços normais.
   - O diagnóstico em `getDiagnosticSummaryText()` inicia com abertura humana e objetiva no topo (alvo analisado, nível de alerta e motivo principal em linguagem simples), seguida pelas seções técnicas estruturadas.
   - Envio exclusivo em `text/plain` via `Intent.ACTION_SEND` sem anexar arquivo APK, sem FileProvider e sem intents automáticas de abertura.

5. **Veracidade de Domínio e Calibração Heurística Anti-Falso Positivo (URLs/Sites)**:
   - Evita falsos alertas causados isoladamente por TLDs legítimos (`.com.br`, `.gov.br`, `.org.br`, `.io`, `.app`) ou subdomínios de aplicação (`webapp.`, `app.`, `portal.`) com HTTPS ativo e bases limpas.
   - Exibe o domínio principal raiz e a presença de subdomínio, acrescentando nota preventiva de que a consulta técnica está limpa, mas não substitui a confirmação no canal oficial antes de digitar senhas ou realizar pagamentos.
   - Exige convergência de sinais suspeitos para alertas vermelhos e reforça explicações simples para mascaramento com `@`, Punycode (`xn--`) e subdomínios encadeados.

6. **Calibração Heurística de APKs Locais e Explicação Prática de Permissões**:
   - Shaders e efeitos visuais `*.sh` localizados em pastas gráficas ou assets são rotulados como `"RECURSO GRÁFICO INTERNO"` sem inflar a contagem de scripts de sistema nem pontuação de risco de malware.
   - Permissões sensíveis (Acessibilidade, Sobreposição de Tela, SMS e Instalação de Pacotes) agora incluem explicação curta do impacto prático para o usuário leigo.

7. **Estabilidade Visual e Prevenção de Saltos de Tela**:
   - O scroll automático até o cartão de resultado é disparado apenas na primeira exibição da análise (`lastDisplayedRequestId != currentAnalysisId`), eliminando saltos de tela durante respostas assíncronas do mesmo `requestId`.
   - O painel `layoutTechnicalDetails` preserva o estado de expansão selecionado pelo usuário durante atualizações em segundo plano.

8. **Janela Modal de Aviso do Servidor com Links `https://` Clicáveis**:
   - Atualizada a `dialog_notice.xml` para incluir `tvNoticeLink`. A função `extractFirstValidHttpsUrl` detecta exclusivamente URLs `https://` válidas na mensagem e exibe o link clicável abaixo do texto.
   - Ao tocar no link, dispara `Intent.ACTION_VIEW` permitindo abertura natural no aplicativo do YouTube (para `youtube.com`/`youtu.be`) ou no navegador padrão, sem fechar nem apagar o registro de exibição da modal.

9. **Atualização dos Termos & "O que o app verifica?" (`static-worker-termos/`)**:
   - Atualizados `WhatAppVerifiesDialog.java`, `TermsDialog.java` e as páginas HTML correspondentes na pasta `static-worker-termos/` (`index.html`, `termos.html`, `privacidade.html`, `o-que-o-app-verifica.html`).
   - Registrada a data de atualização inerente (4 de dezembro de 2026) sem datas futuras ou estimativas de lançamento.

---

## 🛠️ 2. Decisão Técnica sobre APIs de Inteligência

- **Manutenção da Base Atual Integrada**:
  - Mantida a estrutura atual com análise heurística local combinada a checagens remotas via Cloudflare Workers (`esseappousiteseguro-api.esseappousiteseguro.workers.dev`) integrando **Google Safe Browsing v4, abuse.ch URLhaus, OpenPhish e PhishTank**.
  - Mantido o timeout estrito de **3000 ms (3 segundos)** e o **fallback offline local imediato** em caso de ausência de sinal, sem rede ou lentidão.

---

## 🔒 3. Configurações de Build, Release e Segurança

- **Invariabilidade de Build/Release**: Configurações de compilação, `targetSdk = 36`, `compileSdk = 36`, chaves de assinatura, regras ProGuard/R8 (`proguard-rules.pro`) e geração de pacotes `.aab` mantidas **100% inalteradas**.
- **Isolamento de Segredos**: Arquivo `local.properties` (contendo chaves privadas locais) mantido estritamente no `.gitignore`.
