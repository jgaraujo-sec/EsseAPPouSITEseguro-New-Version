# 🚀 Relatório de Status do Projeto — Esse APP ou SITE é seguro?

**Aplicativo:** `br.com.esseappsiteeseguro.app`  
**Data da Última Atualização:** Março de 2026  
**Estado Geral do Projeto:** 100% Operacional, Compilação & Suíte de Testes Aprovados (84/84 Passou)

---

## 📋 Sumário Executivo

O **Esse APP ou SITE é seguro?** é uma aplicação Android nativa desenvolvida em Java / JVM 21 (`minSdk 24`, `targetSdk 36`) focada em cibersegurança e proteção do usuário contra fraudes, golpes, phishings, engenharia social, malwares e aplicativos modificados (MODs).

Esta atualização consolida a **refinação dos textos e orientações práticas de veredicto em `MainActivity.java` para o público leigo e idosos** (com linguagem direta, ícones indicativos de risco e aviso de cautela preventiva sem promessas de infalibilidade), o ajuste de UX que preserva o painel expandido de detalhes técnicos durante respostas assíncronas do mesmo `requestId`, a sincronização total dos **Termos de Serviço e Políticas de Privacidade (Março de 2026)**, a inclusão do pacote estático e do backend do Cloudflare Workers (`static-worker-termos/`, `worker.js`, `worker/index.js`), a atualização do portal legal público (`docs/legal/index.html`), calibração avançada de **heurísticas locais de análise de APKs**, **resumo de anomalias ZIP**, **distinção de emissores conhecidos vs. não confiáveis**, além do estrito cumprimento dos princípios de **Privacidade por Design (LGPD/GDPR e Google Play Store Policy)**.

---

## 🛡️ 1. O que foi Corrigido, Alterado e Incrementado

### 1.1 Linguagem Acessível e Orientações para Público Leigo e Idosos (`MainActivity.java`)
- **Vereditos Visuais Claros:** Vereditos formatados com símbolos de alerta (🔴 Perigo, 🟡 Atenção, 🟢 Parece Seguro) e frases de ação prática do que o usuário deve fazer em cada situação.
- **Nota de Cautela Preventiva:** Inclusão explícita de nota de orientação em todos os resultados, enfatizando tratar-se de ferramenta de apoio preventivo sem garantia absoluta e encorajando a verificação de canais oficiais.

### 1.2 Refinamento de UX (Detalhes Técnicos)
- **Preservação de Estado de Expansão:** Ajustado o método `displayResult` para **NÃO** forçar o painel de detalhes técnicos de volta para `View.GONE` durante atualizações assíncronas progressivas de fontes online pertencentes ao mesmo `requestId`.
- **Reset Restrito a Novas Análises:** O painel técnico é redefinido para `View.GONE` apenas quando uma nova verificação for iniciada ou limpa (em `clearResultAndAlerts` ou novo `requestId`).

### 1.3 Atualização e Sobrescrita dos Termos Legais (Março de 2026)
- **Documentação Legal Sincronizada:** Atualização e sobrescrita completa de todos os termos em `docs/legal/index.html`, `static-worker-termos/termos.html`, `static-worker-termos/privacidade.html`, `static-worker-termos/o-que-o-app-verifica.html`, `TermsDialog.java` e `WhatAppVerifiesDialog.java`.
- **Esclarecimento de Limites Operacionais:** Reforço explícito de que a análise de APKs é **100% local e offline no dispositivo (até 250 MB)**, **sem upload do binário APK**, **sem ativação de reputação online para APK nesta fase**, com **timeout de 3s e fallback offline imediato** para consultas de URLs, e que os recursos da interface (`"Ver detalhes técnicos"` / `"Ocultar detalhes técnicos"` em `View.GONE`, `"Limpar resultado"` e `"Compartilhar"`) enviam apenas resumo em texto para o aplicativo de mensagens escolhido pelo usuário sem anexar APK.

### 1.4 Heurísticas de Análise Local de APK e Certificados X.509
- **Certificados de Emissores Conhecidos:** Reconhecimento de certificados válidos emitidos por organizações conhecidas (*Meta, Google, Telegram, Spotify, Banco do Brasil, Itaú, Bradesco, Nubank, Caixa, Gov.br*, etc.).
- **Avisos Informativos em Apps Conhecidos:** Ajuste de severidade para componentes exportados e combinações de permissões (ex: áudio/câmera + background) em pacotes de emissores conhecidos, evitando alarmes falsos de "app oculta malicioso" e reservando o **Alerta Vermelho** para pacotes com chaves debug/desconhecidas ou assinaturas v1 vulneráveis (*Janus*).
- **Resumo Conciso de Anomalias ZIP:** Agrupamento de entradas duplicadas em arquivos ZIP (quando > 8 ocorrências), exibindo os primeiros 8 exemplos e consolidando as demais em linha de resumo totalizadora.

### 1.5 Correções Técnicas e Estabilidade
- **NetworkSecurityConfig Parsing Fix:** Corrigido falso positivo de segurança de rede disparado pela substring `"user"` no manifesto XML.
- **Leitura de Manifesto Binário (AXML):** Sanitização de caracteres nulos (`\0`) em manifestos UTF-16, garantindo extração precisa de permissões e componentes.
- **Trava Estrita Pré-Leitura (250 MB):** Interrupção prévia da leitura de APKs superiores a **250 MB (262.144.000 bytes)**, prevenindo travamentos e estouro de memória RAM (OOM).

---

## 🌐 2. Integração Cloudflare Worker & Portal Estático

- **Backend Dedicado (`worker.js` & `worker/index.js`):** Intermediário seguro no Cloudflare Workers (`esseappousiteseguro-api.esseappousiteseguro.workers.dev`) para checagem remota leve de URLs (Google Safe Browsing v4, URLhaus, OpenPhish) e entrega de avisos remotos (`/notice`).
- **Recusador Estrito de Binários APK:** Regra ativa no Worker que rejeita requisições com payloads binários (`multipart/form-data`, `application/octet-stream`), garantindo a política de **zero envio de binários APK**.
- **Pacote de Termos Estáticos (`static-worker-termos/`):** Adicionado ao controle de versão para implantação no Cloudflare Pages/Workers Static.

---

## 🔒 3. Auditoria de Segurança, Privacidade e Segredos

- **Proteção Contra Vazamento de Dados Sensíveis:**
  - As chaves externas de API (`GOOGLE_SAFE_BROWSING_API_KEY` e `URLHAUS_AUTH_KEY`) permanecem armazenadas exclusivamente no arquivo `local.properties` (que está no `.gitignore`).
  - Nenhuma chave de assinatura (`.jks`, `.keystore`), arquivo `.env` ou segredo de infraestrutura é rastreado ou postado no Git.
  - As compilações de release utilizam fallbacks seguros sem segredos gravados no binário.
- **Conformidade LGPD, GDPR e Google Play Store:** Zero coleta de PII, zero identificadores de hardware (GAID, MAC, IMEI, GPS), zero histórico de navegação permanente e processamento exclusivamente em memória volátil.

---

## 🧪 4. Cobertura de Testes e Qualidade (QA)

- **Suíte de Testes Automatizados:** 84 testes unitários executados e aprovados com sucesso (`84 passed, 0 failed`).
- **Validação de Build:** Compilação do projeto concluída sem erros ou avisos de bloqueio.
