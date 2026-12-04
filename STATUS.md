# 🚀 Relatório de Status do Projeto — Esse APP ou SITE é seguro

**Aplicativo:** `br.com.esseappsiteeseguro.app`  
**Data da Última Atualização:** Março de 2025  
**Estado Geral do Projeto:** Pronto para QA e Produção (Build & Testes 100% Verificados)

---

## 📋 Sumário Executivo

O **Esse APP ou SITE é seguro** é uma aplicação Android desenvolvida em Kotlin/Java focada em cibersegurança e proteção do usuário contra golpes, fraudes, malwares, phishings e aplicativos modificados (MODs).

Esta atualização consolida a implementação de **heurísticas locais avançadas para análise de APKs**, **correção de falsos alertas**, **resumo conciso de anomalias ZIP**, **calibração de componentes exportados**, **integração segura com servidores/APIs de inteligência**, além da manutenção estrita dos **princípios de Privacidade por Design (LGPD/GDPR)**.

---

## 🛡️ 1. Melhorias de Heurística e Análise Local de APK

### 1.1 Assinatura X.509 e Esquema de Assinatura
- **Reconhecimento de Emissor Legítimo:** O analisador reconhece certificados digitalmente válidos no período atual emitidos por/para organizações conhecidas e legítimas (ex.: *Meta Platforms Inc.*, *Google LLC*, *Telegram*, *Spotify*, *Banco do Brasil*, *Itaú*, *Bradesco*, *Nubank*, *Caixa Econômica*, *Gov.br*, CAs confiáveis, etc.).
- **Detecção de Riscos Estruturais:** Detecção precisa de cenários de risco elevado, incluindo:
  - Certificados autofirmados ou com identidade genérica/desconhecida.
  - Esquema de assinatura v1 legado (JAR signing sem v2/v3/v4), propenso à vulnerabilidade *Janus*.
  - Múltiplos componentes exportados sem proteção por permissões.

### 1.2 Calibração de Combinações Tóxicas de Permissões
- **Aviso Moderado para Apps Conhecidos:** Quando o certificado X.509 for válido e de emissor conhecido, a combinação de `SENSORES PRIVADOS` (Áudio/Câmera/Localização) + `FOREGROUND_SERVICE` + `INTERNET` passa a ser classificada como um **aviso moderado/informativo**, esclarecendo tratar-se de sinal estático e funcionalidade legítima (ex.: videochamadas, navegação GPS, streaming) e não de infecção por malware.
- **Manutenção de Alta Severidade:** A severidade é mantida elevada (*Alerta Vermelho* / Adulteração) quando o certificado for autofirmado/desconhecido ou utilizar assinatura v1 legada, especialmente em combinações de risco como `TELEFONIA/CHAMADAS` + `INTERNET` ou `BIND_ACCESSIBILITY_SERVICE` + `INTERNET`.

### 1.3 Manifesto e Componentes Exportados Sem Proteção
- **Componentes sem LAUNCHER (`!hasLauncher`):** Em pacotes com certificado verificado de emissor conhecido, a ausência da categoria LAUNCHER é exibida como aviso moderado/informativo (módulo, plugin, widget ou serviço auxiliar), evitando tons alarmistas de "app oculto malicioso".
- **Calibração de Componentes Exportados:** Quando o certificado X.509 for de emissor conhecido e a quantidade de componentes exportados sem permissão for baixa, é tratado como **aviso moderado/informativo** (superfície de integração). Mantém-se o rótulo de **ALTO RISCO** quando houver certificado autofirmado/desconhecido, assinatura fraca (v1) ou exposição elevada de componentes ($\ge 6$).

### 1.4 Resumo Conciso de Anomalia ZIP (Duplicatas)
- **Agrupamento de Duplicatas Excessivas:** Quando forem identificadas múltiplas entradas duplicadas no arquivo ZIP (mais de 8 ocorrências), o relatório exibe os primeiros 8 exemplos e inclui uma linha de resumo consolidada totalizando as demais ocorrências, preservando a visibilidade da tentativa de evasão de análise sem poluir a saída técnica.

---

## 🔧 2. Correção de Erros Técnicos e Evasão de Análise

- **Correção em XML de Segurança de Rede (`NetworkSecurityConfig`):** Corrigido bug de parsing onde a substring genérica `"user"` disparava falso positivo ao inspecionar `<certificates src="user">`.
- **Tratamento de AndroidManifest Binário (AXML):** Adicionado suporte para sanitização de caracteres nulos (`\0`) na leitura de manifestos UTF-16, garantindo a detecção precisa das categorias do manifesto.
- **Validação de Limite Pré-Leitura (250 MB):** Trava estrita de segurança que interrompe imediatamente o fluxo de dados e bloqueia a leitura de arquivos APK superiores a **250 MB (262.144.000 bytes)**, prevenindo falhas de falta de memória (Out-Of-Memory / OOM).

---

## 🌐 3. Integração com Servidor e Arquitetura de Rede

- **Consulta a Serviços de Inteligência:** Integração com backend (Cloudflare Workers / APIs de reputação) para verificação em tempo real de URLs e domínios suspeitos.
- **Inspeção de APK 100% Local e Offline:** Toda a análise de arquivos APK (tamanho, SHA-256, certificados X.509, permissões e componentes) é realizada **totalmente offline no próprio dispositivo**, sem envio do binário para servidores externos.
- **Tratamento de Falhas e Evasão:** Mecanismos de fallback local com bases offline de domínios conhecidos (cert.br, BCB, Anatel, Procon/Senacon, Polícia Federal) em caso de ausência de conectividade.

---

## 🔒 4. Privacidade, LGPD e Segurança de Dados

- **Sem Coleta de Dados Pessoais (PII):** O aplicativo não coleta, armazena nem transmite dados pessoais do usuário, identificadores únicos do dispositivo (IMEI/Android ID) ou arquivos locais.
- **Proteção de Credenciais e Chaves Sensíveis:** Nenhum token de API, chave privada, certificado interno ou dado sensível de infraestrutura é exposto nos arquivos da aplicação ou repositórios públicos.
- **Painel de Especialistas Recolhido:** A área técnica avançada e detalhes de depuração mantêm-se recolhidos por padrão (`View.GONE`) e preservam a formatação HTML/Spanned intacta para facilidade de leitura do usuário.

---

## 🧪 5. Cobertura de Testes e Qualidade (QA)

- **Testes Unitários:** Suíte de testes automatizados (`ApkAnalyzerTest`, `UrlAnalyzerTest`, `EdgeCasesAndPolicyTest`, `OnlineSourcesCheckerTest`) com **100% de aprovação (84/84 testes)**.
- **Compilação de Produção:** Build Gradle `assembleDebug` e testes executados sem erros.
