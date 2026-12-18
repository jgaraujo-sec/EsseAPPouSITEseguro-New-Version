# 🚀 Relatório de Status do Projeto — Esse APP ou SITE é seguro?

**Aplicativo:** `br.com.esseappsiteeseguro.app`  
**Data da Última Atualização:** 16 de dezembro de 2026  
**Estado Geral do Projeto:** 100% Operacional, Compilação & Suíte de Testes Aprovados (117/117 testes)

---

## 📋 1. Estado Atual do Projeto, Correções e Incrementos Aplicados

1. **Reagendamento de Boletins no Boot do Dispositivo (`BootCompletedReceiver`)**:
   - Criado `BootCompletedReceiver` no pacote `br.com.esseappsiteeseguro.app.receiver` com captura dos eventos `BOOT_COMPLETED` e `QUICKBOOT_POWERON`.
   - Registrado no `AndroidManifest.xml` para reagendar automaticamente a verificação periódica de boletins em segundo plano via `BulletinWorkScheduler` após a reinicialização do dispositivo, sem depender da abertura manual da `MainActivity`.

2. **Suporte Robusto ao Modo Offline sem Falsos Alertas Amarelos**:
   - **Detecção de Ausência de Rede em `OnlineSourcesChecker`**: Retorna `NO_NETWORK` imediatamente para todas as fontes de checagem online ("Servidor Central", "URLhaus", "SSL/TLS", "Google Safe Browsing", "PhishTank", "OpenPhish") em dispositivos sem internet (`NetworkUtil.isNetworkAvailable == false`).
   - **Veredito Limpo em `UrlAnalyzer`**: Domínios e URLs limpos analisados sem conexão com a internet mantêm a classificação **ALERTA VERDE (MODO OFFLINE)** ("SEGURO / BAIXO RISCO (MODO OFFLINE)"), eliminando falsos alertas amarelos causados unicamente por falta de rede.

3. **Classificação Estrita de Hospedeiros Externos, MODs e Executáveis**:
   - Implementado o método `checkFileHostOrModLink()` em `UrlAnalyzer.java` para identificar hospedeiros de arquivos externos (`mediafire.com`, `mega.nz`, `dropbox.com`, `drive.google.com`, `4shared.com`), links diretos de pacotes/executáveis (`.apk`, `.xapk`, `.apks`, `.zip`, `.rar`, `.exe`) e termos de modificação/crack (`instamod`, `modapk`, `crack`, `cheat`, `patch`).
   - Esses links **NUNCA** recebem Alerta Verde. São elevados automaticamente para **ALERTA AMARELO ("ALERTA AMARELO: LINK DE ARQUIVO / MOD OU HOSPEDEIRO EXTERNO")** com o aviso de que o arquivo não foi baixado nem inspecionado localmente pelo aplicativo.

4. **Detecção Ampliada de Poluição de Anúncios, Pop-ups e Iscas Promocionais**:
   - Expandida a verificação em `checkAdPollutionAndBait()` para capturar iscas promocionais e de apostas (`rodadas grátis`, `bônus exclusivo`, `spin win`, `fortune tiger`, `cassino`, `roleta`, `caça niquel`, `giros grátis`, `renda extra garantida`, `sportsbook`).
   - Elevação para **ALERTA AMARELO ("ALERTA AMARELO: POLUIÇÃO DE ANÚNCIOS / POP-UPS OU ISCAS")** acompanhada de nota explicativa explícita.
   - Proteção de Anti-Falso Positivo: Domínios oficiais legítimos conhecidos (`google.com`, `google.com.br`, `youtube.com`, `correios.com.br`, etc.) não viram Alerta Amarelo por falsos alarmes de anúncios/iscas.

5. **Processamento Inteligente de Payloads FCM e Notificações de Boletins**:
   - `BulletinFirebaseMessagingService`: Implementado o método `buildBulletinFromData(Map<String, String>)` para construir objetos `ThreatBulletin` diretamente a partir do payload de dados do FCM com suporte a múltiplos aliases de propriedades (`bulletin_id`, `headline`, `image_url`, `video_url`, `youtube_video_id`, `action_url`), garantindo recepção e notificação mesmo com o aplicativo fechado.
   - `BulletinSyncManager`: Refatorado `processRemoteBulletin()` com tratamento seguro de exceções, salvamento no banco SQLite local, disparo de notificações na thread principal (`Looper.getMainLooper()`) e limpeza adequada de assinaturas antigas e atuais.

6. **Gerenciamento Consistente de Assinaturas e Hashes SHA-256**:
   - Adicionada persistência de hash `saveLastHash()` / `getLastHash()` em `BulletinNotificationManager` via `SharedPreferences`.
   - Limpeza unificada de assinaturas com `clearNotifiedStateForBulletin(context, id, oldSignature, currentSignature)`, permitindo que boletins realmente atualizados gerem novas notificações na barra do sistema e reapareçam no card.

7. **Centralização de Estado de UI e Prevenção de Cards Duplos (`MainActivity`)**:
   - Criada a estrutura estática `UiDisplayState` e o resolvedor central `resolveUiDisplayState(Context, AnalysisResult)` em `MainActivity.java`.
   - Regra visual estrita: Garante que o card de alerta por tamanho bloqueado (`cardSizeBlocked`) seja ocultado imediatamente quando um resultado é exibido, evitando a sobreposição ou exibição de múltiplos cards principais simultâneos.

8. **Desserialização JSON com Suporte Completo a Aspas Escapadas (`ThreatBulletin`)**:
   - `findMatchingCloseBrace()` e `unescapeJsonString()` em `ThreatBulletin.java` ajustados para ignorar delimitadores dentro de strings com caracteres de escape (`\"`, `\\`, `\n`, `\r`, `\t`, `\uXXXX`), garantindo a leitura integra de conteúdos longos e títulos com aspas internas sem truncar o JSON.

9. **Sanitização Unificada e Compartilhamento de Resumo**:
   - Método `sanitizePlaintext(String input)` em `MainActivity.java` para remoção de caracteres não imprimíveis, preservando quebras de linha (`\n`, `\r`) e espaços normais.
   - Transmissão exclusiva em `text/plain` via `Intent.ACTION_SEND` no compartilhamento e cópia do diagnóstico.

10. **Atualização dos Termos de Serviço, Aviso Legal & Suíte de Testes**:
    - Atualizados `WhatAppVerifiesDialog.java`, `TermsDialog.java`, `TermsDialogTest.java`, `docs/legal/index.html` e os arquivos da pasta `static-worker-termos/` com a data de vigência atualizada para **16 de dezembro de 2026**.
    - **117/117 testes unitários automatizados aprovados com sucesso (`117 passed, 0 failed, 0 skipped`)**.

11. **Refinamentos de Interface, Textos, Logs Técnicos, Aviso de Anúncios e Higiene de Backup do Worker (Semana 3)**:
    - **Estética & Limpeza**: Ajuste no padding e margem inferior do botão de ação do Boletim Informativo (`btnBulletinAction` em `activity_main.xml`), garantindo apresentação simples e leve sem cortes visuais no banner inferior.
    - **Textos & Português**: Revisão de grafia, acentuação e concordância; mantida a leitura principal direta para leigos nas mensagens de alerta.
    - **Logs & Links**: Termos técnicos restritos às seções de logs técnicos. Adicionado aviso curto de cautela para links no relatório copiado/compartilhado (`getDiagnosticSummaryText()`).
    - **Aviso Condicional de Anúncios**: Nota de poluição de anúncios exibida unicamente quando houver indício real em Alerta Amarelo, mantendo fallback seguro oculto (`View.GONE`).
    - **Proteção de Segredos & Backup do Worker**: Atualizado o arquivo `.gitignore` para bloquear explicitamente backups e configurações criptografadas do Worker (`worker-backup/`, `*.enc`, `*.gpg`, `*.asc`, `*.bak`, `worker-config-encrypted.*`), impedindo a exposição de dados privados.
    - **Manutenção de Regras R8**: Nenhuma alteração realizada em ProGuard/R8 nesta etapa (adiado para a Semana 4). Suíte de testes 100% aprovada (117/117).

---

## 🛠️ 2. Decisão Técnica sobre APIs de Inteligência

- **Manutenção da Base Atual Integrada**:
  - Mantida a estrutura de análise heurística local combinada a checagens remotas via Cloudflare Workers (`esseappousiteseguro-api.esseappousiteseguro.workers.dev`) integrando **Google Safe Browsing v4, abuse.ch URLhaus, OpenPhish e PhishTank**.
  - Mantido o timeout estrito de **3000 ms (3 segundos)** e o **fallback offline local imediato**.

---

## 🔒 3. Configurações de Build, Release e Segurança

- **Invariabilidade de Build/Release**: Configurações de compilação, `targetSdk = 36`, `compileSdk = 36`, chaves de assinatura, regras ProGuard/R8 (`proguard-rules.pro`) e geração de pacotes `.aab` mantidas **100% inalteradas**.
- **Isolamento de Segredos**: Arquivo `local.properties` e `google-services.json` mantidos estritamente privados e ignorados no `.gitignore`.
