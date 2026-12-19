# 🚀 Relatório de Status do Projeto — Esse APP ou SITE é seguro?

**Aplicativo:** `br.com.esseappsiteeseguro.app`  
**Data da Última Atualização:** 19 de dezembro de 2026  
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
    - Atualizados `WhatAppVerifiesDialog.java`, `TermsDialog.java`, `TermsDialogTest.java`, `docs/legal/index.html` e os arquivos da pasta `static-worker-termos/` com a data de vigência atualizada para **19 de dezembro de 2026**.
    - **117/117 testes unitários automatizados aprovados com sucesso (`117 passed, 0 failed, 0 skipped`)**.

11. **Refinamentos de Interface, Reestilização Estética, Textos, Logs e Higiene de Backup do Worker (Semana 3)**:
    - **Barra Superior e Contraste**: Configurados `statusBarColor` (`@color/brand_primary`), `navigationBarColor` (`@color/brand_bg`) e `windowBackground` (`@color/brand_bg`) nos temas dia/noite (`themes.xml`), garantindo contraste nítido da barra de status, ícone do sistema legível e transição suave ao abrir o menu de compartilhamento (sem flash branco).
    - **Respiro e Hierarquia**: Expandido o espaçamento entre cartões para `16dp` em `activity_main.xml`, mantendo o bloco de entrada limpo e garantindo margem no boletim inferior (`btnBulletinAction`) sem cortes.
    - **Texto de Resultado Enxuto**: Atualizado o texto de orientação prática no alerta verde para formato enxuto, sem citar "órgão" ou "banco": *"Orientação prática: Nenhum sinal conhecido de golpe foi encontrado nesta verificação preventiva. Ainda assim, confira sempre se o site é oficial antes de informar seus dados."*
    - **Logs, Cautela e Anúncios**: Termos técnicos restritos aos logs. Preservado aviso curto de cautela para links no relatório copiado/compartilhado e nota de anúncios ocultada por padrão (`View.GONE`).
    - **Proteção de Segredos e Worker**: Configurado `.gitignore` para bloquear backups e arquivos criptografados do Worker (`worker-backup/`, `*.enc`, `*.gpg`, `*.asc`, `*.bak`, `worker-config-encrypted.*`).
    - **R8 Adiado**: Regras de ProGuard/R8 mantidas inalteradas nesta fase (Semana 4). Suíte de testes 100% aprovada (117/117).

12. **Correção Estrutural 2.3: Desacoplamento de Heurística vs. Rede, Pré-Validação de TLD e Isolamento de Copy**:
    - **Desacoplamento de Heurística vs. Rede**: O motor heurístico de URL foi totalmente desacoplado de falhas/timeouts de sonda de rede do Worker. URLs limpas não sobem para Alerta Amarelo por lentidão de rede; erros de conexão são registrados exclusivamente como evidências técnicas no log.
    - **Pré-Validação de Domínio/TLD & Normalização**: Normalização robusta de host (esquema, porta, caminho, credenciais e Punycode) e pré-validação IANA de TLDs (`isInvalidOrAtypicalTld`). Bloqueio absoluto de Alerta Verde para TLDs inexistentes ou não roteáveis (ex.: `.nt`), retornando Alerta Amarelo com explicação clara.
    - **Isolamento Estrito de Copy (URL vs. APK)**: Separação estrutural de vereditos e textos de orientação por `TargetType` (`URL_DOMAIN` vs `APK_FILE`). Avisos sobre "aplicativo", "permissões delicadas", acessibilidade, sobreposição ou MODs nunca aparecem em análises de URLs/sites.
    - **Consistência de Estado e Polimento Visual**: Mantido o texto enxuto sem citar "órgão" ou "banco". Fundo de janela configurado para evitar flash branco no share sheet, margens de `16dp` para respiro e sem sobreposição de "modo offline" em consultas online limpas.
    - **Manutenção de Regras R8 e Suíte de Testes**: R8 mantido intacto para a Semana 4. Suíte de 117 testes unitários 100% aprovada (`117 passed, 0 failed, 0 skipped`).

13. **Reestilização Estética Redesenhada (Material 3), Botoeira Lado a Lado e Auditoria Completa (Semana 3 — Pós-Comandos 1, 2 e 3)**:
    - **Cabeçalho Visual Renovado**: Cartão superior com fundo azul escuro/índigo (`@color/brand_primary` `#1E2B45`), canto arredondado de `16dp`, título e subtítulo com tipografia limpa.
    - **Botoeira de Ação Lado a Lado (Pill-shaped `24dp`)**:
      - Ações do Diagnóstico: Botões `Copiar diagnóstico` (com ícone vetorial `ic_copy.xml`) e `Compartilhar resultado` (com `ic_share.xml`) organizados em linha horizontal com estilo `OutlinedButton`.
      - Ações Secundárias: `Ver detalhes técnicos` e `Limpar resultados` organizados em linha horizontal com `TextButton`.
      - Entrada de URL: Botões `Colar link` e `Analisar URL` (fundo azul vibrante `@color/brand_accent` `#4338CA`) em linha horizontal com cantos arredondados de `24dp`.
    - **Barra de Status Adaptativa e Sem Flashes**: Controle dinâmico de ícones da barra de status via `WindowInsetsControllerCompat.setAppearanceLightStatusBars(!isDarkMode)` em harmonia com os temas dia/noite.
    - **Isolamento de Termos de APK**: Garantia de que resumos de URL nunca incluam `--- PACOTE APK ---` ou termos de permissões sensíveis/sobreposição/MODs.
    - **Auditoria de Segurança (Comando 3)**: Auditoria 100% concluída e APROVADA PARA COMMIT. Zero vazamentos de chaves/tokens, sanitização de texto ativa e compilação limpa (`BUILD FINISHED SUCCESSFULLY`).

---

## 🛠️ 2. Decisão Técnica sobre APIs de Inteligência

- **Manutenção da Base Atual Integrada**:
  - Mantida a estrutura de análise heurística local combinada a checagens remotas via Cloudflare Workers (`esseappousiteseguro-api.esseappousiteseguro.workers.dev`) integrando **Google Safe Browsing v4, abuse.ch URLhaus, OpenPhish e PhishTank**.
  - Mantido o timeout estrito de **3000 ms (3 segundos)** e o **fallback offline local imediato**.

---

## 🔒 3. Configurações de Build, Release e Segurança

- **Invariabilidade de Build/Release**: Configurações de compilação, `targetSdk = 36`, `compileSdk = 36`, chaves de assinatura, regras ProGuard/R8 (`proguard-rules.pro`) e geração de pacotes `.aab` mantidas **100% inalteradas**.
- **Isolamento de Segredos**: Arquivo `local.properties` e `google-services.json` mantidos estritamente privados e ignorados no `.gitignore`.
