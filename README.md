# Esse APP ou Site é seguro?

Aplicativo Android nativo (`br.com.esseappsiteeseguro.app`) desenvolvido em **Java / JVM 21** (compatível com `minSdk 24` e `targetSdk 36`) para análise técnica preventiva de URLs, domínios e arquivos instaladores APK.

O projeto opera integrado a um **servidor central dedicado hospedado no Cloudflare Workers** (`https://esseappousiteseguro-api.esseappousiteseguro.workers.dev`), integrando APIs oficiais e altamente confiáveis de inteligência contra ameaças **sem coleta de dados pessoais, sem registro de IP e sem retenção permanente de histórico**, garantindo total privacidade ao usuário e autonomia técnica no dispositivo.

---

## ⚖️ Conformidade Legal, Privacidade & Políticas de Plataforma (Google Play Store)

O aplicativo foi projetado segundo os princípios de **Privacy by Design** (Privacidade desde a Concepção) e **Minimização de Dados**, em conformidade rígida com as diretrizes legais e políticas globais de lojas de aplicativos (atualizado em **4 de dezembro de 2026**):

### 📜 1. Cumprimento Rígido das Políticas da Google Play Store
- **Política de Dados do Usuário da Google Play**: O aplicativo cumpre integralmente todas as exigências sobre transparência, limitação de uso e não coleta de dados não declarados.
- **Política de Software Malicioso e Transparência**: O aplicativo atua exclusivamente de forma técnica, estática, preventiva e informativa. Não instala pacotes, não executa softwares de terceiros, não modifica arquivos do sistema e não realiza qualquer tipo de interferência indevida.
- **Transparência nas Permissões**: O aplicativo solicita o mínimo absoluto de permissões necessárias para o seu funcionamento (`INTERNET` para consulta opcional a bases de ameaças e `POST_NOTIFICATIONS` no Android 13+ para avisos do sistema). **Não solicita permissões sensíveis** como Câmera, Microfone, Localização GPS, Contatos, SMS ou Acessibilidade.

### 🔒 2. Ausência Total e Impossibilidade de Coleta de Dados Pessoais (LGPD & GDPR)
- **Conformidade com a LGPD (Lei nº 13.709/2018) e GDPR**: O aplicativo atende aos requisitos de privacidade e proteção de dados das legislações brasileira e internacional.
- **Zero Coleta de Dados Pessoais**: **Não há nenhuma coleta, armazenamento, processamento ou transmissão de dados pessoais de identificação** (nome, e-mail, telefone, CPF, endereço, senhas ou dados bancários).
- **Zero Coleta de Identificadores do Dispositivo**: Não coleta e não lê identificadores como endereço MAC, IMEI, ID de publicidade (*GAID*), número de série ou localização por GPS.
- **Zero Histórico de Navegação ou Rastreamento**: Não monitora a navegação do usuário e não registra histórico permanente das URLs consultadas ou logs associados ao IP do usuário.
- **Verificabilidade Aberta no Código-Fonte**: A ausência total de mecanismos de coleta pode ser **auditada e confirmada diretamente no código-fonte disponibilizado do projeto**, onde é possível verificar que não existem bibliotecas de rastreamento (*trackers*), redes de anúncios (*ad networks*), bibliotecas de telemetria ou chamadas para servidores de coleta de dados.

---

## 🚀 Evolução, Recursos e Decisões Técnicas de Arquitetura

### 🌐 1. Integração com Servidor Dedicado e APIs Oficiais de Inteligência
- **Backend Intermediário Seguro (Cloudflare Workers)**: Atua como uma camada segura e de alto desempenho que intermedia as consultas online do aplicativo sem expor chaves públicas no cliente nem registrar dados de navegação do usuário.
- **Decisão Técnica de APIs Mantidas**: Integração consolidada com **Google Safe Browsing v4 API**, **abuse.ch URLhaus API**, **PhishTank** e **OpenPhish**. Mantido o timeout estrito de **3000 ms (3 segundos)** com **fallback local/offline imediato**, sem adicionar APIs externas de nicho nesta fase.
- **Melhorias de Resiliência e Trata de Estados**:
  - Distinção clara entre status de conexão (`CONSULTED_SAFE`, `CONSULTED_THREAT`, `SERVER_NOT_CONFIGURED`, `NO_NETWORK`, `KEY_REQUIRED`, `NOT_APPLICABLE`).
  - Tratamento de avisos remotos do sistema via objeto `notice` (`NoticeInfo`), permitindo ao servidor transmitir comunicados importantes ao usuário com opção de descarte salvo localmente (`SharedPreferences`).

---

### 🛡️ 2. Análise Local e Offline de APKs 100% no Aparelho (Até 250 MB)
- **Bloqueio Estrito Pré-Leitura (> 250 MB / 262.144.000 bytes)**: Previne estouro de memória (*Out Of Memory - OOM*) e travamentos da interface verificando os metadados do arquivo antes de abrir qualquer fluxo de dados.
- **Privacidade Absoluta em APKs**: A análise de arquivos instaladores é realizada **100% localmente no dispositivo Android do usuário**. O arquivo APK nunca é enviado, transmitido ou copiado para servidores externos.
- **Inspeção de Estrutura ZIP & Proteção contra Anomalias**:
  - Identificação de ataques **Zip Slip** (`../`), entradas duplicadas, caracteres de controle e taxas de compressão anômalas (*Zip Bomb*).
  - Inspeção de **Magic Bytes** (`PK\x03\x04`, `dex\n`, `\x7fELF`, `#!`) embutidos sob extensões falsas de mídia (`.png`, `.jpg`, `.mp3`, `.dat`).
  - Mapeamento de bibliotecas nativas (`.so`), verificação de cabeçalho executável `\x7fELF` e identificação de **Packers/Protetores** (Jiagu, Qihoo 360, DexHelper, SecNeo, Ijiami, Legu, Bangcle, Baidu, AliPay).
- **Assinaturas Digitais & Certificados X.509**:
  - Verificação de esquemas de assinatura v1 (JAR signing) e v2/v3/v4 modernos (vulnerabilidade Janus).
  - Identificação de certificados de depuração (`Android Debug Certificate`, `AOSP Test Keys`), chaves fracas (< 2048 bits), validades expiradas/futuras e identidades genéricas.
  - **Bloqueio de Alerta Verde para MODs**: Proíbe expressamente a classificação "Seguro" para aplicativos modificados, clones ou assinados com chave debug.
- **Detector de Impostores de Marcas Brasileiras**:
  - Identifica tentativas de clonagem de instituições oficiais (**Gov.br, Receita Federal, Caixa Tem, Banco do Brasil, Nubank, Itaú, Bradesco, Santander, Mercado Pago, WhatsApp, Meu INSS, Correios, Detran**).
- **Mapeamento de 11 Combinações Tóxicas de Permissões**:
  - Monitora cruzamentos de alto risco (Acessibilidade + Rede, Notification Listener + Rede/2FA, Query All Packages + Sobreposição, SMS + Rede, Telefonia + Rede, Request Install Packages + Rede, Device Admin + Boot, Isenção de Bateria + Boot + FGS, Sensores de Áudio/Câmera/GPS + FGS + Rede, Contatos + Mídia + Rede e Manage External Storage + Rede/Instalação).

---

### 🎨 3. Interface Otimizada e Acessível (Público Leigo e Idosos)
- **Vereditos Claros e Acessíveis**:
  - Destaque no topo da tela com classificação tricolor (**🔴 ALERTA VERMELHO**, **🟡 ALERTA AMARELO**, **🟢 ALERTA VERDE**) acompanhados de orientações práticas do que o usuário deve fazer e nota de cautela preventiva (sem promessa de escudo infalível).
- **Painel de Especialistas Recolhido (`View.GONE`) e Preservado**:
  - Todo o detalhamento técnico profundo (Rede e DNS, Reputação e Fontes, Pacote APK) é formatado dinamicamente via `HtmlCompat.fromHtml()` e mantido **recolhido por padrão (`View.GONE`)**, preservando o estado de expansão/recolhimento selecionado pelo usuário durante respostas assíncronas do mesmo `requestId`.
- **Modal de Aviso Responsivo (`dialog_notice.xml`)**:
  - Estruturado em `LinearLayout` vertical com `ScrollView` flexível (`0dp` / `weight=1`) e botão **"Entendi" fixo na parte inferior**, garantindo leitura perfeita de comunicados do sistema em qualquer tamanho de tela.
- **Botão "Compartilhar resultado" & Orientação Curta**:
  - Disponibiliza botão bonito e organizado com ícone genérico discreto `ic_share` ao lado do rótulo *"Compartilhar resultado"*, com cantos arredondados (`10dp`) e espaçamento equilibrado.
  - Acompanhado de uma linha curta e discreta de orientação: *"Envie o resumo por WhatsApp ou outro app para pedir ajuda."*
  - Visibilidade sincronizada com o cartão de resultados (`View.GONE` quando não há resultado exibido).
  - Transmite estritamente texto simples legível (`text/plain`) via chooser nativo (`Intent.ACTION_SEND`), sem anexar arquivo APK nem usar `FileProvider`, reutilizando o mesmo resumo formatado de *"Copiar diagnóstico"* com proteção contra duplos cliques rápidos.
- **Deduplicação de Evidências no Relatório de Inspeção de APK**:
  - Elimina repetições acidentais de texto (como o hash SHA-256 e duplicidades de evidências entre a seção *"Rede e DNS"* e *"Pacote APK"*), garantindo relatórios visualmente limpos tanto na tela quanto na cópia e no compartilhamento.

---

### 📰 4. Boletim Informativo & Notificações na Barra do Android (Blocos 1, 2 e 3 Concluídos)
- **Boletim Informativo de Segurança (Bloco 1 & Bloco 3)**:
  - Exibição de orientações acessíveis na tela inicial em linguagem simples sobre golpes em alta (Pix, ligações falsas de banco, links suspeitos).
  - Card expansível e recolhível com botões de controle (`"Abrir ▾"` / `"Fechar ✕"` e `"Ler detalhes completos ▾"` / `"Ocultar detalhes ▲"`) sem bloquear a utilização das ferramentas do app.
  - Validação estrita de recursos externos via `ThreatBulletinSecurityValidator`: obrigatoriedade do protocolo seguro `https://` com host de domínio explícito para links, imagens, miniaturas e vídeos em plataformas autorizadas (YouTube).
  - Persistência e sincronização SQLite local via `BulletinDatabaseHelper` com suporte a agendamento e vigência por data/hora (`startsAt`).
- **Gerenciador de Notificações Android (Bloco 2 & Bloco 3)**:
  - `BulletinNotificationManager` integrado com suporte a canais no Android 8+ (API 26+) e verificação da permissão `POST_NOTIFICATIONS` no Android 13+ (API 33+).
  - Controle estrito contra duplicações por ID persistido localmente em `SharedPreferences`.
  - Flexibilidade de chamadas curtas padrão (*"Confira o boletim informativo da semana"*) ou customizadas.
  - Redirecionamento direto e seguro via `PendingIntent` para o boletim na `MainActivity`.

---

### 📜 5. Alinhamento aos Termos de Serviço, Privacidade e Arquivos Estáticos do Worker
- **Termos de Serviço & Privacidade Sincronizados (15 de dezembro de 2026)**:
  - Esclarece formalmente o caráter **informativo, educativo, preventivo e heurístico** do aplicativo, sem substituir canais oficiais, autoridades (CERT.br, Anatel, Banco Central, Consumidor.gov.br, Polícia Federal) ou orientação jurídica/técnica especializada.
  - Alinha o uso de mídias e links de terceiros (como o **YouTube**), cujas políticas, termos e disponibilidade pertencem aos respectivos serviços externos.
  - Descreve o funcionamento de notificações de boletins em tempo real via FCM (mesmo com o aplicativo fechado) com reforço em segundo plano via WorkManager, controle por hash SHA-256 e reset de dispensado, esclarecendo a ausência de rastreamento de navegação em segundo plano.
  - Reafirma cláusulas claras de **isenção de garantias absolutas e limitação de responsabilidade** por uso indevido pelo usuário ou por conteúdos/sites de terceiros.
  - Pacote de arquivos estáticos atualizado na pasta `static-worker-termos/` (`index.html`, `termos.html`, `privacidade.html`, `o-que-o-app-verifica.html`, `styles.css`, `app.js`) e no repositório (`docs/legal/index.html`) com a data de vigência atualizada para **15 de dezembro de 2026** nos Termos de Serviço.

---

### 🧪 6. Suíte de Testes Unitários de Borda e Validação
- **111 Testes Unitários Aprovados (`111 passed, 0 failed, 0 skipped`)**:
  - Cobertura completa: agendamento por data/hora (`startsAt`), validação estrita de URLs `https://` e mídias de vídeo, sanitização unificada `sanitizePlaintext()`, serialização JSON do modelo `ThreatBulletin`, controle de estados de UI do card (abrir/recolher/dispensar), flexibilidade e deduplicação de notificações por ID, contrato de redirecionamento `PendingIntent`, travamento de APKs > 250 MB, arquivos corrompidos, Zip Slip, magic bytes falsos, certificados debug, impostores de marcas brasileiras, combinações tóxicas, Punycode, typosquatting, mitigação de falsos positivos em shaders `*.sh`, botões de detalhes e limpeza, diálogos internos (`TermsDialog`, `WhatAppVerifiesDialog`) e modal de avisos.

---

## 🔒 Auditoria de Segurança, Privacidade e Gestão de Segredos

O projeto adota rígidos padrões de arquitetura de segurança e minimização de dados:
- **Zero Exposição de Chaves ou Credenciais no Repositório**:
  - As chaves de API externas (`GOOGLE_SAFE_BROWSING_API_KEY`, `URLHAUS_AUTH_KEY`) são mantidas no arquivo local privado **`local.properties`**, que permanece permanentemente ignorado no `.gitignore`.
  - O arquivo `app/build.gradle.kts` realiza a injeção em tempo de compilação via `BuildConfig` com fallback para strings vazias em builds de release sem segredos gravados.
- **Privacidade do Usuário por Design (*Privacy by Design*)**:
  - O aplicativo não solicita permissões de localização GPS, contatos, câmera ou telefone.
  - Não armazena nem envia identificadores únicos do dispositivo (IMEI, GAID, MAC).
  - O servidor central no Cloudflare Workers opera em memória volátil durante o atendimento da requisição, **sem banco de dados e sem salvar logs de IP**.

---

## 📌 Pendências Ativas (Validações Práticas Finais)

1. **Testes em Aparelhos Físicos**:
   - Validação de URIs `content://` via Storage Access Framework em diferentes navegadores/gerenciadores de arquivos.
   - Validação visual da resposta de fallback em redes com alta latência/offline.
   - Validação do consumo de RAM em APKs pesados (~200 MB a 249 MB) em dispositivos com 2 GB / 3 GB de RAM.
2. **Upload dos Arquivos Estáticos do Worker**:
   - Envio dos arquivos da pasta `static-worker-termos/` no painel do Cloudflare Workers para o serviço `esseappsiteeseguro-termos`.

---

## 🛠️ Comandos de Compilação e Testes (Gradle)

Para executar a suíte completa de testes unitários:
```bash
./gradlew :app:testDebugUnitTest
```

Para compilar o APK de depuração (*Debug APK*):
```bash
./gradlew :app:assembleDebug
```

---

## 📩 Contato Oficial & Suporte
- **Responsável Técnico**: Jeovane Guimarães Araujo (JG Araújo)
- **E-mail Oficial**: `esseappousiteseguro@gmail.com`
- **Página Legal (Cloudflare Pages / GitHub Pages)**: `docs/legal/index.html`
