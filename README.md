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

## 🚀 Evolução e Melhorias em Relação às Versões Anteriores

### 🌐 1. Integração com Servidor Dedicado e APIs Oficiais de Inteligência
- **Backend Intermediário Seguro (Cloudflare Workers)**: Atua como uma camada segura e de alto desempenho que intermedia as consultas online do aplicativo sem expor chaves públicas no cliente nem registrar dados de navegação do usuário.
- **APIs Oficiais e Confiáveis Integradas**:
  - **Google Safe Browsing v4 API**: Checagem oficial do Google contra phishing, engenharia social e distribuição de malwares.
  - **abuse.ch URLhaus API**: Base global de inteligência em tempo real para identificação de sites distribuidores de malwares e payloads maliciosos.
  - **PhishTank & OpenPhish Feeds**: Verificação complementar de feeds ativos contra golpes e fraudes online.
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

### 🌐 3. Análise Heurística Expandida de Sites, URLs e Links
- **Proteção contra Golpes Visuais e Homógrafos**:
  - Identificação de **Punycode** (`xn--`), uso de `@` na autoridade da URL, **Typosquatting** (calculado via Distância Levenshtein + substituição visual l33t), **Brand Stuffing** em subdomínios e falso `www`.
- **Análise de Ofuscação e Gatilhos de Download**:
  - Detecção de dupla codificação URL (`%25`), portas atípicas (não padrão 80/443), parâmetros de redirecionamento aberto (*Open Redirect*), tokens Base64 extensos e gatilhos de download direto de executáveis (`.apk`, `.exe`, `.msi`).
- **Rastreamento de Redirecionamentos HTTP/HTTPS**:
  - Acompanhamento controlado de cadeias de redirecionamento (saltos 301/302/307/308 via cabeçalho `Location`) até o limite de 5 saltos com timeout estrito de 3 segundos (3000 ms), identificando trocas de domínio, redirecionamentos para IP literal ou downgrade para HTTP inseguro.
- **Cautela Heurística Anti-Falso Positivo**:
  - Lista de permissões (*whitelist*) de termos benignos comuns (`BENIGN_WHITELIST`) e isenção de domínios oficiais (*.gov.br, caixa.gov.br, correios.com.br, etc.*), evitando alertas desproporcionais em buscas ou sites legítimos.

---

### 🎨 4. Interface Otimizada e Acessível (Público Leigo e Idosos)
- **Vereditos Claros e Acessíveis**:
  - Destaque no topo da tela com classificação tricolor (**🔴 ALERTA VERMELHO**, **🟡 ALERTA AMARELO**, **🟢 ALERTA VERDE**) acompanhados de orientações práticas do que o usuário deve fazer e nota de cautela preventiva (sem promessa de escudo infalível).
- **Painel de Especialistas Recolhido (`View.GONE`) e Preservado**:
  - Todo o detalhamento técnico profundo (Rede e DNS, Reputação e Fontes, Pacote APK) é formatado dinamicamente via `HtmlCompat.fromHtml()` e mantido **recolhido por padrão (`View.GONE`)**, preservando o estado de expansão/recolhimento selecionado pelo usuário durante respostas assíncronas do mesmo `requestId`.
- **Modal de Aviso Responsivo (`dialog_notice.xml`)**:
  - Estruturado em `LinearLayout` vertical com `ScrollView` flexível (`0dp` / `weight=1`) e botão **"Entendi" fixo na parte inferior**, garantindo leitura perfeita de comunicados do sistema em qualquer tamanho de tela.

---

### 📜 5. Alinhamento aos Termos de Serviço, Privacidade e Políticas da Loja
- **Termos de Serviço & Privacidade Sincronizados (4 de dezembro de 2026)**:
  - Esclarece formalmente o caráter **preventivo, informativo e heurístico** do aplicativo.
  - Divulga a possibilidade de **falsos positivos e falsos negativos** e informa que o aplicativo **não substitui antivírus completo, proteções nativas do sistema operacional, perícia técnica ou os canais oficiais**.
  - Confirma o processamento local de APKs até 250 MB, sem envio de binário, sem reputação online para APK nesta fase, e com o recurso "Compartilhar" enviando apenas o resumo legível em texto sem anexar arquivo APK.
  - Disponível na aplicação (`TermsDialog.java` & `WhatAppVerifiesDialog.java`), na página legal oficial (`docs/legal/index.html`) e no pacote estático do Worker (`static-worker-termos/`, `worker.js`, `worker/index.js`).

---

### 🧪 6. Suíte de Testes Unitários de Borda e Validação
- **84 Testes Unitários Aprovados (`84 passed, 0 failed`)**:
  - Cobertura completa de casos extremos: travamento de APKs > 250 MB, arquivos corrompidos, Zip Slip, magic bytes falsos, certificados debug, impostores de marcas brasileiras, combinações tóxicas, Punycode, typosquatting e preservação de `View.GONE`.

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
