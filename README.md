# Esse APP ou Site é seguro?

Aplicativo Android nativo (`br.com.esseappsiteeseguro.app`) desenvolvido em **Java / JVM 21** (compatível com `minSdk 24` e `targetSdk 36`) para análise técnica preventiva de URLs, domínios e arquivos instaladores APK.

O projeto opera com **backend intermediário hospedado no Cloudflare Workers** (`https://esseappousiteseguro-api.esseappousiteseguro.workers.dev`) **sem coleta de dados pessoais e sem retenção permanente de histórico**, garantindo privacidade total ao usuário e autonomia técnica local no dispositivo.

---

## 🚀 Novidades & Atualizações Recentes

### 📜 1. Termos de Serviço & Política de Privacidade Alinhados
- **Termos Atualizados (`TermsDialog.java` & `docs/legal/index.html`)**: Texto revisado de forma clara e objetiva, cobrindo:
  - Caráter exclusivamente **preventivo, informativo e heurístico** das análises de sites e APKs.
  - Alerta transparente sobre a possibilidade de **falsos positivos e falsos negativos**.
  - Isenção de garantia absoluta e declaração de que o app **não substitui um antivírus completo, proteções nativas do sistema operacional Android, análise pericial ou avaliação humana**.
  - Análise local de APK **100% no próprio aparelho** (até 250 MB / 262.144.000 bytes), **sem envio do arquivo para servidores externos e sem instalar ou executar o pacote**.
  - Recomendações de confirmação prévia em canais oficiais (CERT.br, Anatel, Banco Central, Consumidor.gov.br e Polícia Federal).

### 🔍 2. Diálogo Informativo "O que o app verifica"
- **`WhatAppVerifiesDialog.java`**: Apresenta em linguagem simples e estruturada todos os itens verificados (phishing/lookalike, Punycode `xn--`, `@` em URLs, brand stuffing, encurtadores, SSL/TLS, redirecionamentos HTTP, assinaturas X.509, integridade ZIP, magic bytes, impostores e combinações tóxicas de permissões).

### 📢 3. Modal Otimizado de Avisos (`dialog_notice.xml`)
- **Aviso do Sistema do Backend (`NoticeInfo`)**:
  - Layout com `ScrollView` expansível (`layout_height="0dp"` / `layout_weight="1"`) que permite ler mensagens de qualquer extensão mantendo o botão de fechar **"Entendi" fixo na parte inferior**.
  - Tratamento e normalização automática de quebras de linha (`\n`) recebidas do servidor.
  - Persistência e controle de descarte via `SharedPreferences` (`app_prefs`).

### 🛠️ 4. Painel de Especialistas Recolhido (`View.GONE`)
- Os 3 grupos de evidências técnicas (**Rede e DNS**, **Reputação e Fontes**, **Pacote APK**) são renderizados dinamicamente via `HtmlCompat.fromHtml()` e mantidos **recolhidos por padrão (`View.GONE`)**, garantindo uma interface limpa e focada no resumo simples para o usuário leigo.

### 🧪 5. Suíte Expandida de Testes Unitários e de Borda
- **83 Testes Unitários Aprovados (`83 passed, 0 failed`)**:
  - Testes de limite estrito de 250 MB (`FileSizeUtilTest`).
  - Testes de integridade ZIP, Zip Slip, entradas duplicadas e magic bytes embutidos.
  - Testes de detecção de certificados de depuração (`Android Debug`) e combate a MODs/clones.
  - Testes de impostores de marcas oficiais brasileiras (Gov.br, Caixa, Nubank, Banco do Brasil, Itaú, Bradesco, Santander, Correios, Detran, Meu INSS).
  - Testes de combinações tóxicas de permissões (Acessibilidade + Rede, Sobreposição + Busca de Apps, SMS + Rede).
  - Testes de Typosquatting, Punycode, `@` na autoridade e open redirects.
  - Testes de salvaguarda anti-falso positivo para termos benignos e domínios oficiais.

---

## 🛡️ Arquitetura e Recursos Principais

### 1. Limite Estrito de 250 MB com Bloqueio Pré-Leitura
Para garantir a estabilidade do sistema Android e evitar falhas por estouro de memória (*Out Of Memory - OOM*) ou travamento da thread principal (*UI thread*):
- **`FileSizeUtil.java`**: Define a constante estrita `MAX_ALLOWED_FILE_SIZE_BYTES = 262_144_000L` (250 MB). Obtém o tamanho do arquivo consultando os metadados do `ContentResolver` (`OpenableColumns.SIZE`) ou `ParcelFileDescriptor` sem abrir fluxos de dados (*streams*) em memória.
- **`MainActivity.java`**: Intercepta a seleção de arquivos no callback `onApkSelected` e realiza a checagem imediata pré-leitura. Se o arquivo exceder 250 MB, a leitura é bloqueada antes de qualquer processamento, exibindo o card visual `cardSizeBlocked` e um diálogo explicativo.
- **`TermsDialog.java`**: Apresenta os Termos de Serviço e Política de Privacidade informando a isenção de responsabilidade, a política de privacidade e a regra de bloqueio estrito para arquivos acima de 250 MB.
- **`activity_main.xml`**: Contém os componentes visuais dedicados (`MaterialCardView`, `TextView` e botões de ação) para notificação transparente ao usuário sem bloqueio de interface.

---

### 2. Análise Técnica de Sites e Domínios
A análise de URLs e domínios é realizada de forma híbrida (análise local e consultas online assíncronas via backend intermediário):
- **`UrlAnalyzer.java`**:
  - **Normalização de Entrada**: Suporta digitação sem necessidade de incluir `http://` ou `https://`.
  - **Sinais Locais de Risco**: Identifica Punycode (`xn--` - proteção contra ataques de homografia / *IDN Spoofing*), IP direto como host, presença de `@` na URL (ofuscação de destino) e excesso de subdomínios (simulação de marcas).
  - **Filtro Anti-Falso Positivo**: Emprega padrões de expressões regulares com limites de palavra (`\b`) e consulta uma lista de permissões (*whitelist*) de termos benignos legítimos (ex: `modal`, `modelo`, `contexto`, `sexta`, `fixo`).
  - **Categorização Estrita**:
    - `GOLPE / FRAUDE / MALWARE`
    - `CONTEÚDO ADULTO / PORNOGRÁFICO` (rotulagem restrita à natureza do conteúdo, sem confundir com fraudes financeiras)
    - `SITE NÃO ENCONTRADO / INACESSÍVEL`
  - **Teste de Conectividade em Segundo Plano**: Timeout limite de **3 segundos** fora da UI thread. Envia requisição `HEAD` e faz *fallback* para requisição `GET` leve utilizando o cabeçalho `Range: bytes=0-0`. Distingue claramente falha de resolução DNS (`UnknownHostException`) de falhas de rede ou bloqueios HTTP (403/405).

- **`OnlineSourcesChecker.java`**:
  - **Servidor Central de Checagem (Backend Cloudflare Workers)**: Envia a URL via HTTPS para `https://esseappousiteseguro-api.esseappousiteseguro.workers.dev`, que consulta Google Safe Browsing v4 e abuse.ch URLhaus em tempo real sem retenção de histórico.
  - **Google Safe Browsing v4 API**: Executa requisições HTTP POST utilizando a chave configurada em `local.properties`. Envia dinamicamente os cabeçalhos `X-Android-Package` (nome do pacote) e `X-Android-Cert` (hash SHA-1 do certificado do aplicativo extraído via `PackageManager`).
  - **URLhaus API (Abuse.ch)**: Realiza consultas HTTP POST para o endpoint de hosts enviando o cabeçalho `Auth-Key`. Trata o retorno HTTP `401` de forma distinta (`KEY_REQUIRED`), diferenciando falhas de autenticação de erros genéricos de conexão (`NO_NETWORK`).

---

### 3. Análise Técnica de Arquivos APK
Inspeciona pacotes Android selecionados pelo usuário:
- **`ApkAnalyzer.java`**:
  - **Leitura Estrutural**: Valida a integridade do pacote através de `PackageManager.getPackageArchiveInfo()`.
  - **Hash SHA-256**: Calcula o hash SHA-256 do arquivo em segundo plano via *streaming* em buffer incremental de 8 KB, sem carregar o arquivo completo na memória RAM.
  - **Inspeção de Assinaturas e Certificados**: Identifica se o APK foi assinado com certificado oficial de depuração (`Android Debug Certificate`) ou se possui assinatura ausente/inválida.
  - **Identificação de MODs e Clones Adulterados**: Mapeia pacotes de aplicativos populares (Instagram, WhatsApp, Nubank, Banco do Brasil, Itaú, Spotify, etc.). **Proíbe expressamente a emissão de ALERTA VERDE** para aplicativos modificados (MODs), clones ou APKs com chaves de depuração.
  - **Análise de Permissões Sensíveis**: Monitora solicitações de acessibilidade (`BIND_ACCESSIBILITY_SERVICE`), sobreposição de tela (`SYSTEM_ALERT_WINDOW`) e leitura/envio de SMS, identificando padrões de Trojans bancários.
  - **Redução de Falsos Positivos**: Aplica regex `\b` e *whitelist* benigna para evitar diagnósticos incorretos em nomes de pacotes.

---

## 🔑 Segurança e Proteção de Dados Sensíveis

O repositório adota boas práticas rígidas de segurança para credenciais e segredos:
- **Nenhuma chave de API, token ou segredo é exposto em código-fonte ou no repositório**.
- As credenciais de serviços externos são mantidas estritamente no arquivo privado **`local.properties`** (incluído no `.gitignore`):
  - `GOOGLE_SAFE_BROWSING_API_KEY`
  - `URLHAUS_AUTH_KEY`
- O arquivo `app/build.gradle.kts` injeta essas propriedades em tempo de compilação com *fallback* seguro para strings vazias em `BuildConfig.GOOGLE_SAFE_BROWSING_API_KEY` e `BuildConfig.URLHAUS_AUTH_KEY`.

---

## 🛠️ Comandos de Compilação e Testes (Gradle)

Para executar a suíte completa de testes unitários da aplicação:
```bash
./gradlew :app:testDebugUnitTest
```

Para compilar o APK de depuração (*Debug APK*):
```bash
./gradlew :app:assembleDebug
```

---

## 📩 Contato Oficial & Suporte
- **Responsável Técnico**: Jeovane Guimarães Araujo
- **E-mail Oficial**: `esseappousiteseguro@gmail.com`
- **Página Legal (Cloudflare Pages)**: `docs/legal/index.html`
