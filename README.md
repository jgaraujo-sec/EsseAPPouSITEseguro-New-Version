# Esse APP ou SITE é seguro?

Aplicativo Android nativo (`br.com.esseappsiteeseguro.app`) desenvolvido em **Java / JVM 21** (compatível com `minSdk 24` e `targetSdk 37`) para análise técnica preventiva de URLs, domínios e arquivos instaladores APK.

O projeto opera **100% sem backend próprio e sem coleta de dados pessoais**, garantindo privacidade total ao usuário e autonomia técnica local no dispositivo.

---

## 🛡️ Arquitetura e Recursos Principais

### 1. Limite Estrito de 250 MB com Bloqueio Pré-Leitura
Para garantir a estabilidade do sistema Android e evitar falhas por estouro de memória (*Out Of Memory - OOM*) ou travamento da thread principal (*UI thread*):
- **`FileSizeUtil.java`**: Define a constante estrita `MAX_ALLOWED_FILE_SIZE_BYTES = 262_144_000L` (250 MB). Obtém o tamanho do arquivo consultando os metadados do `ContentResolver` (`OpenableColumns.SIZE`) ou `ParcelFileDescriptor` sem abrir fluxos de dados (*streams*) em memória.
- **`MainActivity.java`**: Intercepta a seleção de arquivos no callback `onApkSelected` e realiza a checagem imediata pré-leitura. Se o arquivo exceder 250 MB, a leitura é bloqueada antes de qualquer processamento, exibindo o card visual `cardSizeBlocked` e um diálogo explicativo.
- **`TermsDialog.java`**: Apresenta os Termos de Serviço informando a isenção de responsabilidade e a regra de bloqueio estrito para arquivos acima de 250 MB.
- **`activity_main.xml`**: Contém os componentes visuais dedicados (`MaterialCardView`, `TextView` e botões de ação) para notificação transparente ao usuário sem bloqueio de interface.

---

### 2. Análise Técnica de Sites e Domínios
A análise de URLs e domínios é realizada de forma híbrida (análise local e consultas online assíncronas):
- **`UrlAnalyzer.java`**:
  - **Normalização de Entrada**: Suporta digitação sem necessidade de incluir `http://` ou `https://`.
  - **Sinais Locais de Risco**: Identifica Punycode (`xn--` - proteção contra ataques de homografia / *IDN Spoofing*), IP direto como host, presenças de `@` na URL (ofuscação de destino) e excesso de subdomínios (simulação de marcas).
  - **Filtro Anti-Falso Positivo**: Emprega padrões de expressões regulares com limites de palavra (`\b`) e consulta uma lista de permissões (*whitelist*) de termos benignos legítimos (ex: `modal`, `modelo`, `contexto`, `sexta`, `fixo`).
  - **Categorização Estrita**:
    - `GOLPE / FRAUDE / MALWARE`
    - `CONTEÚDO ADULTO / PORNOGRÁFICO` (rotulagem restrita à natureza do conteúdo, sem confundir com fraudes financeiras)
    - `SITE NÃO ENCONTRADO / INACESSÍVEL`
  - **Teste de Conectividade em Segundo Plano**: Timeout limite de **3 segundos** fora da UI thread. Envia requisição `HEAD` e faz *fallback* para requisição `GET` leve utilizando o cabeçalho `Range: bytes=0-0`. Distingue claramente falha de resolução DNS (`UnknownHostException`) de falhas de rede ou bloqueios HTTP (403/405).

- **`OnlineSourcesChecker.java`**:
  - **Google Safe Browsing v4 API**: Executa requisições HTTP POST utilizando a chave configurada em `local.properties`. Envia dinamicamente os cabeçalhos `X-Android-Package` (nome do pacote) e `X-Android-Cert` (hash SHA-1 do certificado do aplicativo extraído via `PackageManager`).
  - **URLhaus API (Abuse.ch)**: Realiza consultas HTTP POST para o endpoint de hosts enviando o cabeçalho `Auth-Key`. Trata o retorno HTTP `401` de forma distinta (`KEY_REQUIRED`), diferenciando falhas de autenticação de erros genéricos de conexão (`NO_NETWORK`).
  - **PhishTank API (Online)**: Envia requisições POST com `format=json`. Classifica como ameaça confirmada (`CONSULTED_THREAT`) **apenas** quando os campos `in_database=true`, `verified=true` e `valid=true` forem todos verdadeiros. Trata os códigos `HTTP 429` (limite de requisições) e `HTTP 509` (limite de banda) como restrições temporárias de rede.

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

## 🔑 Segurança e Gestão de Chaves de API

O projeto adota boas práticas rígidas de segurança para credenciais e segredos:
- Nenhuma chave de API, token ou segredo é escrito ou exposto em código-fonte, repositórios ou logs.
- As credenciais de serviços externos são lidas a partir do arquivo **`local.properties`**:
  - `GOOGLE_SAFE_BROWSING_API_KEY`
  - `URLHAUS_AUTH_KEY`
- O arquivo `app/build.gradle.kts` injeta essas propriedades com *fallback* seguro para strings vazias em `BuildConfig.GOOGLE_SAFE_BROWSING_API_KEY` e `BuildConfig.URLHAUS_AUTH_KEY`.
- Quando uma chave não está presente em `local.properties`, o aplicativo sinaliza o status `KEY_REQUIRED` nas fontes online sem interromper o funcionamento das análises locais.

---

## 🛠️ Comandos de Compilação e Testes (Gradle)

Para executar os testes unitários da aplicação:
```bash
./gradlew :app:testDebugUnitTest
```

Para compilar o APK de depuração (*Debug APK*):
```bash
./gradlew :app:assembleDebug
```

---

## 📋 Resumo das Tecnologias
- **Linguagem**: Java (JVM 21)
- **Framework**: Android SDK (minSdk 24 / targetSdk 37)
- **UI Components**: Material Design 3 (MaterialCardView, TextInputLayout, MaterialButton)
- **Concorrência**: `ExecutorService` (single-thread) + `Handler` (main looper)
