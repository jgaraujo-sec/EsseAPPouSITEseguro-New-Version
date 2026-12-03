# Esse APP ou Site é seguro?

Aplicativo Android nativo (`br.com.esseappsiteeseguro.app`) desenvolvido em **Java / JVM 21** (compatível com `minSdk 24` e `targetSdk 36`) para análise técnica preventiva de URLs, domínios e arquivos instaladores APK.

O projeto opera integrado a um **servidor central dedicado hospedado no Cloudflare Workers** (`https://esseappousiteseguro-api.esseappousiteseguro.workers.dev`), integrando APIs oficiais e altamente confiáveis de inteligência contra ameaças **sem coleta de dados pessoais, sem registro de IP e sem retenção permanente de histórico**, garantindo total privacidade ao usuário e autonomia técnica no dispositivo.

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
  - Acompanhamento controlado de cadeias de redirecionamento (saltos 301/302/307/308 via cabeçalho `Location`) até o limite de 5 saltos com timeout estrito de 3 segundos, identificando trocas de domínio, redirecionamentos para IP literal ou downgrade para HTTP inseguro.
- **Cautela Heurística Anti-Falso Positivo**:
  - Lista de permissões (*whitelist*) de termos benignos comuns (`BENIGN_WHITELIST`) e isenção de domínios oficiais (*.gov.br, caixa.gov.br, correios.com.br, etc.*), evitando alertas desproporcionais em buscas ou sites legítimos.

---

### 🎨 4. Interface Otimizada e Experiência do Usuário (UI/UX)
- **Vereditos Claros para Leigos**:
  - Destaque imediato no topo da tela com classificação tricolor (**ALERTA VERDE**, **ALERTA AMARELO**, **ALERTA VERMELHO**) e resumo explicativo em linguagem simples.
- **Painel de Especialistas Recolhido (`View.GONE`)**:
  - Todo o detalhamento técnico profundo (Rede e DNS, Reputação e Fontes, Pacote APK) é formatado dinamicamente via `HtmlCompat.fromHtml()` e mantido **recolhido por padrão (`View.GONE`)**, evitando poluição visual.
- **Modal de Aviso Responsivo (`dialog_notice.xml`)**:
  - Estruturado em `LinearLayout` vertical com `ScrollView` flexível (`0dp` / `weight=1`) e botão **"Entendi" fixo na parte inferior**, garantindo leitura perfeita de comunicados do sistema em qualquer tamanho de tela.

---

### 📜 5. Alinhamento aos Termos de Serviço, Privacidade e Políticas da Loja
- **Termos de Serviço & Privacidade Transparentes (`TermsDialog.java` & `docs/legal/index.html`)**:
  - Esclarece formalmente o caráter **preventivo, informativo e heurístico** do aplicativo.
  - Divulga a possibilidade de **falsos positivos e falsos negativos** e informa que o aplicativo **não substitui antivírus completo, proteções nativas do sistema operacional, perícia técnica ou os canais oficiais**.
  - Confirma o processamento local de APKs até 250 MB e a ausência de cadastro, coleta de dados pessoais ou retenção de histórico.

---

### 🧪 6. Suíte de Testes Unitários de Borda e Validação
- **83 Testes Unitários Aprovados (`83 passed, 0 failed`)**:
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
- **Responsável Técnico**: Jeovane Guimarães Araujo
- **E-mail Oficial**: `esseappousiteseguro@gmail.com`
- **Página Legal (Cloudflare Pages)**: `docs/legal/index.html`
