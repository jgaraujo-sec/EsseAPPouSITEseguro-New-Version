package br.com.esseappsiteeseguro.app.dialog;

import android.content.Context;
import androidx.appcompat.app.AlertDialog;

/**
 * Diálogo informativo ("O que o app verifica") explicando a abrangência e os limites da verificação.
 * Atualizado em 19 de dezembro de 2026.
 */
public class WhatAppVerifiesDialog {

    public static final String DIALOG_TITLE = "O que o app verifica?";

    public static final String DIALOG_TEXT = "O QUE O APLICATIVO VERIFICA\n" +
            "Última atualização: 19 de dezembro de 2026\n\n" +
            "1. SITES, LINKS E ENDEREÇOS WEB\n" +
            "• Identifica sinais de imitação (phishing/lookalike) de bancos, lojas ou órgãos públicos oficiais (como Gov.br, Receita Federal, Caixa, Banco do Brasil, Itaú, Bradesco, Santander, Nubank, Correios e Detran).\n" +
            "• Destaque à Veracidade do Domínio Principal: Destaca o domínio principal e a presença de subdomínios, reduzindo falsos positivos em TLDs (.com.br, .gov.br, .org.br, .io, .app) e portas legítimas de aplicação com HTTPS ativo e bases íntegras.\n" +
            "• Limpeza, Contagem e Validação de IPv4: Realiza a limpeza e contagem de URLs submetidas e valida estritamente octetos de endereços IP literais IPv4 (0 a 255 por octeto) para identificação de servidores numéricos públicos e atípicos.\n" +
            "• Detecta truques no endereço como caracteres visuais enganosos (homógrafos/Punycode xn--), uso de '@' para mascarar o destino real, marca oficial em subdomínios externos (brand stuffing), falso 'www', excesso de subdomínios/hífens e typosquatting (erros propositais de digitação).\n" +
            "• Identifica encurtadores de link, portas não padrão, dupla codificação (%25), parâmetros de redirecionamento aberto (?redirect=) e gatilhos de download direto de arquivos executáveis (.apk, .exe).\n" +
            "• Analisa conexões web, atua na checagem de certificados SSL/TLS e rastreia cadeias de redirecionamento HTTP (saltos 301/302).\n" +
            "• Consulta remota via servidor com timeout de 3000 ms e fallback local/offline: Quando a verificação online está ativa, consulta bases públicas de inteligência de ameaças (como Google Safe Browsing, URLhaus, PhishTank e OpenPhish) via conexão segura com servidor central de checagem, executando fallback local em caso de instabilidade de rede.\n\n" +
            "2. APLICATIVOS E ARQUIVOS INSTALADORES (APK)\n" +
            "• Análise 100% Offline e Local: A verificação de arquivos APK ocorre inteiramente dentro do seu próprio dispositivo Android, sem enviar o arquivo para a internet e sem instalar ou executar o aplicativo.\n" +
            "• Diferenciação entre Formatos ZIP e APK: Distingue arquivos compactados comuns (.zip) de pacotes instaladores de aplicativos Android (.apk), inspecionando integridade ZIP (Zip Slip, Zip Bomb) e executáveis embutidos.\n" +
            "• Limite Estrito de Tamanho: Valida o limite de segurança de até 250 MB (262.144.000 bytes) antes de qualquer leitura, prevenindo estouro de memória, travamentos e dreno de bateria.\n" +
            "• Observação à Parte e Sincronizada de Poluição de Anúncios: A análise de redes de anúncios e SDKs publicitários é exibida de forma estritamente observacional e sincronizada, sem exibir número bruto na tela principal, sem atribuir selo verde indevido e sem confundir com malware ou golpe confirmado.\n" +
            "• Redução de Falsos Positivos em Recursos Internos: Classifica adequadamente recursos internos e shaders gráficos (*.sh em pastas de efeitos visuais ou assets comuns) sem tratá-los incorretamente como scripts maliciosos de sistema.\n" +
            "• Verificação de Assinatura e Certificado X.509: Extrai dados do certificado, identifica chaves de teste/depuração (Android Debug / AOSP Test Keys), chaves fracas (< 2048 bits), datas de validade expiradas/futuras/anômalas e esquemas de assinatura legados (v1 sem v2/v3).\n" +
            "• Integridade e Cargas Ocultas: Inspeciona a estrutura ZIP (detectando ataques Zip Slip, Zip Bomb e entradas duplicadas), busca por arquivos executáveis ou DEX ocultos embutidos e checa os primeiros bytes (magic bytes PK, DEX, ELF, #!) de arquivos mascarados sob extensões de mídia.\n" +
            "• Detecção de Impostores e Módulos Modificados (MODs): Alerta sobre aplicativos modificados não oficiais ou que fingem ser aplicativos de marcas/órgãos oficiais.\n" +
            "• Combinações Tóxicas e Impacto Prático de Permissões: Explica em linguagem simples o impacto prático de permissões sensíveis (Acessibilidade, Sobreposição de Tela, Leitura de SMS e Instalação de Pacotes) e alerta sobre combinações de alto risco com acesso à internet.\n\n" +
            "3. AVISO DE PREVENÇÃO, FALSOS POSITIVOS E LIMITES DA ANÁLISE\n" +
            "• Apoio Preventivo e Heurístico: Este aplicativo atua como uma ferramenta auxiliar e preventiva de análise estática e heurística com caráter puramente informativo e educativo, sem substituir canais oficiais de atendimento, autoridades públicas ou orientação especializada.\n" +
            "• Boletim Informativo de Segurança e Mídias de Terceiros: Exibe recomendações práticas sobre golpes na tela inicial. Pode exibir miniaturas, títulos, identificadores e links para conteúdos e vídeos de plataformas externas (como YouTube), cujos termos, disponibilidade e privacidade pertencem aos seus respectivos serviços.\n" +
            "• Notificações em Tempo Real na Barra do Android: As notificações de boletins ocorrem em tempo real (inclusive com app fechado) via FCM, reforçadas em segundo plano via WorkManager. Utilizam hash SHA-256 do conteúdo com reset de estado ao atualizar, apresentando formatação limpa sem spam. Não há monitoramento contínuo em segundo plano da navegação do usuário.\n" +
            "• Zero Coleta de Dados Sensíveis e Proteção de Bateria: O aplicativo opera sem mineração de dados pessoais e com arquitetura otimizada contra dreno de bateria.\n" +
            "• Falsos Positivos e Falsos Negativos: Por utilizar regras heurísticas e estatísticas, o aplicativo pode emitir alertas amarelados em sites ou arquivos legítimos (falsos positivos) ou não detectar ameaças totalmente inéditas / ataques de dia zero (falsos negativos).\n" +
            "• Limites de Garantia & Responsabilidade: O aplicativo não coleta nem envia arquivos APK, histórico de consultas ou dados do usuário. O aplicativo não garante segurança absoluta, não substitui antivírus completo, proteções nativas do sistema operacional Android, análise pericial, avaliação humana ou a confirmação direta nos canais oficiais de atendimento das instituições (como CERT.br, Anatel, Banco Central, Consumidor.gov.br e Polícia Federal).";

    public static void showDialog(Context context) {
        if (context == null) return;

        new AlertDialog.Builder(context)
                .setTitle(DIALOG_TITLE)
                .setMessage(DIALOG_TEXT)
                .setPositiveButton("Compreendido", (dialog, which) -> dialog.dismiss())
                .setCancelable(true)
                .show();
    }
}
