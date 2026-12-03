package br.com.esseappsiteeseguro.app.dialog;

import android.content.Context;
import androidx.appcompat.app.AlertDialog;

/**
 * Diálogo informativo ("O que o app verifica") explicando a abrangência e os limites da verificação.
 */
public class WhatAppVerifiesDialog {

    public static final String DIALOG_TITLE = "O que o app verifica?";

    public static final String DIALOG_TEXT = "O QUE O APLICATIVO VERIFICA\n\n" +
            "1. SITES, LINKS E ENDEREÇOS WEB\n" +
            "• Identifica sinais de imitação (phishing/lookalike) de bancos, lojas ou órgãos públicos oficiais (como Gov.br, Receita Federal, Caixa, Banco do Brasil, Itaú, Bradesco, Santander, Nubank, Correios e Detran).\n" +
            "• Detecta truques no endereço como caracteres visuais enganosos (homógrafos/Punycode xn--), uso de '@' para mascarar o destino real, marca oficial em subdomínios externos (brand stuffing), falso 'www', excesso de subdomínios/hífens e typosquatting (erros propositais de digitação).\n" +
            "• Identifica encurtadores de link, portas não padrão, dupla codificação (%25), parâmetros de redirecionamento aberto (?redirect=) e gatilhos de download direto de arquivos executáveis (.apk, .exe).\n" +
            "• Analisa conexões web, atua na checagem de certificados SSL/TLS e rastreia cadeias de redirecionamento HTTP (saltos 301/302).\n" +
            "• Quando a verificação online está ativa, consulta bases públicas de inteligência de ameaças (como Google Safe Browsing, URLhaus, PhishTank e OpenPhish) via conexão segura com servidor central de checagem.\n\n" +
            "2. APLICATIVOS E ARQUIVOS INSTALADORES (APK)\n" +
            "• Análise 100% Offline e Local: A verificação de arquivos APK ocorre inteiramente dentro do seu próprio dispositivo Android, sem enviar o arquivo para a internet e sem instalar ou executar o aplicativo.\n" +
            "• Limite Estrito de Tamanho: Valida o limite de segurança de até 250 MB (262.144.000 bytes) antes de qualquer leitura, prevenindo estouro de memória e travamentos.\n" +
            "• Verificação de Assinatura e Certificado X.509: Extrai dados do certificado, identifica chaves de teste/depuração (Android Debug / AOSP Test Keys), chaves fracas (< 2048 bits), datas de validade expiradas/futuras/anômalas e esquemas de assinatura legados (v1 sem v2/v3).\n" +
            "• Integridade e Cargas Ocultas: Inspeciona a estrutura ZIP (detectando ataques Zip Slip, Zip Bomb e entradas duplicadas), busca por arquivos executáveis ou DEX ocultos embutidos e checa os primeiros bytes (magic bytes PK, DEX, ELF, #!) de arquivos mascarados sob extensões de mídia.\n" +
            "• Detecção de Impostores e Módulos Modificados (MODs): Alerta sobre aplicativos modificados não oficiais ou que fingem ser aplicativos de marcas/órgãos oficiais.\n" +
            "• Combinações Tóxicas de Permissões: Alerta sobre combinações de alto risco de permissões (como Acessibilidade + Internet, Leitura de Notificações/2FA + Internet, Sobreposição de Tela + Busca de Apps Bancários, SMS + Internet e Administrador do Dispositivo + Boot).\n\n" +
            "3. AVISO DE PREVENÇÃO, FALSOS POSITIVOS E LIMITES DA ANÁLISE\n" +
            "• Apoio Preventivo e Heurístico: Este aplicativo atua como uma ferramenta auxiliar e preventiva de análise estática e heurística.\n" +
            "• Falsos Positivos e Falsos Negativos: Por utilizar regras heurísticas e estatísticas, o aplicativo pode emitir alertas amarelados em sites ou arquivos legítimos (falsos positivos) ou não detectar ameaças totalmente inéditas / ataques de dia zero (falsos negativos).\n" +
            "• Limites de Garantia: O aplicativo não garante segurança absoluta, não substitui antivírus completo, proteções nativas do sistema operacional Android, análise pericial, avaliação humana ou a confirmação direta nos canais oficiais de atendimento das instituições.";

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
