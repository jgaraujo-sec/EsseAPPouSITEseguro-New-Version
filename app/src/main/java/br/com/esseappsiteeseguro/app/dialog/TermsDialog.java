package br.com.esseappsiteeseguro.app.dialog;

import android.content.Context;
import androidx.appcompat.app.AlertDialog;

/**
 * Diálogo discreto para exibição dos Termos de Serviço e Isenção de Responsabilidade.
 */
public class TermsDialog {

    public static void showTermsDialog(Context context) {
        if (context == null) return;

        String termsText = "TERMOS DE SERVIÇO E ISENÇÃO DE RESPONSABILIDADE\n\n" +
                "1. FINALIDADE EDUCACIONAL E PREVENTIVA\n" +
                "Este aplicativo (\"Esse APP ou SITE é seguro\") foi desenvolvido como uma ferramenta de análise técnica preliminar e preventiva contra fraudes, phishing e malwares em ambiente Android.\n\n" +
                "2. LIMITES DA ANÁLISE E AUTONOMIA TÉCNICA\n" +
                "As verificações realizam inspeções estatísticas de domínio, padrões conhecidos de engenharia social, verificação de assinaturas e permissões de pacotes APK. Os resultados (Alertas Verde, Amarelo e Vermelho) refletem uma estimativa baseada nas fontes oficiais e técnicas disponíveis no momento da consulta.\n\n" +
                "3. BLOQUEIO DE SEGURANÇA (> 250 MB)\n" +
                "Arquivos com tamanho superior a 250 MB (262.144.000 bytes) são bloqueados imediatamente antes de qualquer leitura de dados para preservar a integridade da memória do dispositivo e evitar falhas de sistema.\n\n" +
                "4. ISENÇÃO DE RESPONSABILIDADE\n" +
                "O aplicativo não substitui a prudência do usuário e orienta sempre a consulta direta aos canais oficiais das autoridades competentes (CERT.br, Anatel, Banco Central, Polícia Federal, Consumidor.gov.br).\n\n" +
                "Desenvolvido por Jeovane G. Araújo.";

        new AlertDialog.Builder(context)
                .setTitle("Termos de Serviço")
                .setMessage(termsText)
                .setPositiveButton("Compreendido", (dialog, which) -> dialog.dismiss())
                .setCancelable(true)
                .show();
    }
}
