package br.com.esseappsiteeseguro.app.dialog;

import android.content.Context;
import androidx.appcompat.app.AlertDialog;

/**
 * Diálogo para exibição dos Termos de Serviço e Política de Privacidade do aplicativo.
 */
public class TermsDialog {

    public static final String DIALOG_TITLE = "Termos de Serviço & Privacidade";

    public static final String TERMS_TEXT = "TERMOS DE SERVIÇO E POLÍTICA DE PRIVACIDADE\n\n" +
            "1. NATUREZA PREVENTIVA, INFORMATIVA E HEURÍSTICA\n" +
            "Este aplicativo (\"Esse APP ou Site é seguro?\") foi desenvolvido com caráter exclusivamente preventivo, informativo e heurístico para auxiliar na identificação de potenciais riscos de engenharia social, fraudes e ameaças no sistema Android.\n" +
            "• Possibilidade de Falsos Positivos e Falsos Negativos: Por utilizar algoritmos heurísticos e estatísticos, o aplicativo pode emitir alertas amarelados em itens legítimos (falsos positivos) ou deixar de identificar ameaças inéditas ou ataques de dia zero / zero-day (falsos negativos).\n" +
            "• Ausência de Garantia Absoluta: Nenhuma análise garante 100% de segurança ou infalibilidade. O aplicativo não garante segurança absoluta e não substitui um antivírus completo, as proteções nativas do sistema operacional Android, análise pericial especializada ou avaliação humana.\n\n" +
            "2. ANÁLISE LOCAL E OFFLINE DE ARQUIVOS APK (ATÉ 250 MB)\n" +
            "• Processamento 100% Local no Aparelho: A análise de arquivos instaladores (APK) é realizada inteiramente de forma local e offline no próprio dispositivo Android do usuário.\n" +
            "• Sem Envio para Servidores Externos: O arquivo APK permanece estritamente no dispositivo do usuário e não é enviado, transmitido ou copiado para servidores externos ou terceiros.\n" +
            "• Sem Instalação ou Execução: O aplicativo não instala, não executa e não roda o pacote analisado pelo aplicativo.\n" +
            "• Limite Estrito de Tamanho (> 250 MB): Arquivos APK com tamanho superior a 250 MB (262.144.000 bytes) são bloqueados imediatamente antes de qualquer leitura de dados para preservar a memória RAM e a integridade do dispositivo.\n\n" +
            "3. VERIFICAÇÃO DE SITES, LINKS E ENDEREÇOS WEB\n" +
            "• Consultas de Rede, DNS e TLS: Quando a verificação online estiver ativa, o aplicativo realiza checagens técnicas de rede, resolução DNS, validação de certificados SSL/TLS e acompanhamento controlado de cadeias de redirecionamento HTTP/HTTPS.\n" +
            "• Bases e Listas Locais de Referência: Utiliza bases e listas locais de referência contra phishing, truques visuais no endereço (homógrafos/Punycode xn--) e mascaramento de marcas em subdomínios.\n" +
            "• Sem Interferência Indevida: As checagens técnicas operam sem promessa de infalibilidade e sem realizar qualquer interferência indevida em sistemas, servidores ou serviços de terceiros.\n\n" +
            "4. RESPONSABILIDADE DO USUÁRIO E CONFIRMAÇÃO OFICIAL\n" +
            "• Responsabilidade do Usuário: A decisão e responsabilidade final ao abrir links, navegar em sites ou instalar aplicativos pertencem exclusivamente ao usuário.\n" +
            "• Links em Avisos Informativos do Servidor: Links https:// exibidos em janelas modais de aviso único informativo do servidor abrem fora do aplicativo (no app do YouTube ou no navegador padrão do dispositivo) exclusivamente por iniciativa do usuário, sujeitos aos termos de serviço e políticas de privacidade dos serviços externos correspondentes.\n" +
            "• Confirmação em Canais Oficiais: Recomendamos sempre a confirmação prévia de operações, cobranças ou envio de dados sensíveis diretamente pelos canais oficiais de atendimento das instituições (como CERT.br, Anatel, Banco Central, Consumidor.gov.br e Polícia Federal).\n\n" +
            "5. PRIVACIDADE E TRATAMENTO DE DADOS\n" +
            "• Sem Cadastro de Usuários: O aplicativo não exige criação de conta, formulários de cadastro ou login.\n" +
            "• Sem Coleta de Dados Pessoais: Não há coleta, armazenamento ou compartilhamento de dados pessoais, identificadores do dispositivo ou dados de localização.\n" +
            "• Processamento em Memória Volátil no Backend: As URLs submetidas para verificação online são processadas exclusivamente em memória durante o atendimento da consulta no servidor central de checagem, sem retenção em banco de dados ou registro permanente de histórico de navegação.\n\n" +
            "6. CONTATO OFICIAL E SUPORTE\n" +
            "• Responsável Técnico: Jeovane Guimarães Araujo\n" +
            "• Suporte e Privacidade: esseappousiteseguro@gmail.com";

    public static void showTermsDialog(Context context) {
        if (context == null) return;

        new AlertDialog.Builder(context)
                .setTitle(DIALOG_TITLE)
                .setMessage(TERMS_TEXT)
                .setPositiveButton("Compreendido", (dialog, which) -> dialog.dismiss())
                .setCancelable(true)
                .show();
    }
}

