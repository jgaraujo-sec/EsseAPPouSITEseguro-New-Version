package br.com.esseappsiteeseguro.app.dialog;

import android.content.Context;
import androidx.appcompat.app.AlertDialog;

/**
 * Diálogo para exibição dos Termos de Serviço e Política de Privacidade do aplicativo.
 * Atualizado em 16 de dezembro de 2026.
 */
public class TermsDialog {

    public static final String DIALOG_TITLE = "Termos de Serviço & Privacidade";

    public static final String TERMS_TEXT = "TERMOS DE SERVIÇO E POLÍTICA DE PRIVACIDADE\n" +
            "Última atualização: 16 de dezembro de 2026\n\n" +
            "1. NATUREZA PREVENTIVA, INFORMATIVA E HEURÍSTICA\n" +
            "Este aplicativo (\"Esse APP ou Site é seguro?\") foi desenvolvido com caráter exclusivamente preventivo, informativo, educativo e heurístico para auxiliar na identificação de potenciais riscos de engenharia social, fraudes e ameaças no sistema Android.\n" +
            "• Caráter Educativo e Preventivo: Os boletins informativos e diagnósticos têm finalidade educativa e preventiva contra golpes digitais, sem substituir canais oficiais de atendimento, autoridades públicas ou orientação jurídica/técnica especializada.\n" +
            "• Possibilidade de Falsos Positivos e Falsos Negativos: Por utilizar algoritmos heurísticos e estatísticos, o aplicativo pode emitir alertas amarelados em itens legítimos (falsos positivos) ou deixar de identificar ameaças inéditas ou ataques de dia zero / zero-day (falsos negativos).\n" +
            "• Ausência de Garantia Absoluta: Nenhuma análise garante 100% de segurança ou infalibilidade. O aplicativo não garante segurança absoluta e não substitui um antivírus completo, as proteções nativas do sistema operacional Android, análise pericial especializada ou avaliação humana.\n" +
            "• Boletim Informativo de Segurança (Blocos 1, 2 e 3): O aplicativo apresenta um Boletim Informativo educativo na tela principal com orientações sobre golpes em alta (como golpes do Pix, ligações falsas de bancos e links suspeitos), podendo ser aberto, recolhido ou fechado pelo usuário a qualquer momento.\n\n" +
            "2. MÍDIA E LINKS DE TERCEIROS (PLATAFORMAS EXTERNAS E YOUTUBE)\n" +
            "• Conteúdos Externos: Os boletins informativos podem exibir miniaturas, títulos, identificadores e links para vídeos e conteúdos hospedados em plataformas externas (como o YouTube).\n" +
            "• Políticas e Termos de Terceiros: A disponibilidade, o funcionamento, as políticas de privacidade e os termos de uso pertencem única e exclusivamente aos seus respectivos provedores externos.\n" +
            "• Exigência de HTTPS e Abertura Externa: Mídias e links exigem protocolo seguro https:// válido com host de domínio explícito e abrem fora do aplicativo (no app do YouTube ou no navegador padrão) por iniciativa voluntária do usuário.\n\n" +
            "3. FUNCIONAMENTO DE AVISOS E NOTIFICAÇÕES (TEMPO REAL E REFORÇO EM SEGUNDO PLANO)\n" +
            "• Notificações de Boletins em Tempo Real: O recebimento de alertas e boletins de segurança em tempo real (mesmo com o aplicativo fechado) ocorre via Firebase Cloud Messaging (FCM), com reforço periódico em segundo plano via WorkManager.\n" +
            "• Controle por Hash SHA-256 e Formatação Limpa: As notificações utilizam assinatura digital SHA-256 do conteúdo para evitar envio duplicado e permitir a reexibição limpa em caso de atualização real do boletim. Títulos e textos são formatados de maneira limpa e sóbria, sem excesso de símbolos ou spam.\n" +
            "• Ausência de Rastreamento de Navegação em Segundo Plano: Não existe monitoramento contínuo em tempo real nem rastreamento de navegação do usuário em segundo plano, reservando-se a transparência sobre evolução futura de novos recursos de proteção.\n\n" +
            "4. ANÁLISE LOCAL E OFFLINE DE ARQUIVOS APK (ATÉ 250 MB)\n" +
            "• Processamento 100% Local no Aparelho: A análise de arquivos instaladores (APK) e pacotes ZIP é realizada inteiramente de forma local e offline no próprio dispositivo Android do usuário (até 250 MB / 262.144.000 bytes).\n" +
            "• Diferenciação entre ZIP e APK: O aplicativo diferencia a estrutura de arquivos compactados ZIP e instaladores APK do Android, inspecionando integridade e anomalias estáticas (Zip Slip, Zip Bomb e entradas duplicadas).\n" +
            "• Sem Envio para Servidores Externos: O arquivo APK permanece estritamente no dispositivo do usuário e não é enviado, transmitido ou copiado para servidores externos ou terceiros.\n" +
            "• Sem Instalação ou Execução: O aplicativo não instala, não executa e não roda o pacote analisado pelo aplicativo.\n" +
            "• Limite Estrito de Tamanho (> 250 MB): Arquivos APK com tamanho superior a 250 MB (262.144.000 bytes) são bloqueados imediatamente antes de qualquer leitura de dados para preservar a memória RAM, prevenir o dreno de bateria e manter a integridade do dispositivo.\n\n" +
            "5. VERIFICAÇÃO DE SITES, LINKS E ENDEREÇOS WEB\n" +
            "• Consultas de Rede, DNS e TLS: Quando a verificação online estiver ativa, o aplicativo realiza checagens técnicas de rede, limpeza e contagem de URLs, validação de octetos de IPs literais IPv4 (0 a 255), resolução DNS, validação de certificados SSL/TLS e acompanhamento controlado de cadeias de redirecionamento HTTP/HTTPS (saltos 301/302).\n" +
            "• Bases e Listas Locais de Referência: Utiliza bases e listas locais de referência contra phishing, truques visuais no endereço (homógrafos/Punycode xn--) e mascaramento de marcas em subdomínios, integrando consultas leves (Safe Browsing v4, URLhaus, PhishTank e OpenPhish) com timeout de 3000 ms e fallback local/offline.\n" +
            "• Sem Interferência Indevida: As checagens técnicas operam sem promessa de infalibilidade e sem realizar qualquer interferência indevida em sistemas, servidores ou serviços de terceiros.\n\n" +
            "6. RESPONSABILIDADE DO USUÁRIO, ISENÇÃO E CONFIRMAÇÃO OFICIAL\n" +
            "• Responsabilidade do Usuário: A decisão e responsabilidade final ao abrir links, navegar em sites ou instalar aplicativos pertencem exclusivamente ao usuário.\n" +
            "• Isenção de Responsabilidade: O aplicativo e o desenvolvedor isentam-se de responsabilidade pelo uso indevido da ferramenta ou por decisões tomadas com base nos diagnósticos informativos.\n" +
            "• Confirmação em Canais Oficiais: Recomendamos sempre a confirmação prévia de operações, cobranças ou envio de dados sensíveis diretamente pelos canais oficiais de atendimento das instituições (como CERT.br, Anatel, Banco Central, Consumidor.gov.br e Polícia Federal).\n\n" +
            "7. PRIVACIDADE E TRATAMENTO DE DADOS\n" +
            "• Sem Cadastro de Usuários: O aplicativo não exige criação de conta, formulários de cadastro ou login.\n" +
            "• Sem Coleta de Dados Pessoais e Sensíveis: Não há mineração, sem coleta de dados pessoais, armazenamento ou compartilhamento de dados de identificação, identificadores do dispositivo (como IMEI, MAC, GAID), lista de contatos, mídias pessoais ou localização por GPS.\n" +
            "• Sem Registro de Histórico de Pesquisas: Não há envio nem salvamento do histórico de buscas, consultas ou arquivos instaladores APK do usuário.\n" +
            "• Proteção contra Dreno de Bateria: A arquitetura utiliza rotinas leves e eficientes para evitar consumo excessivo de recursos e proteger a bateria do dispositivo.\n" +
            "• Processamento em Memória Volátil no Backend: As URLs submetidas para verificação online são processadas exclusivamente em memória durante o atendimento da consulta no servidor central de checagem, sem retenção em banco de dados ou registro permanente de histórico de navegação.\n\n" +
            "8. CONTATO OFICIAL E SUPORTE\n" +
            "• Responsável Técnico: Jeovane Guimarães Araujo (JG Araújo)\n" +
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
