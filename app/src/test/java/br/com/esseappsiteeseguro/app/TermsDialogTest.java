package br.com.esseappsiteeseguro.app;

import org.junit.Test;

import br.com.esseappsiteeseguro.app.dialog.TermsDialog;

import static org.junit.Assert.*;

public class TermsDialogTest {

    @Test
    public void testShowTermsDialogHandlesNullContextWithoutException() {
        try {
            TermsDialog.showTermsDialog(null);
        } catch (Exception e) {
            fail("showTermsDialog com contexto nulo não deve lançar exceção: " + e.getMessage());
        }
    }

    @Test
    public void testTermsTextContainsRequiredPolicyClauses() {
        String text = TermsDialog.TERMS_TEXT;
        assertNotNull("TERMS_TEXT não deve ser nulo", text);
        String lowerText = text.toLowerCase();

        // Data de atualização
        assertTrue("Deve conter data de atualização 10 de dezembro de 2026", text.contains("10 de dezembro de 2026"));

        // Clause 1: Natureza preventiva, informativa, educativa e heurística, sem substituir canais oficiais
        assertTrue("Deve conter seção sobre natureza preventiva, informativa e heurística", text.contains("1. NATUREZA PREVENTIVA, INFORMATIVA E HEURÍSTICA"));
        assertTrue("Deve mencionar heurístico", lowerText.contains("heurístico") || lowerText.contains("heurística"));
        assertTrue("Deve mencionar caráter educativo e preventivo", lowerText.contains("educativo") && lowerText.contains("preventivo"));
        assertTrue("Deve declarar não substituição de canais oficiais ou especialistas", lowerText.contains("não substitui"));
        assertTrue("Deve mencionar falsos positivos e falsos negativos", lowerText.contains("falsos positivos") && lowerText.contains("falsos negativos"));
        assertTrue("Deve mencionar que não garante segurança absoluta", lowerText.contains("não garante segurança absoluta"));
        assertTrue("Deve mencionar que não substitui antivírus completo", lowerText.contains("antivírus completo"));

        // Clause 2: Mídia e links de terceiros (YouTube)
        assertTrue("Deve conter seção sobre mídia e links de terceiros", text.contains("2. MÍDIA E LINKS DE TERCEIROS"));
        assertTrue("Deve mencionar YouTube", text.contains("YouTube"));
        assertTrue("Deve mencionar termos e políticas de terceiros", lowerText.contains("políticas de privacidade"));

        // Clause 3: Funcionamento de avisos e notificações (estado atual e evolução futura)
        assertTrue("Deve conter seção sobre funcionamento de avisos e notificações", text.contains("3. FUNCIONAMENTO DE AVISOS E NOTIFICAÇÕES"));
        assertTrue("Deve declarar ausência de monitoramento contínuo em tempo real na versão atual", lowerText.contains("não existe monitoramento contínuo em tempo real"));
        assertTrue("Deve mencionar transparência sobre evolução futura", lowerText.contains("evolução futura"));

        // Clause 4: Análise local de APK 100% no aparelho (até 250 MB / 262.144.000 bytes)
        assertTrue("Deve conter seção sobre análise local de APK", text.contains("4. ANÁLISE LOCAL E OFFLINE DE ARQUIVOS APK"));
        assertTrue("Deve mencionar 100% local e offline no aparelho", lowerText.contains("100% local") || lowerText.contains("local e offline"));
        assertTrue("Deve mencionar limite de 250 MB e bytes exatos", text.contains("250 MB") && text.contains("262.144.000"));
        assertTrue("Deve declarar sem envio para servidores externos", lowerText.contains("sem envio") || lowerText.contains("não é enviado"));
        assertTrue("Deve declarar que não instala nem executa", lowerText.contains("não instala") && lowerText.contains("não executa"));

        // Clause 5: Verificação de sites/links, consultas rede/DNS/TLS, redirecionamentos
        assertTrue("Deve conter seção sobre verificação de sites e links", text.contains("5. VERIFICAÇÃO DE SITES, LINKS E ENDEREÇOS WEB"));
        assertTrue("Deve mencionar consultas de rede, DNS e TLS", text.contains("DNS") && text.contains("TLS"));
        assertTrue("Deve mencionar acompanhamento de redirecionamentos", lowerText.contains("redirecionamento"));

        // Clause 6: Responsabilidade do usuário, isenção e confirmação oficial
        assertTrue("Deve conter seção sobre responsabilidade do usuário", text.contains("6. RESPONSABILIDADE DO USUÁRIO"));
        assertTrue("Deve mencionar responsabilidade ao abrir links ou instalar aplicativos", lowerText.contains("abrir links") && lowerText.contains("instalar aplicativos"));
        assertTrue("Deve recomendar confirmação em canais oficiais", lowerText.contains("canais oficiais"));
        assertTrue("Deve mencionar órgãos oficiais de referência", text.contains("CERT.br") && text.contains("Banco Central") && text.contains("Polícia Federal"));

        // Clause 7: Privacidade, sem cadastro e sem coleta de dados pessoais
        assertTrue("Deve conter seção sobre privacidade", text.contains("7. PRIVACIDADE E TRATAMENTO DE DADOS"));
        assertTrue("Deve declarar ausência de cadastro", lowerText.contains("sem cadastro"));
        assertTrue("Deve declarar não coleta de dados pessoais", lowerText.contains("sem coleta de dados pessoais"));
    }
}
