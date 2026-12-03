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

        // Clause 1: Natureza preventiva, informativa e heurística, falsos positivos/negativos, sem garantia absoluta / antivírus / OS / pericial / humana
        assertTrue("Deve conter seção sobre natureza preventiva, informativa e heurística", text.contains("1. NATUREZA PREVENTIVA, INFORMATIVA E HEURÍSTICA"));
        assertTrue("Deve mencionar heurística", text.contains("heurístico") || text.contains("heurística"));
        assertTrue("Deve mencionar falsos positivos e falsos negativos", text.contains("falsos positivos") && text.contains("falsos negativos"));
        assertTrue("Deve mencionar que não garante segurança absoluta", text.contains("não garante segurança absoluta"));
        assertTrue("Deve mencionar que não substitui antivírus completo", text.contains("antivírus completo"));
        assertTrue("Deve mencionar proteções nativas do sistema operacional", text.contains("proteções nativas do sistema operacional"));
        assertTrue("Deve mencionar análise pericial e avaliação humana", text.contains("análise pericial") && text.contains("avaliação humana"));

        // Clause 2: Análise local de APK 100% no aparelho (até 250 MB / 262.144.000 bytes), sem envio externo e sem instalar/executar
        assertTrue("Deve conter seção sobre análise local de APK", text.contains("2. ANÁLISE LOCAL E OFFLINE DE ARQUIVOS APK"));
        assertTrue("Deve mencionar 100% local e offline no aparelho", text.contains("100% Local") || text.contains("local e offline"));
        assertTrue("Deve mencionar limite de 250 MB e bytes exatos", text.contains("250 MB") && text.contains("262.144.000"));
        assertTrue("Deve declarar sem envio para servidores externos", text.contains("sem envio") || text.contains("não é enviado"));
        assertTrue("Deve declarar que não instala nem executa", text.contains("não instala") && text.contains("não executa"));

        // Clause 3: Verificação de sites/links, consultas rede/DNS/TLS, redirecionamentos, bases locais, sem infalibilidade/interferência
        assertTrue("Deve conter seção sobre verificação de sites e links", text.contains("3. VERIFICAÇÃO DE SITES, LINKS E ENDEREÇOS WEB"));
        assertTrue("Deve mencionar consultas de rede, DNS e TLS", text.contains("DNS") && text.contains("TLS"));
        assertTrue("Deve mencionar acompanhamento de redirecionamentos", text.contains("redirecionamento"));
        assertTrue("Deve mencionar bases e listas locais de referência", text.contains("bases e listas locais"));
        assertTrue("Deve declarar ausência de promessa de infalibilidade e sem interferência indevida", text.contains("infalibilidade") && text.contains("interferência indevida"));

        // Clause 4: Responsabilidade do usuário ao abrir links/instalar apps e confirmação por canais oficiais
        assertTrue("Deve conter seção sobre responsabilidade do usuário", text.contains("4. RESPONSABILIDADE DO USUÁRIO"));
        assertTrue("Deve mencionar responsabilidade ao abrir links ou instalar aplicativos", text.contains("abrir links") && text.contains("instalar aplicativos"));
        assertTrue("Deve recomendar confirmação em canais oficiais", text.contains("canais oficiais"));
        assertTrue("Deve mencionar órgãos oficiais de referência", text.contains("CERT.br") && text.contains("Banco Central") && text.contains("Polícia Federal"));

        // Clause 5: Privacidade, sem cadastro e sem coleta de dados pessoais
        assertTrue("Deve conter seção sobre privacidade", text.contains("5. PRIVACIDADE E TRATAMENTO DE DADOS"));
        assertTrue("Deve declarar ausência de cadastro", text.contains("Sem Cadastro"));
        assertTrue("Deve declarar não coleta de dados pessoais", text.contains("Sem Coleta de Dados Pessoais"));
    }
}
