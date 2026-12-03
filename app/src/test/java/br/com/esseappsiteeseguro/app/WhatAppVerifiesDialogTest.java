package br.com.esseappsiteeseguro.app;

import org.junit.Test;

import br.com.esseappsiteeseguro.app.dialog.WhatAppVerifiesDialog;

import static org.junit.Assert.*;

public class WhatAppVerifiesDialogTest {

    @Test
    public void testShowDialogHandlesNullContextWithoutException() {
        try {
            WhatAppVerifiesDialog.showDialog(null);
        } catch (Exception e) {
            fail("showDialog com contexto nulo não deve lançar exceção: " + e.getMessage());
        }
    }

    @Test
    public void testDialogTextContainsRequiredSectionsAndPolicyDisclaimers() {
        String text = WhatAppVerifiesDialog.DIALOG_TEXT;
        assertNotNull("DIALOG_TEXT não deve ser nulo", text);

        // Seção 1: Sites e links
        assertTrue("Deve conter seção sobre Sites e Links", text.contains("1. SITES, LINKS E ENDEREÇOS WEB"));
        assertTrue("Deve mencionar órgãos e bancos oficiais", text.contains("Gov.br") && text.contains("Caixa"));
        assertTrue("Deve mencionar checagem de certificados SSL/TLS e redirecionamentos", text.contains("SSL/TLS") && text.contains("301/302"));
        assertTrue("Deve mencionar bases de inteligência de ameaças", text.contains("Google Safe Browsing"));

        // Seção 2: Aplicativos (APK)
        assertTrue("Deve conter seção sobre Aplicativos (APK)", text.contains("2. APLICATIVOS E ARQUIVOS INSTALADORES (APK)"));
        assertTrue("Deve mencionar análise 100% offline", text.contains("100% Offline e Local"));
        assertTrue("Deve mencionar limite de tamanho de 250 MB", text.contains("250 MB"));
        assertTrue("Deve mencionar certificado X.509 e chaves de teste", text.contains("X.509") && text.contains("Android Debug"));
        assertTrue("Deve mencionar integridade ZIP e magic bytes", text.contains("Zip Slip") && text.contains("magic bytes"));
        assertTrue("Deve mencionar combinações tóxicas de permissões", text.contains("Acessibilidade") && text.contains("Sobreposição de Tela"));

        // Seção 3: Prevenção, falsos positivos e limites
        assertTrue("Deve conter aviso de prevenção e falsos positivos", text.contains("3. AVISO DE PREVENÇÃO, FALSOS POSITIVOS E LIMITES"));
        assertTrue("Deve ressaltar que o app é ferramenta de apoio heurístico", text.contains("heurística"));
        assertTrue("Deve mencionar possibilidade de falsos positivos e falsos negativos", text.contains("falsos positivos") && text.contains("falsos negativos"));
        assertTrue("Deve declarar isenção de garantia absoluta e não substituição de canais oficiais", text.contains("não garante segurança absoluta") && text.contains("não substitui"));
    }
}
