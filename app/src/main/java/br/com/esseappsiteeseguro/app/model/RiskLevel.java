package br.com.esseappsiteeseguro.app.model;

/**
 * Níveis de Alerta de Risco para a análise técnica.
 */
public enum RiskLevel {
    GREEN("ALERTA VERDE", "SEGURO / BAIXO RISCO"),
    YELLOW("ALERTA AMARELO", "ATENÇÃO / RISCO MÉDIO / SUSPEITO"),
    RED("ALERTA VERMELHO", "PERIGO / ALTO RISCO / GOLPE OU MALWARE");

    private final String title;
    private final String subtitle;

    RiskLevel(String title, String subtitle) {
        this.title = title;
        this.subtitle = subtitle;
    }

    public String getTitle() {
        return title;
    }

    public String getSubtitle() {
        return subtitle;
    }
}
