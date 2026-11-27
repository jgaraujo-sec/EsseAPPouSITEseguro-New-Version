package br.com.esseappsiteeseguro.app.model;

/**
 * Representa o status transparente de verificação de uma fonte (Offline ou Online).
 */
public class SourceStatus {

    public enum StatusType {
        CONSULTED_SAFE("Consultada (Sem ameaças identificadas)"),
        CONSULTED_THREAT("Consultada (AMEAÇA / GOLPE CONFIRMADO!)"),
        KEY_REQUIRED("Sem chave configurada (Requer chave de API)"),
        NO_NETWORK("Sem rede / Timeout (Falha de conexão)"),
        NOT_APPLICABLE("Não aplicável para este tipo de análise"),
        INFO("Base de referência consultada");

        private final String description;

        StatusType(String description) {
            this.description = description;
        }

        public String getDescription() {
            return description;
        }
    }

    private final String sourceName;
    private final StatusType statusType;
    private final String detailMessage;

    public SourceStatus(String sourceName, StatusType statusType, String detailMessage) {
        this.sourceName = sourceName;
        this.statusType = statusType;
        this.detailMessage = detailMessage;
    }

    public String getSourceName() {
        return sourceName;
    }

    public StatusType getStatusType() {
        return statusType;
    }

    public String getDetailMessage() {
        return detailMessage;
    }

    public String getFormattedText() {
        return "• " + sourceName + ": " + statusType.getDescription() +
               (detailMessage != null && !detailMessage.isEmpty() ? " — " + detailMessage : "");
    }
}
