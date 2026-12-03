package br.com.esseappsiteeseguro.app.model;

/**
 * Representa o status transparente de verificação de uma fonte (Offline ou Online).
 */
public class SourceStatus {

    public enum StatusType {
        CHECKING("Consultando..."),
        CONSULTED_SAFE("Consultada (Sem ameaças identificadas)"),
        CONSULTED_THREAT("Consultada (AMEAÇA / GOLPE CONFIRMADO!)"),
        NO_NETWORK("Indisponível/erro/timeout"),
        SERVER_NOT_CONFIGURED("Servidor não configurado"),
        KEY_REQUIRED("Servidor não configurado (Requer chave de API)"),
        NOT_APPLICABLE("Não aplicável ao tipo de entrada"),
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

    public String getFormattedHtmlText() {
        StringBuilder sb = new StringBuilder();
        sb.append("• <b>").append(sourceName).append("</b>: ");
        if (statusType == StatusType.CONSULTED_THREAT) {
            sb.append("<b><font color=\"#B71C1C\">").append(statusType.getDescription()).append("</font></b>");
        } else if (statusType == StatusType.CONSULTED_SAFE) {
            sb.append("<b><font color=\"#1B5E20\">").append(statusType.getDescription()).append("</font></b>");
        } else {
            sb.append("<b>").append(statusType.getDescription()).append("</b>");
        }
        if (detailMessage != null && !detailMessage.isEmpty()) {
            sb.append(" — ").append(detailMessage);
        }
        return sb.toString();
    }
}
