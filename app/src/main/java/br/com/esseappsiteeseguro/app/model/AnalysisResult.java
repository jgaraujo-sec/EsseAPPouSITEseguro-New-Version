package br.com.esseappsiteeseguro.app.model;

import java.util.ArrayList;
import java.util.List;

/**
 * Resultado completo da análise técnica de segurança, reputação e categoria.
 */
public class AnalysisResult {

    public enum TargetType {
        URL_DOMAIN,
        APK_FILE
    }

    public enum Category {
        GERAL_SEGURO("Seguro / Baixo Risco"),
        GOLPE_FRAUDE_MALWARE("GOLPE / FRAUDE / MALWARE"),
        CONTEUDO_ADULTO_PORNOGRAFICO("CONTEÚDO ADULTO / PORNOGRÁFICO"),
        NAO_ENCONTRADO_INACESSIVEL("SITE NÃO ENCONTRADO / INACESSÍVEL");

        private final String description;

        Category(String description) {
            this.description = description;
        }

        public String getDescription() {
            return description;
        }
    }

    private final String targetName;
    private final TargetType targetType;
    private Category category;
    private RiskLevel riskLevel;
    private String explanationTitle;
    private String explanationBody;
    private final List<String> technicalEvidences;
    private final List<SourceStatus> offlineSources;
    private final List<SourceStatus> onlineSources;

    // Metadados adicionais
    private String sha256Hash;
    private long fileSize;
    private String packageName;
    private String versionName;
    private String appLabel;
    private String normalizedDomain;
    private boolean isSizeBlocked;
    private String adPollutionObservation;

    public AnalysisResult(String targetName, TargetType targetType) {
        this.targetName = targetName;
        this.targetType = targetType;
        this.category = Category.GERAL_SEGURO;
        this.riskLevel = RiskLevel.GREEN;
        this.explanationTitle = "Análise concluída com sucesso.";
        this.explanationBody = "Nenhum indício crítico de golpe ou alteração maliciosa foi identificado.";
        this.technicalEvidences = new ArrayList<>();
        this.offlineSources = new ArrayList<>();
        this.onlineSources = new ArrayList<>();
        this.isSizeBlocked = false;
    }

    public String getTargetName() {
        return targetName;
    }

    public TargetType getTargetType() {
        return targetType;
    }

    public Category getCategory() {
        return category;
    }

    public void setCategory(Category category) {
        this.category = category;
    }

    public RiskLevel getRiskLevel() {
        return riskLevel;
    }

    public void setRiskLevel(RiskLevel riskLevel) {
        this.riskLevel = riskLevel;
    }

    public String getExplanationTitle() {
        return explanationTitle;
    }

    public void setExplanationTitle(String explanationTitle) {
        this.explanationTitle = explanationTitle;
    }

    public String getExplanationBody() {
        return explanationBody;
    }

    public void setExplanationBody(String explanationBody) {
        this.explanationBody = explanationBody;
    }

    public List<String> getTechnicalEvidences() {
        return technicalEvidences;
    }

    public void addTechnicalEvidence(String evidence) {
        this.technicalEvidences.add(evidence);
    }

    public List<SourceStatus> getOfflineSources() {
        return offlineSources;
    }

    public void addOfflineSource(SourceStatus status) {
        this.offlineSources.add(status);
    }

    public List<SourceStatus> getOnlineSources() {
        return onlineSources;
    }

    public void addOnlineSource(SourceStatus status) {
        this.onlineSources.add(status);
    }

    public String getSha256Hash() {
        return sha256Hash;
    }

    public void setSha256Hash(String sha256Hash) {
        this.sha256Hash = sha256Hash;
    }

    public long getFileSize() {
        return fileSize;
    }

    public void setFileSize(long fileSize) {
        this.fileSize = fileSize;
    }

    public String getPackageName() {
        return packageName;
    }

    public void setPackageName(String packageName) {
        this.packageName = packageName;
    }

    public String getVersionName() {
        return versionName;
    }

    public void setVersionName(String versionName) {
        this.versionName = versionName;
    }

    public String getNormalizedDomain() {
        return normalizedDomain;
    }

    public void setNormalizedDomain(String normalizedDomain) {
        this.normalizedDomain = normalizedDomain;
    }

    public boolean isSizeBlocked() {
        return isSizeBlocked;
    }

    public void setSizeBlocked(boolean sizeBlocked) {
        isSizeBlocked = sizeBlocked;
    }

    public String getAppLabel() {
        return appLabel;
    }

    public void setAppLabel(String appLabel) {
        this.appLabel = appLabel;
    }

    public String getAdPollutionObservation() {
        return adPollutionObservation;
    }

    public void setAdPollutionObservation(String adPollutionObservation) {
        this.adPollutionObservation = adPollutionObservation;
    }

    public boolean hasAdPollutionObservation() {
        return adPollutionObservation != null && !adPollutionObservation.trim().isEmpty();
    }
}
