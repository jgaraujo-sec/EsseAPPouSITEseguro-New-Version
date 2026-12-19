package br.com.esseappsiteeseguro.app;

import android.Manifest;
import android.content.ActivityNotFoundException;
import android.content.pm.PackageManager;
import android.os.Build;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.OpenableColumns;
import android.text.Html;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.RelativeLayout;
import android.widget.ScrollView;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.widget.ImageView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import org.json.JSONObject;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.text.HtmlCompat;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.core.view.WindowInsetsControllerCompat;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.textfield.TextInputEditText;

import br.com.esseappsiteeseguro.app.analyzer.ApkAnalyzer;
import br.com.esseappsiteeseguro.app.analyzer.OnlineSourcesChecker;
import br.com.esseappsiteeseguro.app.analyzer.UrlAnalyzer;
import br.com.esseappsiteeseguro.app.db.BulletinDatabaseHelper;
import br.com.esseappsiteeseguro.app.dialog.TermsDialog;
import br.com.esseappsiteeseguro.app.dialog.WhatAppVerifiesDialog;
import br.com.esseappsiteeseguro.app.model.AnalysisResult;
import br.com.esseappsiteeseguro.app.model.RiskLevel;
import br.com.esseappsiteeseguro.app.model.SourceStatus;
import br.com.esseappsiteeseguro.app.model.ThreatBulletin;
import br.com.esseappsiteeseguro.app.util.BulletinNotificationManager;
import br.com.esseappsiteeseguro.app.util.BulletinSyncManager;
import br.com.esseappsiteeseguro.app.util.FileSizeUtil;
import br.com.esseappsiteeseguro.app.util.ThreatBulletinSecurityValidator;
import br.com.esseappsiteeseguro.app.worker.BulletinWorkScheduler;

public class MainActivity extends AppCompatActivity {

    public static final String EXTRA_OPEN_BULLETIN = "extra_open_bulletin";
    public static final String EXTRA_BULLETIN_ID = "extra_bulletin_id";
    public static final String EXTRA_NOTICE_ID = "extra_notice_id";

    private ScrollView mainScroll;
    private TextInputEditText etUrlInput;
    private MaterialButton btnAnalyzeUrl;
    private MaterialButton btnPasteUrl;
    private MaterialButton btnSelectApk;

    private LinearLayout layoutProgress;
    private TextView tvProgressText;

    private MaterialCardView cardSizeBlocked;
    private TextView tvSizeBlockedMessage;
    private MaterialButton btnClearSizeBlocked;

    private MaterialCardView cardResultContainer;
    private LinearLayout layoutAlertBannerHeader;
    private TextView tvAlertBannerTitle;
    private TextView tvAlertBannerSubtitle;
    private TextView tvExplanationText;
    private TextView tvAdPollutionObservation;

    private MaterialButton btnCopyDiagnostic;
    private MaterialButton btnShareDiagnostic;
    private TextView tvShareHint;
    private MaterialButton btnToggleTechnicalDetails;
    private LinearLayout layoutTechnicalDetails;
    private TextView tvEvidencesNetworkDns;
    private TextView tvEvidencesReputation;
    private TextView tvEvidencesApkPackage;

    private TextView tvTechnicalEvidences;
    private TextView tvOfflineSourcesBlock;
    private TextView tvOnlineSourcesBlock;
    private MaterialButton btnClearResult;

    private MaterialCardView cardBulletinContainer;
    private RelativeLayout layoutBulletinHeader;
    private LinearLayout layoutBulletinBody;
    private TextView tvBulletinTitle;
    private MaterialButton btnBulletinClose;
    private TextView tvBulletinSummary;
    private MaterialButton btnBulletinToggleDetails;
    private LinearLayout layoutBulletinDetails;
    private ImageView ivBulletinImage;
    private TextView tvBulletinContent;
    private LinearLayout layoutBulletinVideo;
    private TextView tvBulletinVideoNotice;
    private MaterialCardView cardBulletinVideoThumbnail;
    private View layoutVideoFallbackBg;
    private ImageView ivBulletinVideoThumbnail;
    private MaterialButton btnBulletinOpenVideo;
    private MaterialButton btnBulletinAction;

    private MaterialButton btnOfficialCertBr;
    private MaterialButton btnOfficialConsumidorGov;
    private MaterialButton btnOfficialAnatel;
    private MaterialButton btnOfficialBcb;
    private MaterialButton btnOfficialPf;

    private TextView tvWhatAppVerifiesLink;
    private TextView tvTermsOfServiceLink;

    private AnalysisResult lastResult;
    private long currentAnalysisId = 0L;
    private long lastDisplayedRequestId = 0L;
    private long lastShareClickTime = 0L;

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    // Seletor de Arquivos APK
    private final ActivityResultLauncher<String> apkPickerLauncher = registerForActivityResult(
            new ActivityResultContracts.GetContent(),
            this::onApkSelected
    );

    // Launcher para solicitação em tempo de execução da permissão POST_NOTIFICATIONS (Android 13+ / API 33+)
    private final ActivityResultLauncher<String> requestNotificationPermissionLauncher = registerForActivityResult(
            new ActivityResultContracts.RequestPermission(),
            isGranted -> {
                if (Boolean.TRUE.equals(isGranted)) {
                    BulletinNotificationManager.createNotificationChannel(this);
                    loadAndDisplayActiveBulletin();
                }
            }
    );

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        WindowCompat.enableEdgeToEdge(getWindow());
        setContentView(R.layout.activity_main);

        WindowInsetsControllerCompat controller = WindowCompat.getInsetsController(getWindow(), getWindow().getDecorView());
        if (controller != null) {
            boolean isDarkMode = (getResources().getConfiguration().uiMode & android.content.res.Configuration.UI_MODE_NIGHT_MASK) == android.content.res.Configuration.UI_MODE_NIGHT_YES;
            controller.setAppearanceLightStatusBars(!isDarkMode);
            controller.setAppearanceLightNavigationBars(!isDarkMode);
        }

        mainScroll = findViewById(R.id.mainScroll);
        if (mainScroll != null) {
            ViewCompat.setOnApplyWindowInsetsListener(mainScroll, (v, insets) -> {
                Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
                v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
                return insets;
            });
        }

        initViews();
        setupListeners();
        BulletinNotificationManager.createNotificationChannel(this);
        checkAndRequestNotificationPermission();
        handleIncomingIntent(getIntent());
        BulletinWorkScheduler.schedulePeriodicCheck(this);
        BulletinSyncManager.setOnBulletinUpdatedListener(() -> mainHandler.post(this::loadAndDisplayActiveBulletin));
        BulletinSyncManager.init(this);
        fetchAppNotice();
        loadAndDisplayActiveBulletin();
    }

    private void checkAndRequestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestNotificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS);
            }
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIncomingIntent(intent);
    }

    private void handleIncomingIntent(Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        String type = intent.getType();

        if (Intent.ACTION_SEND.equals(action) && type != null && type.startsWith("text/")) {
            String sharedText = intent.getStringExtra(Intent.EXTRA_TEXT);
            if (sharedText == null || sharedText.trim().isEmpty()) {
                sharedText = intent.getStringExtra(Intent.EXTRA_SUBJECT);
            }
            if (sharedText != null && !sharedText.trim().isEmpty()) {
                String extractedUrl = UrlAnalyzer.extractFirstUrlOrDomain(sharedText);
                if (!extractedUrl.isEmpty()) {
                    etUrlInput.setText(extractedUrl);
                    startUrlAnalysis();
                }
            }
        }

        if (intent.getBooleanExtra(EXTRA_OPEN_BULLETIN, false) ||
            intent.hasExtra(EXTRA_BULLETIN_ID) ||
            intent.hasExtra(EXTRA_NOTICE_ID)) {
            if (cardBulletinContainer != null) {
                cardBulletinContainer.setVisibility(View.VISIBLE);
            }
            if (layoutBulletinBody != null) {
                layoutBulletinBody.setVisibility(View.VISIBLE);
            }
            if (btnBulletinClose != null) {
                btnBulletinClose.setText("Fechar ✕");
            }
            if (mainScroll != null && cardBulletinContainer != null) {
                mainScroll.post(() -> mainScroll.smoothScrollTo(0, cardBulletinContainer.getTop()));
            }
        }
    }

    private void initViews() {
        etUrlInput = findViewById(R.id.etUrlInput);
        btnAnalyzeUrl = findViewById(R.id.btnAnalyzeUrl);
        btnPasteUrl = findViewById(R.id.btnPasteUrl);
        btnSelectApk = findViewById(R.id.btnSelectApk);

        layoutProgress = findViewById(R.id.layoutProgress);
        tvProgressText = findViewById(R.id.tvProgressText);

        cardSizeBlocked = findViewById(R.id.cardSizeBlocked);
        tvSizeBlockedMessage = findViewById(R.id.tvSizeBlockedMessage);
        btnClearSizeBlocked = findViewById(R.id.btnClearSizeBlocked);

        cardResultContainer = findViewById(R.id.cardResultContainer);
        layoutAlertBannerHeader = findViewById(R.id.layoutAlertBannerHeader);
        tvAlertBannerTitle = findViewById(R.id.tvAlertBannerTitle);
        tvAlertBannerSubtitle = findViewById(R.id.tvAlertBannerSubtitle);
        tvExplanationText = findViewById(R.id.tvExplanationText);
        tvAdPollutionObservation = findViewById(R.id.tvAdPollutionObservation);

        btnCopyDiagnostic = findViewById(R.id.btnCopyDiagnostic);
        btnShareDiagnostic = findViewById(R.id.btnShareDiagnostic);
        tvShareHint = findViewById(R.id.tvShareHint);
        btnToggleTechnicalDetails = findViewById(R.id.btnToggleTechnicalDetails);
        layoutTechnicalDetails = findViewById(R.id.layoutTechnicalDetails);
        tvEvidencesNetworkDns = findViewById(R.id.tvEvidencesNetworkDns);
        tvEvidencesReputation = findViewById(R.id.tvEvidencesReputation);
        tvEvidencesApkPackage = findViewById(R.id.tvEvidencesApkPackage);

        tvTechnicalEvidences = findViewById(R.id.tvTechnicalEvidences);
        tvOfflineSourcesBlock = findViewById(R.id.tvOfflineSourcesBlock);
        tvOnlineSourcesBlock = findViewById(R.id.tvOnlineSourcesBlock);
        btnClearResult = findViewById(R.id.btnClearResult);

        cardBulletinContainer = findViewById(R.id.cardBulletinContainer);
        layoutBulletinHeader = findViewById(R.id.layoutBulletinHeader);
        layoutBulletinBody = findViewById(R.id.layoutBulletinBody);
        tvBulletinTitle = findViewById(R.id.tvBulletinTitle);
        btnBulletinClose = findViewById(R.id.btnBulletinClose);
        tvBulletinSummary = findViewById(R.id.tvBulletinSummary);
        btnBulletinToggleDetails = findViewById(R.id.btnBulletinToggleDetails);
        layoutBulletinDetails = findViewById(R.id.layoutBulletinDetails);
        ivBulletinImage = findViewById(R.id.ivBulletinImage);
        tvBulletinContent = findViewById(R.id.tvBulletinContent);
        layoutBulletinVideo = findViewById(R.id.layoutBulletinVideo);
        tvBulletinVideoNotice = findViewById(R.id.tvBulletinVideoNotice);
        cardBulletinVideoThumbnail = findViewById(R.id.cardBulletinVideoThumbnail);
        layoutVideoFallbackBg = findViewById(R.id.layoutVideoFallbackBg);
        ivBulletinVideoThumbnail = findViewById(R.id.ivBulletinVideoThumbnail);
        btnBulletinOpenVideo = findViewById(R.id.btnBulletinOpenVideo);
        btnBulletinAction = findViewById(R.id.btnBulletinAction);

        btnOfficialCertBr = findViewById(R.id.btnOfficialCertBr);
        btnOfficialConsumidorGov = findViewById(R.id.btnOfficialConsumidorGov);
        btnOfficialAnatel = findViewById(R.id.btnOfficialAnatel);
        btnOfficialBcb = findViewById(R.id.btnOfficialBcb);
        btnOfficialPf = findViewById(R.id.btnOfficialPf);

        tvWhatAppVerifiesLink = findViewById(R.id.tvWhatAppVerifiesLink);
        tvTermsOfServiceLink = findViewById(R.id.tvTermsOfServiceLink);
    }

    private void setupListeners() {
        btnAnalyzeUrl.setOnClickListener(v -> startUrlAnalysis());

        if (btnPasteUrl != null) {
            btnPasteUrl.setOnClickListener(v -> pasteLinkFromClipboard());
        }

        btnSelectApk.setOnClickListener(v -> {
            try {
                apkPickerLauncher.launch("application/vnd.android.package-archive");
            } catch (Exception e) {
                try {
                    apkPickerLauncher.launch("*/*");
                } catch (Exception ex) {
                    Toast.makeText(this, "Não foi possível abrir o seletor de arquivos.", Toast.LENGTH_SHORT).show();
                }
            }
        });

        if (btnToggleTechnicalDetails != null) {
            btnToggleTechnicalDetails.setOnClickListener(v -> {
                if (layoutTechnicalDetails != null) {
                    if (layoutTechnicalDetails.getVisibility() == View.VISIBLE) {
                        layoutTechnicalDetails.setVisibility(View.GONE);
                        btnToggleTechnicalDetails.setText("Ver detalhes técnicos");
                    } else {
                        layoutTechnicalDetails.setVisibility(View.VISIBLE);
                        btnToggleTechnicalDetails.setText("Ocultar detalhes técnicos");
                    }
                }
            });
        }

        if (btnCopyDiagnostic != null) {
            btnCopyDiagnostic.setOnClickListener(v -> copyDiagnosticToClipboard());
        }

        if (btnShareDiagnostic != null) {
            btnShareDiagnostic.setOnClickListener(v -> shareDiagnosticResult());
        }

        if (btnClearResult != null) {
            btnClearResult.setOnClickListener(v -> {
                if (etUrlInput != null) etUrlInput.setText("");
                clearResultAndAlerts();
            });
        }

        if (btnClearSizeBlocked != null) {
            btnClearSizeBlocked.setOnClickListener(v -> {
                if (etUrlInput != null) etUrlInput.setText("");
                clearResultAndAlerts();
            });
        }

        // Links diretos para órgãos oficiais (URLs oficiais ativas)
        btnOfficialCertBr.setOnClickListener(v -> openExternalUrl("https://cert.br/"));
        btnOfficialConsumidorGov.setOnClickListener(v -> openExternalUrl("https://www.consumidor.gov.br/"));
        btnOfficialAnatel.setOnClickListener(v -> openExternalUrl("https://www.gov.br/anatel/"));
        btnOfficialBcb.setOnClickListener(v -> openExternalUrl("https://www.bcb.gov.br"));
        btnOfficialPf.setOnClickListener(v -> openExternalUrl("https://www.gov.br/pf/pt-br"));

        // Rodapé: O que o app verifica & Termos de Serviço
        if (tvWhatAppVerifiesLink != null) {
            tvWhatAppVerifiesLink.setOnClickListener(v -> WhatAppVerifiesDialog.showDialog(this));
        }
        if (tvTermsOfServiceLink != null) {
            tvTermsOfServiceLink.setOnClickListener(v -> TermsDialog.showTermsDialog(this));
        }
    }

    /**
     * Lê a área de transferência, extrai a URL e inicia a análise.
     */
    private void pasteLinkFromClipboard() {
        try {
            ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (clipboard != null && clipboard.hasPrimaryClip() && clipboard.getPrimaryClip() != null && clipboard.getPrimaryClip().getItemCount() > 0) {
                CharSequence clipText = clipboard.getPrimaryClip().getItemAt(0).getText();
                if (clipText != null && clipText.length() > 0) {
                    String extracted = UrlAnalyzer.extractFirstUrlOrDomain(clipText.toString());
                    if (!extracted.isEmpty()) {
                        etUrlInput.setText(extracted);
                        Toast.makeText(this, "Link colado com sucesso!", Toast.LENGTH_SHORT).show();
                        startUrlAnalysis();
                        return;
                    }
                }
            }
            Toast.makeText(this, "Nenhum link ou texto encontrado na área de transferência.", Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(this, "Não foi possível acessar a área de transferência.", Toast.LENGTH_SHORT).show();
        }
    }

    /**
     * Inicia a análise técnica da URL / Domínio informada.
     */
    private void startUrlAnalysis() {
        String rawInput = etUrlInput.getText() != null ? etUrlInput.getText().toString().trim() : "";
        String input = UrlAnalyzer.extractFirstUrlOrDomain(rawInput);
        if (input.isEmpty()) {
            Toast.makeText(this, "Por favor, informe uma URL ou domínio para verificar.", Toast.LENGTH_SHORT).show();
            return;
        }

        if (!input.equals(rawInput)) {
            etUrlInput.setText(input);
        }

        clearResultAndAlerts();
        final long requestId = currentAnalysisId;

        showProgress("Analisando estrutura de URL, domínio e reputação online...");
        setInputControlsEnabled(false);

        executor.execute(() -> {
            if (requestId != currentAnalysisId) return;
            try {
                AnalysisResult result = UrlAnalyzer.analyzeUrl(MainActivity.this, input);
                if (requestId != currentAnalysisId) return;

                List<SourceStatus> initialOnline = OnlineSourcesChecker.getInitialOnlineSources(AnalysisResult.TargetType.URL_DOMAIN);
                for (SourceStatus ss : initialOnline) {
                    result.addOnlineSource(ss);
                }

                runOnUiThread(() -> {
                    if (requestId != currentAnalysisId) return;
                    displayResult(result);
                });

                List<SourceStatus> realOnline = OnlineSourcesChecker.performOnlineChecks(MainActivity.this, result, updatedStatus -> {
                    if (requestId != currentAnalysisId) return;
                    runOnUiThread(() -> {
                        if (requestId != currentAnalysisId) return;
                        updateOnlineSourceInResult(result, updatedStatus);
                        displayResult(result);
                    });
                });

                runOnUiThread(() -> {
                    if (requestId != currentAnalysisId) return;
                    result.getOnlineSources().clear();
                    for (SourceStatus ss : realOnline) {
                        result.addOnlineSource(ss);
                    }
                    displayResult(result);
                    hideProgress();
                    setInputControlsEnabled(true);
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    if (requestId != currentAnalysisId) return;
                    hideProgress();
                    setInputControlsEnabled(true);
                    Toast.makeText(MainActivity.this, "Falha na verificação online: " + e.getMessage(), Toast.LENGTH_SHORT).show();
                });
            }
        });
    }

    /**
     * Callback acionado ao selecionar um arquivo APK.
     */
    private void onApkSelected(Uri uri) {
        if (uri == null) return;

        clearResultAndAlerts();
        final long requestId = currentAnalysisId;

        String fileName = getFileNameFromUri(uri);

        if (!fileName.isEmpty()) {
            String lowerName = fileName.toLowerCase(Locale.US);
            if (!lowerName.endsWith(".apk") && !isApkMimeType(uri)) {
                showInvalidApkAlert(fileName);
                return;
            }
        }

        // 1. CHECAGEM DE TAMANHO COM BLOQUEIO IMEDIATO PRÉ-LEITURA (> 250 MB)
        long fileSize = FileSizeUtil.getUriFileSize(this, uri);
        if (FileSizeUtil.isExceedingSizeLimit(fileSize)) {
            showSizeBlockedAlert(fileSize);
            showSizeBlockedDialog(fileSize);
            return;
        }

        String progressMsg = String.format(Locale.getDefault(), "Processando hash SHA-256 e permissões do APK (%s)...", FileSizeUtil.formatFileSize(fileSize));
        showProgress(progressMsg);
        setInputControlsEnabled(false);

        executor.execute(() -> {
            if (requestId != currentAnalysisId) return;
            try {
                AnalysisResult result = ApkAnalyzer.analyzeApk(MainActivity.this, uri, fileName);
                runOnUiThread(() -> {
                    if (requestId != currentAnalysisId) return;
                    displayResult(result);
                    hideProgress();
                    setInputControlsEnabled(true);
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    if (requestId != currentAnalysisId) return;
                    hideProgress();
                    setInputControlsEnabled(true);
                    Toast.makeText(MainActivity.this, "Falha na verificação do APK: " + e.getMessage(), Toast.LENGTH_SHORT).show();
                });
            }
        });
    }

    private void setInputControlsEnabled(boolean enabled) {
        if (btnAnalyzeUrl != null) btnAnalyzeUrl.setEnabled(enabled);
        if (btnPasteUrl != null) btnPasteUrl.setEnabled(enabled);
        if (btnSelectApk != null) btnSelectApk.setEnabled(enabled);
    }

    private void updateOnlineSourceInResult(AnalysisResult result, SourceStatus updated) {
        if (result == null || updated == null) return;
        List<SourceStatus> list = result.getOnlineSources();
        boolean replaced = false;
        for (int i = 0; i < list.size(); i++) {
            String existingName = list.get(i).getSourceName();
            String updatedName = updated.getSourceName();
            if (existingName.equals(updatedName)
                    || (updatedName.contains("Google Safe Browsing") && existingName.contains("Google Safe Browsing"))
                    || (updatedName.contains("URLhaus") && existingName.contains("URLhaus"))
                    || (updatedName.contains("OpenPhish") && existingName.contains("OpenPhish"))
                    || (updatedName.contains("Servidor Central") && existingName.contains("Servidor Central"))) {
                list.set(i, updated);
                replaced = true;
                break;
            }
        }
        if (!replaced) {
            list.add(updated);
        }
        if (updated.getStatusType() == SourceStatus.StatusType.CONSULTED_THREAT) {
            result.setRiskLevel(RiskLevel.RED);
            result.setCategory(AnalysisResult.Category.GOLPE_FRAUDE_MALWARE);
            result.addTechnicalEvidence("CONSULTA ONLINE CONFIRMADA: " + updated.getSourceName() + " identificou presença em lista ativa de ameaças!");
        }
    }

    private boolean isApkMimeType(Uri uri) {
        if (uri == null) return false;
        try {
            String type = getContentResolver().getType(uri);
            if (type != null && type.toLowerCase(Locale.US).contains("vnd.android.package-archive")) {
                return true;
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    private void showInvalidApkAlert(String fileName) {
        clearResultAndAlerts();
        cardSizeBlocked.setVisibility(View.VISIBLE);
        String msg = String.format(Locale.getDefault(),
                "O arquivo selecionado ('%s') não possui formato APK válido do Android. Por favor, selecione um instalador de aplicativo com extensão .apk.",
                fileName);
        tvSizeBlockedMessage.setText(msg);
        new AlertDialog.Builder(this)
                .setTitle("Arquivo Inválido")
                .setMessage(msg)
                .setPositiveButton("Compreendido", (dialog, which) -> dialog.dismiss())
                .setCancelable(true)
                .show();
    }

    private void showSizeBlockedAlert(long fileSize) {
        clearResultAndAlerts();
        cardSizeBlocked.setVisibility(View.VISIBLE);
        String formattedSize = FileSizeUtil.formatFileSize(fileSize);
        String message = String.format(Locale.getDefault(),
                "O arquivo selecionado possui %s, ultrapassando o limite estrito de segurança de 250 MB (262.144.000 bytes). A leitura foi interrompida imediatamente para evitar estouro de memória e travamento do dispositivo.",
                formattedSize);
        tvSizeBlockedMessage.setText(message);
    }

    private void showSizeBlockedDialog(long fileSize) {
        String formattedSize = FileSizeUtil.formatFileSize(fileSize);
        String dialogMsg = String.format(Locale.getDefault(),
                "O arquivo selecionado possui %s, ultrapassando o limite máximo de segurança de 250 MB (262.144.000 bytes).\n\nPara evitar travamentos e consumo excessivo de memória, o sistema bloqueou a leitura antes da abertura do pacote.",
                formattedSize);
        new AlertDialog.Builder(this)
                .setTitle("Arquivo Bloqueado (> 250 MB)")
                .setMessage(dialogMsg)
                .setPositiveButton("Compreendido", (dialog, which) -> dialog.dismiss())
                .setCancelable(true)
                .show();
    }

    /**
     * Resolução centralizada do estado final de exibição na UI (nível de risco, cores, títulos, veredito, orientações e observações).
     */
    public static class UiDisplayState {
        public final RiskLevel riskLevel;
        public final int bgResId;
        public final int borderResId;
        public final int textResId;
        public final String bannerTitle;
        public final String verdictText;
        public final String explanationFullText;
        public final String adPollutionNote;
        public final boolean hasAdPollution;

        public UiDisplayState(RiskLevel riskLevel, int bgResId, int borderResId, int textResId,
                              String bannerTitle, String verdictText, String explanationFullText,
                              String adPollutionNote, boolean hasAdPollution) {
            this.riskLevel = riskLevel;
            this.bgResId = bgResId;
            this.borderResId = borderResId;
            this.textResId = textResId;
            this.bannerTitle = bannerTitle;
            this.verdictText = verdictText;
            this.explanationFullText = explanationFullText;
            this.adPollutionNote = adPollutionNote;
            this.hasAdPollution = hasAdPollution;
        }
    }

    public static UiDisplayState resolveUiDisplayState(Context context, AnalysisResult result) {
        if (result == null) return null;

        RiskLevel level = result.getRiskLevel();
        if (level == null) level = RiskLevel.GREEN;

        int bgResId;
        int borderResId;
        int textResId;
        String verdictText;

        switch (level) {
            case RED:
                bgResId = R.color.alert_red_bg;
                borderResId = R.color.alert_red_border;
                textResId = R.color.alert_red_text;
                if (result.getTargetType() == AnalysisResult.TargetType.URL_DOMAIN) {
                    verdictText = "🔴 PERIGO DE GOLPE OU FRAUDE: Foram encontrados sinais fortes de risco ou fraude no endereço!\n\n" +
                                  "Orientação prática: NÃO abra este site/link e NÃO informe senhas, CPF ou dados pessoais.";
                } else {
                    verdictText = "🔴 PERIGO / MOD OU APLICATIVO ADULTERADO: Foram encontrados sinais graves de alteração ou risco no arquivo!\n\n" +
                                  "Orientação prática: NÃO instale este arquivo no seu dispositivo Android e NÃO conceda permissões sensíveis.";
                }
                break;
            case YELLOW:
                bgResId = R.color.alert_yellow_bg;
                borderResId = R.color.alert_yellow_border;
                textResId = R.color.alert_yellow_text;
                if (result.getTargetType() == AnalysisResult.TargetType.URL_DOMAIN) {
                    verdictText = "🟡 ATENÇÃO E CUIDADO: Não foi possível confirmar a segurança total deste endereço!\n\n" +
                                  "Orientação prática: Este endereço possui características atípicas ou atalhos que exigem atenção. Desconfie e só continue se tiver certeza de que o site é oficial.";
                } else {
                    verdictText = "🟡 ATENÇÃO E CUIDADO: O aplicativo solicita permissões sensíveis ou possui configurações de risco!\n\n" +
                                  "Orientação prática: O pacote inspecionado solicita permissões delicadas (como sobreposição de tela ou acessibilidade). Verifique se você realmente confia na fonte antes de instalar.";
                }
                break;
            case GREEN:
            default:
                bgResId = R.color.alert_green_bg;
                borderResId = R.color.alert_green_border;
                textResId = R.color.alert_green_text;
                if (result.getTargetType() == AnalysisResult.TargetType.URL_DOMAIN) {
                    verdictText = "🟢 PARECE SEGURO AGORA, MAS MANTENHA A CAUTELA!\n\n" +
                                  "Orientação prática: Nenhum sinal conhecido de golpe foi encontrado nesta verificação preventiva. Ainda assim, confira sempre se o site é oficial antes de informar seus dados.";
                } else {
                    verdictText = "🟢 ESTRUTURA NORMAL / NENHUMA AMEAÇA DETECTADA NO APK!\n\n" +
                                  "Orientação prática: O arquivo APK possui tamanho seguro, assinatura digital reconhecida e permissões padrão. Ainda assim, instale apenas arquivos originados de fontes confiáveis.";
                }
                break;
        }

        String disclaimerNote = "\n\n⚠️ Nota de Cautela: Esta verificação é uma ferramenta preventiva e educativa de apoio. Nenhuma análise heurística garante proteção 100% infalível. Confirme sempre transações e dados nos canais oficiais de atendimento.";

        String explanationFullText;
        if (result.getTargetType() == AnalysisResult.TargetType.APK_FILE) {
            explanationFullText = result.getExplanationBody() +
                    "\n\n📱 Inspeção realizada 100% no seu aparelho (offline), sem enviar o arquivo para a internet." +
                    disclaimerNote;
        } else {
            explanationFullText = result.getExplanationBody() + disclaimerNote;
        }

        String adNote = result.getAdPollutionObservation();
        boolean hasAd = result.hasAdPollutionObservation();

        return new UiDisplayState(level, bgResId, borderResId, textResId, level.getTitle(), verdictText, explanationFullText, adNote, hasAd);
    }

    /**
     * Renderiza o resultado da análise técnica na tela com resolução centralizada do estado de UI.
     * NUNCA exibe dois cards ou banners de alertas principais simultâneos.
     */
    private void displayResult(AnalysisResult result) {
        if (result == null) return;
        this.lastResult = result;

        // Oculta o card de bloqueio por tamanho para evitar múltiplos cards principais de alerta simultâneos
        if (cardSizeBlocked != null) cardSizeBlocked.setVisibility(View.GONE);

        UiDisplayState uiState = resolveUiDisplayState(this, result);
        if (uiState == null) return;

        cardResultContainer.setVisibility(View.VISIBLE);

        int bgColor = ContextCompat.getColor(this, uiState.bgResId);
        int borderColor = ContextCompat.getColor(this, uiState.borderResId);
        int textColor = ContextCompat.getColor(this, uiState.textResId);

        // Estilização dinâmica do Banner Header do Alerta
        layoutAlertBannerHeader.setBackgroundColor(bgColor);
        cardResultContainer.setStrokeColor(borderColor);
        tvAlertBannerTitle.setText(uiState.bannerTitle);
        tvAlertBannerTitle.setTextColor(textColor);

        // Veredito simples e exato no topo do alerta para leitura acessível e clara
        tvAlertBannerSubtitle.setText(uiState.verdictText);
        tvAlertBannerSubtitle.setTextColor(textColor);

        tvExplanationText.setText(uiState.explanationFullText);

        if (tvAdPollutionObservation != null) {
            if (result.getRiskLevel() == RiskLevel.YELLOW && uiState.hasAdPollution && uiState.adPollutionNote != null && !uiState.adPollutionNote.trim().isEmpty()) {
                tvAdPollutionObservation.setText(uiState.adPollutionNote);
                tvAdPollutionObservation.setVisibility(View.VISIBLE);
            } else {
                tvAdPollutionObservation.setText("");
                tvAdPollutionObservation.setVisibility(View.GONE);
            }
        }

        // Preenche a seção de Detalhes Técnicos organizada em 3 grupos
        populateTechnicalGroups(result);

        // Rola suavemente até o cartão de resultado apenas na primeira exibição da análise (evitando saltos durante atualizações assíncronas)
        if (lastDisplayedRequestId != currentAnalysisId) {
            lastDisplayedRequestId = currentAnalysisId;
            if (mainScroll != null && cardResultContainer != null) {
                mainScroll.post(() -> mainScroll.smoothScrollTo(0, cardResultContainer.getTop()));
            }
        }
    }

    /**
     * Preenche os 3 grupos de evidências técnicas na seção recolhível com destaques visuais em HTML.
     */
    private void populateTechnicalGroups(AnalysisResult result) {
        if (result == null) return;

        Set<String> categorizedEvidences = new HashSet<>();

        // GRUPO 1: REDE E DNS
        StringBuilder netHtmlSb = new StringBuilder();
        if (result.getTargetType() == AnalysisResult.TargetType.URL_DOMAIN) {
            String domain = result.getNormalizedDomain() != null ? result.getNormalizedDomain() : result.getTargetName();
            netHtmlSb.append("• <b>Domínio analisado:</b> ").append(domain).append("<br>");
        } else {
            netHtmlSb.append("• <b>Alvo:</b> Arquivo APK Local<br>");
        }
        boolean hasNetEvidences = false;
        if (result.getTechnicalEvidences() != null) {
            for (String ev : result.getTechnicalEvidences()) {
                if (ev == null) continue;
                String evLower = ev.toLowerCase(Locale.US);
                if (evLower.contains("conexão") || evLower.contains("dns") || evLower.contains("https") ||
                        evLower.contains("http") || evLower.contains("ip") || evLower.contains("punycode") ||
                        evLower.contains("rede") || evLower.contains("timeout") || evLower.contains("servidor") ||
                        evLower.contains("unknownhostexception")) {
                    netHtmlSb.append("• ").append(formatEvidenceHtml(ev)).append("<br>");
                    hasNetEvidences = true;
                    categorizedEvidences.add(ev);
                }
            }
        }
        if (!hasNetEvidences) {
            netHtmlSb.append("• Teste de resolução DNS e conectividade sem ressalvas críticas de rede.<br>");
        }
        if (tvEvidencesNetworkDns != null) {
            tvEvidencesNetworkDns.setText(HtmlCompat.fromHtml(netHtmlSb.toString().trim(), HtmlCompat.FROM_HTML_MODE_LEGACY));
        }

        // GRUPO 2: REPUTAÇÃO E FONTES
        StringBuilder repHtmlSb = new StringBuilder();
        if (result.getTargetType() == AnalysisResult.TargetType.URL_DOMAIN) {
            repHtmlSb.append("<b><font color=\"#004D40\">[FONTES ONLINE CHECADAS]</font></b><br>");
            if (result.getOnlineSources() != null && !result.getOnlineSources().isEmpty()) {
                for (SourceStatus ss : result.getOnlineSources()) {
                    repHtmlSb.append(ss.getFormattedHtmlText()).append("<br>");
                }
            } else {
                repHtmlSb.append("• Nenhuma fonte online consultada.<br>");
            }
            repHtmlSb.append("<br>");
        }

        repHtmlSb.append("<b><font color=\"#311B92\">[FONTES OFFLINE / BASES DE REFERÊNCIA LOCAIS]</font></b><br>");
        repHtmlSb.append("<i>(Nota: Fontes e órgãos representam critérios locais de referência, não consulta externa ao vivo)</i><br>");
        if (result.getOfflineSources() != null && !result.getOfflineSources().isEmpty()) {
            for (SourceStatus ss : result.getOfflineSources()) {
                repHtmlSb.append(ss.getFormattedHtmlText()).append("<br>");
            }
        } else {
            repHtmlSb.append("• Nenhuma fonte de referência registrada.<br>");
        }
        if (tvEvidencesReputation != null) {
            tvEvidencesReputation.setText(HtmlCompat.fromHtml(repHtmlSb.toString().trim(), HtmlCompat.FROM_HTML_MODE_LEGACY));
        }

        // GRUPO 3: PACOTE APK
        StringBuilder apkHtmlSb = new StringBuilder();
        if (result.getTargetType() == AnalysisResult.TargetType.APK_FILE) {
            apkHtmlSb.append("• <b>Nome do arquivo:</b> ").append(result.getTargetName()).append("<br>");
            if (result.isSizeBlocked()) {
                apkHtmlSb.append("• <b><font color=\"#B71C1C\">BLOQUEIO PRÉ-LEITURA (> 250 MB):</font></b> Arquivo excede o limite estrito de 250 MB (262.144.000 bytes).<br>");
            } else {
                apkHtmlSb.append("• <b>Tamanho:</b> ").append(FileSizeUtil.formatFileSize(result.getFileSize())).append(" (Limite max: 250 MB)<br>");
            }
            if (result.getSha256Hash() != null) {
                apkHtmlSb.append("• <b>SHA-256:</b> ").append(result.getSha256Hash()).append("<br>");
            }
            if (result.getPackageName() != null) {
                apkHtmlSb.append("• <b>Pacote:</b> ").append(result.getPackageName()).append("<br>");
            }
            if (result.getVersionName() != null) {
                apkHtmlSb.append("• <b>Versão:</b> ").append(result.getVersionName()).append("<br>");
            }
            boolean hasApkEvidences = false;
            if (result.getTechnicalEvidences() != null) {
                Set<String> seenApkEvidences = new HashSet<>();
                for (String ev : result.getTechnicalEvidences()) {
                    if (ev == null) continue;
                    // Evita duplicação de cabeçalhos do pacote (SHA-256, Pacote, Versão, Rótulo já formatados acima)
                    if (ev.startsWith("SHA-256:") || ev.startsWith("Nome do Pacote:") || ev.startsWith("Versão do App:") || ev.startsWith("Rótulo do App:")) {
                        continue;
                    }
                    // Evita duplicação de evidências já exibidas no Grupo 1 (Rede e DNS) ou duplicadas no mesmo grupo
                    if (categorizedEvidences.contains(ev) || seenApkEvidences.contains(ev)) {
                        continue;
                    }
                    seenApkEvidences.add(ev);
                    apkHtmlSb.append("• ").append(formatEvidenceHtml(ev)).append("<br>");
                    hasApkEvidences = true;
                }
            }
            if (!hasApkEvidences && !result.isSizeBlocked()) {
                apkHtmlSb.append("• Permissões padrão, sem solicitação de sobreposição/acessibilidade, e sem indícios de MOD/impostor/chave debug.<br>");
            }
        } else {
            apkHtmlSb.append("• Não aplicável (Análise de URL/Domínio web).<br>");
        }
        if (tvEvidencesApkPackage != null) {
            tvEvidencesApkPackage.setText(HtmlCompat.fromHtml(apkHtmlSb.toString().trim(), HtmlCompat.FROM_HTML_MODE_LEGACY));
        }

        // Atualização dos campos de compatibilidade interna
        if (tvTechnicalEvidences != null) {
            StringBuilder evSb = new StringBuilder();
            if (result.getTechnicalEvidences() != null && !result.getTechnicalEvidences().isEmpty()) {
                Set<String> seenInternalEv = new HashSet<>();
                for (String ev : result.getTechnicalEvidences()) {
                    if (ev != null && seenInternalEv.add(ev)) {
                        evSb.append("• ").append(ev).append("\n");
                    }
                }
            }
            tvTechnicalEvidences.setText(evSb.toString().trim());
        }
        if (tvOfflineSourcesBlock != null && result.getOfflineSources() != null) {
            StringBuilder offSb = new StringBuilder();
            for (SourceStatus ss : result.getOfflineSources()) {
                offSb.append(ss.getFormattedText()).append("\n");
            }
            tvOfflineSourcesBlock.setText(offSb.toString().trim());
        }
        if (tvOnlineSourcesBlock != null && result.getOnlineSources() != null) {
            StringBuilder onSb = new StringBuilder();
            for (SourceStatus ss : result.getOnlineSources()) {
                onSb.append(ss.getFormattedText()).append("\n");
            }
            tvOnlineSourcesBlock.setText(onSb.toString().trim());
        }
    }

    private String formatEvidenceHtml(String evidence) {
        if (evidence == null) return "";
        int colonIdx = evidence.indexOf(':');
        if (colonIdx > 0 && colonIdx < 45) {
            String prefix = evidence.substring(0, colonIdx + 1);
            String rest = evidence.substring(colonIdx + 1);
            String prefixUpper = prefix.toUpperCase(Locale.US);
            if (prefixUpper.contains("CRÍTICO") || prefixUpper.contains("PERIGO") || prefixUpper.contains("GOLPE") || prefixUpper.contains("ADULTERAÇÃO") || prefixUpper.contains("IMPOSTOR") || prefixUpper.contains("COMBINAÇÃO TÓXICA") || prefixUpper.contains("ESTRUTURA/ASSINATURA") || prefixUpper.contains("ANOMALIA ZIP") || prefixUpper.contains("CARGA MASCARADA") || prefixUpper.contains("CRUZAMENTO OFFLINE")) {
                return "<b><font color=\"#B71C1C\">" + prefix + "</font></b>" + rest;
            } else if (prefixUpper.contains("ATENÇÃO") || prefixUpper.contains("SUSPEITO") || prefixUpper.contains("PERMISSÃO") || prefixUpper.contains("CHAVE FRACA") || prefixUpper.contains("ENGENHARIA SOCIAL") || prefixUpper.contains("ALGORITMO") || prefixUpper.contains("CERTIFICADO") || prefixUpper.contains("ESQUEMA") || prefixUpper.contains("CARGA OCULTA") || prefixUpper.contains("PROTEÇÃO/PACKER") || prefixUpper.contains("BIBLIOTECA") || prefixUpper.contains("SEGURANÇA DE REDE") || prefixUpper.contains("CONFIGURAÇÃO DE MANIFESTO") || prefixUpper.contains("VERSÃO ALVO") || prefixUpper.contains("COMPONENTES EXPORTADOS") || prefixUpper.contains("RECEIVERS") || prefixUpper.contains("EXTRAÇÃO DE URL") || prefixUpper.contains("EXTRAÇÃO DE IP") || prefixUpper.contains("CARREGAMENTO DINÂMICO") || prefixUpper.contains("EXECUÇÃO DE COMANDOS")) {
                return "<b><font color=\"#E65100\">" + prefix + "</font></b>" + rest;
            } else {
                return "<b>" + prefix + "</b>" + rest;
            }
        }
        return evidence;
    }

    /**
     * Sanitização unificada de texto simples (text/plain) para remover caracteres de controle invisíveis/não imprimíveis,
     * preservando quebras de linha e espaços normais.
     */
    public static String sanitizePlaintext(String input) {
        if (input == null || input.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '\n' || c == '\r' || c == '\t' || (c >= 32 && c != 127 && c != 0xFEFF && (c < 0x200B || c > 0x200D))) {
                sb.append(c);
            }
        }
        return sb.toString().trim();
    }

    /**
     * Monta o resumo humano e objetivo do diagnóstico para ser reutilizado tanto em "Copiar diagnóstico" quanto em "Compartilhar resultado".
     */
    private String getDiagnosticSummaryText() {
        if (lastResult == null) return null;

        StringBuilder sb = new StringBuilder();
        sb.append("=== ESSE APP OU SITE É SEGURO? - DIAGNÓSTICO ===\n");
        sb.append("• Alvo analisado: ").append(lastResult.getTargetName()).append("\n");
        sb.append("• Nível de alerta: ").append(lastResult.getRiskLevel().getTitle()).append("\n");

        String expTitle = lastResult.getExplanationTitle() != null ? lastResult.getExplanationTitle().toUpperCase(Locale.US) : "";
        if (lastResult.getTargetType() == AnalysisResult.TargetType.URL_DOMAIN) {
            switch (lastResult.getRiskLevel()) {
                case RED:
                    sb.append("• Motivo principal: PERIGO DE GOLPE OU FRAUDE DETECTADO - Foram encontrados sinais fortes de fraude, imitação de marca ou phishing no endereço. NÃO abra este site/link e NÃO informe senhas, CPF ou dados pessoais.\n");
                    break;
                case YELLOW:
                    sb.append("• Motivo principal: ATENÇÃO E CUIDADO - O endereço informado possui características atípicas ou que exigem atenção (ex: encurtador de link ou subdomínio não reconhecido). Desconfie e confirme se o site é oficial.\n");
                    break;
                case GREEN:
                default:
                    sb.append("• Motivo principal: PARECE SEGURO AGORA - Nenhum sinal conhecido de golpe ou anomalia crítica foi encontrado nesta verificação preventiva do endereço.\n");
                    break;
            }
        } else {
            switch (lastResult.getRiskLevel()) {
                case RED:
                    if (expTitle.contains("MODIFICADO") || expTitle.contains("ADULTERADO") || expTitle.contains("MOD")) {
                        sb.append("• Motivo principal: APLICATIVO MODIFICADO (MOD) OU ADULTERADO - Foi identificada alteração estrutural, assinatura não oficial ou marca falsificada no pacote. Trata-se de app adulterado com alto risco à segurança.\n");
                    } else {
                        sb.append("• Motivo principal: PERIGO DE GOLPE / RISCO CRÍTICO NO APK - Foram encontrados sinais graves de risco ou fraude no pacote do aplicativo. NÃO instale este arquivo.\n");
                    }
                    break;
                case YELLOW:
                    if (expTitle.contains("PERMISSÕES") || expTitle.contains("SENSÍVEIS")) {
                        sb.append("• Motivo principal: PERMISSÕES SENSÍVEIS OU CONFIGURAÇÃO ATÍPICA - O aplicativo solicita permissões delicadas (sobreposição de tela, acessibilidade, etc.). Exige atenção do usuário antes de instalar.\n");
                    } else {
                        sb.append("• Motivo principal: ATENÇÃO E CUIDADO - Não foi possível confirmar segurança total do arquivo APK ou este recurso exige atenção do usuário.\n");
                    }
                    break;
                case GREEN:
                default:
                    sb.append("• Motivo principal: ESTRUTURA NORMAL - O arquivo APK possui tamanho dentro do limite seguro, assinatura digital reconhecida e permissões padrão.\n");
                    break;
            }
        }

        if (lastResult.getExplanationBody() != null && !lastResult.getExplanationBody().isEmpty()) {
            sb.append("\nOrientação prática: ").append(lastResult.getExplanationBody()).append("\n");
        }

        if (lastResult.hasAdPollutionObservation()) {
            sb.append("\n").append(lastResult.getAdPollutionObservation()).append("\n");
        }

        sb.append("\n");

        if (tvEvidencesNetworkDns != null && tvEvidencesNetworkDns.getText() != null && tvEvidencesNetworkDns.getText().length() > 0) {
            sb.append("--- REDE E DNS ---\n").append(tvEvidencesNetworkDns.getText()).append("\n\n");
        }
        if (tvEvidencesReputation != null && tvEvidencesReputation.getText() != null && tvEvidencesReputation.getText().length() > 0) {
            sb.append("--- REPUTAÇÃO E FONTES ---\n").append(tvEvidencesReputation.getText()).append("\n\n");
        }
        if (lastResult.getTargetType() == AnalysisResult.TargetType.APK_FILE) {
            if (tvEvidencesApkPackage != null && tvEvidencesApkPackage.getText() != null && tvEvidencesApkPackage.getText().length() > 0) {
                sb.append("--- PACOTE APK ---\n").append(tvEvidencesApkPackage.getText()).append("\n\n");
            }
        }

        if (lastResult.getTargetType() == AnalysisResult.TargetType.URL_DOMAIN) {
            sb.append("⚠️ Cautela para links: Antes de clicar ou fornecer dados em links compartilhados, verifique sempre se o endereço é realmente o oficial da instituição.\n\n");
        }

        sb.append("Gerado pelo aplicativo Esse APP ou Site é seguro?.");
        return sanitizePlaintext(sb.toString());
    }

    /**
     * Copia o diagnóstico estruturado completo para a Área de Transferência.
     */
    private void copyDiagnosticToClipboard() {
        String diagnosticText = getDiagnosticSummaryText();
        if (diagnosticText == null || diagnosticText.trim().isEmpty()) {
            Toast.makeText(this, "Nenhum resultado de análise para copiar.", Toast.LENGTH_SHORT).show();
            return;
        }

        try {
            ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (clipboard != null) {
                ClipData clip = ClipData.newPlainText("Diagnóstico de Segurança", diagnosticText);
                clipboard.setPrimaryClip(clip);
                Toast.makeText(this, "Diagnóstico copiado para a área de transferência!", Toast.LENGTH_SHORT).show();
            }
        } catch (Exception e) {
            Toast.makeText(this, "Erro ao copiar diagnóstico.", Toast.LENGTH_SHORT).show();
        }
    }

    /**
     * Dispara o Intent de compartilhamento (Intent.ACTION_SEND) com o resumo textual legível do diagnóstico.
     */
    private void shareDiagnosticResult() {
        long currentClickTime = SystemClock.elapsedRealtime();
        if (currentClickTime - lastShareClickTime < 1000) {
            return;
        }
        lastShareClickTime = currentClickTime;

        String diagnosticText = getDiagnosticSummaryText();
        if (diagnosticText == null || diagnosticText.trim().isEmpty()) {
            Toast.makeText(this, getString(R.string.no_result_to_share), Toast.LENGTH_SHORT).show();
            return;
        }

        try {
            Intent sendIntent = new Intent();
            sendIntent.setAction(Intent.ACTION_SEND);
            sendIntent.putExtra(Intent.EXTRA_SUBJECT, "Diagnóstico de Segurança - Esse APP ou Site é seguro?");
            sendIntent.putExtra(Intent.EXTRA_TEXT, diagnosticText);
            sendIntent.setType("text/plain");

            Intent chooserIntent = Intent.createChooser(sendIntent, getString(R.string.share_chooser_title));
            startActivity(chooserIntent);
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, getString(R.string.share_error), Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(this, getString(R.string.share_error), Toast.LENGTH_SHORT).show();
        }
    }

    private void clearResultAndAlerts() {
        currentAnalysisId++;
        lastResult = null;
        if (cardSizeBlocked != null) cardSizeBlocked.setVisibility(View.GONE);
        if (cardResultContainer != null) cardResultContainer.setVisibility(View.GONE);

        if (tvAlertBannerTitle != null) tvAlertBannerTitle.setText("");
        if (tvAlertBannerSubtitle != null) tvAlertBannerSubtitle.setText("");
        if (tvExplanationText != null) tvExplanationText.setText("");
        if (tvAdPollutionObservation != null) {
            tvAdPollutionObservation.setText("");
            tvAdPollutionObservation.setVisibility(View.GONE);
        }
        if (tvTechnicalEvidences != null) tvTechnicalEvidences.setText("");
        if (tvOfflineSourcesBlock != null) tvOfflineSourcesBlock.setText("");
        if (tvOnlineSourcesBlock != null) tvOnlineSourcesBlock.setText("");
        if (tvSizeBlockedMessage != null) tvSizeBlockedMessage.setText("");

        if (tvEvidencesNetworkDns != null) tvEvidencesNetworkDns.setText("");
        if (tvEvidencesReputation != null) tvEvidencesReputation.setText("");
        if (tvEvidencesApkPackage != null) tvEvidencesApkPackage.setText("");

        if (layoutTechnicalDetails != null) layoutTechnicalDetails.setVisibility(View.GONE);
        if (btnToggleTechnicalDetails != null) {
            btnToggleTechnicalDetails.setText("Ver detalhes técnicos");
        }
    }

    private void showProgress(String message) {
        layoutProgress.setVisibility(View.VISIBLE);
        tvProgressText.setText(message);
        if (mainScroll != null && layoutProgress != null) {
            mainScroll.post(() -> mainScroll.smoothScrollTo(0, layoutProgress.getTop()));
        }
    }

    private void hideProgress() {
        layoutProgress.setVisibility(View.GONE);
    }

    private void openExternalUrl(String urlStr) {
        if (urlStr == null || urlStr.trim().isEmpty()) return;
        String trimmed = urlStr.trim();
        if (!ThreatBulletinSecurityValidator.isValidHttpsUrl(trimmed)) {
            Toast.makeText(this, "URL externa inválida ou não suportada.", Toast.LENGTH_SHORT).show();
            return;
        }
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(trimmed));
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(intent);
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, "Nenhum aplicativo ou navegador disponível para abrir o link.", Toast.LENGTH_SHORT).show();
        } catch (SecurityException e) {
            Toast.makeText(this, "Não foi possível abrir o link por restrição de segurança.", Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(this, "Não foi possível abrir a URL solicitada.", Toast.LENGTH_SHORT).show();
        }
    }

    private void loadHttpsImageToImageView(String imageUrl, ImageView imageView) {
        if (imageView == null) return;
        if (imageUrl == null || !ThreatBulletinSecurityValidator.isValidHttpsUrl(imageUrl)) {
            imageView.setVisibility(View.GONE);
            return;
        }

        executor.execute(() -> {
            try {
                URL url = new URL(imageUrl.trim());
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(5000);
                conn.setReadTimeout(5000);
                conn.setUseCaches(true);
                conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
                int responseCode = conn.getResponseCode();
                if (responseCode == 200) {
                    try (InputStream is = conn.getInputStream()) {
                        Bitmap bitmap = BitmapFactory.decodeStream(is);
                        if (bitmap != null) {
                            mainHandler.post(() -> {
                                imageView.setImageBitmap(bitmap);
                                imageView.setVisibility(View.VISIBLE);
                            });
                        }
                    }
                }
                conn.disconnect();
            } catch (Exception ignored) {
                // Silenciosamente falha se houver erro ao carregar imagem
            }
        });
    }

    private void loadHttpsVideoThumbnailToImageView(String imageUrl, ImageView imageView, View fallbackView) {
        if (imageView == null) return;
        if (imageUrl == null || !ThreatBulletinSecurityValidator.isValidHttpsUrl(imageUrl)) {
            mainHandler.post(() -> {
                imageView.setVisibility(View.GONE);
                if (fallbackView != null) fallbackView.setVisibility(View.VISIBLE);
            });
            return;
        }

        executor.execute(() -> {
            try {
                URL url = new URL(imageUrl.trim());
                HttpURLConnection conn = (HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(5000);
                conn.setReadTimeout(5000);
                conn.setUseCaches(true);
                conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
                int responseCode = conn.getResponseCode();
                if (responseCode == 200) {
                    try (InputStream is = conn.getInputStream()) {
                        Bitmap bitmap = BitmapFactory.decodeStream(is);
                        if (bitmap != null) {
                            mainHandler.post(() -> {
                                imageView.setImageBitmap(bitmap);
                                imageView.setVisibility(View.VISIBLE);
                            });
                            conn.disconnect();
                            return;
                        }
                    }
                }
                conn.disconnect();
            } catch (Exception ignored) {
            }
            mainHandler.post(() -> {
                imageView.setVisibility(View.GONE);
                if (fallbackView != null) fallbackView.setVisibility(View.VISIBLE);
            });
        });
    }

    private String getFileNameFromUri(Uri uri) {
        if (uri == null) return "arquivo.apk";

        String scheme = uri.getScheme();
        if ("content".equalsIgnoreCase(scheme)) {
            try (Cursor cursor = getContentResolver().query(uri, null, null, null, null)) {
                if (cursor != null && cursor.moveToFirst()) {
                    int nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                    if (nameIndex != -1) {
                        String name = cursor.getString(nameIndex);
                        if (name != null && !name.isEmpty()) {
                            return name;
                        }
                    }
                }
            } catch (Exception ignored) {
            }
        } else if ("file".equalsIgnoreCase(scheme)) {
            String path = uri.getPath();
            if (path != null) {
                return new File(path).getName();
            }
        }
        return "arquivo.apk";
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        BulletinSyncManager.setOnBulletinUpdatedListener(null);
        executor.shutdown();
    }

    public static class NoticeInfo {
        public String id;
        public boolean active;
        public String startsAt;
        public String message;
    }

    private void fetchAppNotice() {
        executor.execute(() -> {
            BulletinSyncManager.performSync(MainActivity.this);
            mainHandler.post(this::loadAndDisplayActiveBulletin);
        });
    }

    private void loadAndDisplayActiveBulletin() {
        if (cardBulletinContainer == null) return;

        executor.execute(() -> {
            try {
                BulletinDatabaseHelper dbHelper = new BulletinDatabaseHelper(this);
                long now = System.currentTimeMillis();
                ThreatBulletin bulletin = dbHelper.getActiveValidBulletin(now);

                if (bulletin == null) {
                    bulletin = new ThreatBulletin(
                        "bulletin_default_2026",
                        true,
                        null,
                        "Boletim Informativo",
                        "Atenção: Golpes do Pix, chamadas falsas de bancos e links falsos pelo WhatsApp estão em alta. O app realiza verificação de links e checagem local de APK (até 250 MB) sem enviar seus arquivos.",
                        "Recomendações importantes de segurança:\n" +
                        "1. NUNCA compartilhe códigos SMS, senhas ou tokens recebidos por telefone.\n" +
                        "2. Confirme o endereço completo de qualquer site bancário ou governamental antes de digitar seus dados.\n" +
                        "3. Instale apenas aplicativos de fontes oficiais ou analise APKs locais de até 250 MB com esta ferramenta preventiva.\n\n" +
                        "Canais e portais oficiais de utilidade pública: CERT.br (https://cert.br/) e Gov.br (https://www.gov.br/).",
                        "Ver recomendações oficiais",
                        "https://cert.br/",
                        null,
                        "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
                        null
                    );
                    dbHelper.insertOrUpdate(bulletin);
                }

                if (bulletin != null && bulletin.isValidAndActive(now)) {
                    final ThreatBulletin activeB = bulletin;
                    BulletinNotificationManager.postBulletinNotification(MainActivity.this, activeB, true);
                    SharedPreferences prefs = getSharedPreferences("app_prefs", Context.MODE_PRIVATE);
                    boolean isDismissed = prefs.getBoolean("bulletin_dismissed_" + activeB.getId(), false);
                    String dismissedSig = prefs.getString("bulletin_dismissed_sig_" + activeB.getId(), "");
                    if (!isDismissed || !activeB.getContentSignature().equals(dismissedSig)) {
                        mainHandler.post(() -> setupBulletinCard(activeB));
                    } else {
                        mainHandler.post(() -> cardBulletinContainer.setVisibility(View.GONE));
                    }
                } else {
                    mainHandler.post(() -> cardBulletinContainer.setVisibility(View.GONE));
                }
            } catch (Exception ignored) {
            }
        });
    }

    private void setupBulletinCard(ThreatBulletin bulletin) {
        if (bulletin == null || cardBulletinContainer == null) return;

        cardBulletinContainer.setVisibility(View.VISIBLE);

        // 1. Título do Boletim Informativo (Centralizado com margens laterais seguras)
        if (tvBulletinTitle != null) {
            tvBulletinTitle.setGravity(Gravity.CENTER);
            tvBulletinTitle.setTextAlignment(View.TEXT_ALIGNMENT_CENTER);
            String displayTitle = bulletin.getFormattedDisplayTitle();
            tvBulletinTitle.setText(sanitizePlaintext(displayTitle));
        }

        // 2. Resumo curto em linguagem simples
        if (tvBulletinSummary != null) {
            String sanitizedSummary = sanitizePlaintext(bulletin.getSummary());
            if (sanitizedSummary != null && !sanitizedSummary.trim().isEmpty()) {
                tvBulletinSummary.setText(sanitizedSummary);
                tvBulletinSummary.setVisibility(View.VISIBLE);
            } else {
                tvBulletinSummary.setVisibility(View.GONE);
            }
        }

        // 3. Conteúdo detalhado longo sanitizado
        if (tvBulletinContent != null) {
            String sanitizedContent = sanitizePlaintext(bulletin.getContent());
            if (sanitizedContent != null && !sanitizedContent.trim().isEmpty()) {
                tvBulletinContent.setText(sanitizedContent);
                tvBulletinContent.setVisibility(View.VISIBLE);
            } else {
                tvBulletinContent.setVisibility(View.GONE);
            }
        }

        // 4. Imagem ilustrativa opcional em https://
        String imageUrl = bulletin.getImageUrl();
        if (ivBulletinImage != null) {
            if (imageUrl != null && ThreatBulletinSecurityValidator.isValidHttpsUrl(imageUrl)) {
                ivBulletinImage.setVisibility(View.VISIBLE);
                loadHttpsImageToImageView(imageUrl, ivBulletinImage);
            } else {
                ivBulletinImage.setVisibility(View.GONE);
            }
        }

        // 5. Mídia de vídeo de plataforma autorizada (YouTube) com miniatura 16:9, fallback assíncrono e botões interativos
        String videoUrl = bulletin.getVideoUrl();
        String youtubeVideoId = bulletin.getYouTubeVideoId();
        String videoThumbUrl = bulletin.getYouTubeThumbnailUrl();

        boolean hasValidVideo = (videoUrl != null && ThreatBulletinSecurityValidator.isValidHttpsUrl(videoUrl) &&
                ThreatBulletinSecurityValidator.isAuthorizedVideoPlatform(videoUrl)) ||
                (youtubeVideoId != null && !youtubeVideoId.trim().isEmpty());

        if (layoutBulletinVideo != null) {
            if (hasValidVideo) {
                layoutBulletinVideo.setVisibility(View.VISIBLE);

                final String targetVideoUrl = (videoUrl != null && !videoUrl.trim().isEmpty())
                        ? videoUrl
                        : "https://www.youtube.com/watch?v=" + youtubeVideoId;

                View.OnClickListener openVideoListener = v -> openExternalUrl(targetVideoUrl);

                if (cardBulletinVideoThumbnail != null) {
                    cardBulletinVideoThumbnail.setOnClickListener(openVideoListener);
                }
                if (ivBulletinVideoThumbnail != null) {
                    ivBulletinVideoThumbnail.setOnClickListener(openVideoListener);
                }
                if (btnBulletinOpenVideo != null) {
                    btnBulletinOpenVideo.setOnClickListener(openVideoListener);
                }

                String thumbUrlToLoad = (videoThumbUrl != null && !videoThumbUrl.trim().isEmpty())
                        ? videoThumbUrl
                        : ThreatBulletinSecurityValidator.getYouTubeThumbnailUrl(targetVideoUrl);

                loadHttpsVideoThumbnailToImageView(thumbUrlToLoad, ivBulletinVideoThumbnail, layoutVideoFallbackBg);
            } else {
                layoutBulletinVideo.setVisibility(View.GONE);
            }
        }

        // 6. Botão de Ação Principal de alto contraste com link externo HTTPS
        if (btnBulletinAction != null) {
            String actionUrl = bulletin.getActionUrl();
            if (actionUrl != null && ThreatBulletinSecurityValidator.isValidHttpsUrl(actionUrl)) {
                btnBulletinAction.setVisibility(View.VISIBLE);
                btnBulletinAction.setText(sanitizePlaintext(bulletin.getButtonTitle()));
                btnBulletinAction.setOnClickListener(v -> openExternalUrl(actionUrl));
            } else {
                btnBulletinAction.setVisibility(View.GONE);
            }
        }

        // 7. Botão discreto para expandir/recolher detalhes internos
        if (btnBulletinToggleDetails != null && layoutBulletinDetails != null) {
            btnBulletinToggleDetails.setOnClickListener(v -> {
                if (layoutBulletinDetails.getVisibility() == View.VISIBLE) {
                    layoutBulletinDetails.setVisibility(View.GONE);
                    btnBulletinToggleDetails.setText("Ler detalhes completos ▾");
                } else {
                    layoutBulletinDetails.setVisibility(View.VISIBLE);
                    btnBulletinToggleDetails.setText("Ocultar detalhes ▲");
                }
            });
        }

        // Botão interativo de destaque com título centrado em "Boletim Informativo", permitindo abrir/expandir e fechar/recolher livremente
        // sem poluir a tela nem bloquear o campo de URL ou o botão de APK.
        Runnable toggleExpandCollapse = () -> {
            if (layoutBulletinBody != null) {
                if (layoutBulletinBody.getVisibility() == View.VISIBLE) {
                    layoutBulletinBody.setVisibility(View.GONE);
                    if (btnBulletinClose != null) {
                        btnBulletinClose.setText("Abrir ▾");
                    }
                } else {
                    layoutBulletinBody.setVisibility(View.VISIBLE);
                    if (btnBulletinClose != null) {
                        btnBulletinClose.setText("Fechar ✕");
                    }
                }
            }
        };

        if (layoutBulletinHeader != null) {
            layoutBulletinHeader.setOnClickListener(v -> toggleExpandCollapse.run());
        }

        if (btnBulletinClose != null) {
            btnBulletinClose.setText(layoutBulletinBody != null && layoutBulletinBody.getVisibility() == View.VISIBLE ? "Fechar ✕" : "Abrir ▾");
            btnBulletinClose.setOnClickListener(v -> toggleExpandCollapse.run());
            btnBulletinClose.setOnLongClickListener(v -> {
                SharedPreferences prefs = getSharedPreferences("app_prefs", Context.MODE_PRIVATE);
                prefs.edit()
                    .putBoolean("bulletin_dismissed_" + bulletin.getId(), true)
                    .putString("bulletin_dismissed_sig_" + bulletin.getId(), bulletin.getContentSignature())
                    .apply();
                cardBulletinContainer.setVisibility(View.GONE);
                Toast.makeText(this, "Boletim Informativo dispensado.", Toast.LENGTH_SHORT).show();
                return true;
            });
        }
    }

    public static NoticeInfo parseNoticeFromJson(String jsonResponse) {
        if (jsonResponse == null || jsonResponse.trim().isEmpty()) return null;
        try {
            String trimmed = jsonResponse.trim();
            int noticeIdx = trimmed.indexOf("\"notice\"");
            if (noticeIdx == -1) return null;

            int startObj = trimmed.indexOf('{', noticeIdx);
            if (startObj == -1) return null;

            int endObj = findClosingBraceInJson(trimmed, startObj);
            if (endObj == -1) return null;

            String noticeStr = trimmed.substring(startObj, endObj + 1);

            NoticeInfo notice = new NoticeInfo();
            notice.id = extractNoticeProp(noticeStr, "id");
            notice.active = isNoticePropTrue(noticeStr, "active");
            notice.startsAt = extractNoticeProp(noticeStr, "startsAt");
            notice.message = extractNoticeProp(noticeStr, "message");

            return notice;
        } catch (Exception ignored) {
        }
        return null;
    }

    private static int findClosingBraceInJson(String text, int openIdx) {
        int count = 0;
        for (int i = openIdx; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '{') count++;
            else if (c == '}') {
                count--;
                if (count == 0) return i;
            }
        }
        return -1;
    }

    private static String extractNoticeProp(String jsonStr, String key) {
        if (jsonStr == null || key == null) return "";
        java.util.regex.Pattern pattern = java.util.regex.Pattern.compile("\"" + java.util.regex.Pattern.quote(key) + "\"\\s*:\\s*\"([^\"]*)\"");
        java.util.regex.Matcher matcher = pattern.matcher(jsonStr);
        if (matcher.find()) {
            return matcher.group(1);
        }
        return "";
    }

    private static boolean isNoticePropTrue(String jsonStr, String key) {
        if (jsonStr == null || key == null) return false;
        java.util.regex.Pattern pattern = java.util.regex.Pattern.compile("\"" + java.util.regex.Pattern.quote(key) + "\"\\s*:\\s*true", java.util.regex.Pattern.CASE_INSENSITIVE);
        return pattern.matcher(jsonStr).find();
    }

    private static String readNoticeStream(HttpURLConnection conn) throws Exception {
        InputStream is;
        try {
            is = conn.getInputStream();
        } catch (Exception e) {
            is = conn.getErrorStream();
        }
        if (is == null) return "";
        try (BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line);
            }
            return sb.toString();
        }
    }

    private void showNoticeDialog(NoticeInfo notice) {
        if (notice == null || isFinishing() || isDestroyed()) return;

        View dialogView = getLayoutInflater().inflate(R.layout.dialog_notice, null);
        TextView tvMessage = dialogView.findViewById(R.id.tvNoticeMessage);
        TextView tvLink = dialogView.findViewById(R.id.tvNoticeLink);
        MaterialButton btnDismiss = dialogView.findViewById(R.id.btnNoticeDismiss);

        if (tvMessage != null && notice.message != null) {
            String formattedMessage = notice.message.replace("\\n", "\n");
            tvMessage.setText(formattedMessage);

            // Detecta exclusivamente URLs https:// válidas presentes na mensagem (como links do YouTube ou páginas oficiais)
            String validHttpsUrl = extractFirstValidHttpsUrl(formattedMessage);
            if (validHttpsUrl != null && !validHttpsUrl.isEmpty() && tvLink != null) {
                tvLink.setVisibility(View.VISIBLE);
                tvLink.setText("🔗 " + validHttpsUrl);
                tvLink.setOnClickListener(v -> openExternalUrl(validHttpsUrl));
            } else if (tvLink != null) {
                tvLink.setVisibility(View.GONE);
            }
        }

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setView(dialogView)
                .setCancelable(false)
                .create();

        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawableResource(android.R.color.transparent);
        }

        if (btnDismiss != null) {
            btnDismiss.setOnClickListener(v -> {
                SharedPreferences prefs = getSharedPreferences("app_prefs", Context.MODE_PRIVATE);
                prefs.edit().putBoolean("notice_dismissed_" + notice.id, true).apply();
                dialog.dismiss();
            });
        }

        dialog.show();
    }

    /**
     * Extrai exclusivamente a primeira URL https:// válida com host de domínio de texto (evitando IPs, versões ou caminhos internos).
     */
    public static String extractFirstValidHttpsUrl(String text) {
        if (text == null || text.trim().isEmpty()) return null;
        java.util.regex.Pattern pattern = java.util.regex.Pattern.compile("https://[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}(?::\\d+)?(?:/[^\\s<>]*)?", java.util.regex.Pattern.CASE_INSENSITIVE);
        java.util.regex.Matcher matcher = pattern.matcher(text);
        if (matcher.find()) {
            String found = matcher.group();
            while (found.endsWith(".") || found.endsWith(",") || found.endsWith("!") || found.endsWith("?") || found.endsWith(")") || found.endsWith("]")) {
                found = found.substring(0, found.length() - 1);
            }
            return found;
        }
        return null;
        }
}
