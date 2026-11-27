package br.com.esseappsiteeseguro.app;

import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.textfield.TextInputEditText;

import br.com.esseappsiteeseguro.app.analyzer.ApkAnalyzer;
import br.com.esseappsiteeseguro.app.analyzer.OnlineSourcesChecker;
import br.com.esseappsiteeseguro.app.analyzer.UrlAnalyzer;
import br.com.esseappsiteeseguro.app.dialog.TermsDialog;
import br.com.esseappsiteeseguro.app.model.AnalysisResult;
import br.com.esseappsiteeseguro.app.model.RiskLevel;
import br.com.esseappsiteeseguro.app.model.SourceStatus;
import br.com.esseappsiteeseguro.app.util.FileSizeUtil;

import java.io.File;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends AppCompatActivity {

    private TextInputEditText etUrlInput;
    private MaterialButton btnAnalyzeUrl;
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
    private TextView tvTechnicalEvidences;
    private TextView tvOfflineSourcesBlock;
    private TextView tvOnlineSourcesBlock;
    private MaterialButton btnClearResult;

    private MaterialButton btnOfficialCertBr;
    private MaterialButton btnOfficialConsumidorGov;
    private MaterialButton btnOfficialAnatel;
    private MaterialButton btnOfficialBcb;
    private MaterialButton btnOfficialPf;

    private TextView tvTermsOfServiceLink;

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    // Seletor de Arquivos APK
    private final ActivityResultLauncher<String> apkPickerLauncher = registerForActivityResult(
            new ActivityResultContracts.GetContent(),
            this::onApkSelected
    );

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        WindowCompat.enableEdgeToEdge(getWindow());
        setContentView(R.layout.activity_main);

        View mainView = findViewById(R.id.mainScroll);
        if (mainView != null) {
            ViewCompat.setOnApplyWindowInsetsListener(mainView, (v, insets) -> {
                Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
                v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
                return insets;
            });
        }

        initViews();
        setupListeners();
    }

    private void initViews() {
        etUrlInput = findViewById(R.id.etUrlInput);
        btnAnalyzeUrl = findViewById(R.id.btnAnalyzeUrl);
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
        tvTechnicalEvidences = findViewById(R.id.tvTechnicalEvidences);
        tvOfflineSourcesBlock = findViewById(R.id.tvOfflineSourcesBlock);
        tvOnlineSourcesBlock = findViewById(R.id.tvOnlineSourcesBlock);
        btnClearResult = findViewById(R.id.btnClearResult);

        btnOfficialCertBr = findViewById(R.id.btnOfficialCertBr);
        btnOfficialConsumidorGov = findViewById(R.id.btnOfficialConsumidorGov);
        btnOfficialAnatel = findViewById(R.id.btnOfficialAnatel);
        btnOfficialBcb = findViewById(R.id.btnOfficialBcb);
        btnOfficialPf = findViewById(R.id.btnOfficialPf);

        tvTermsOfServiceLink = findViewById(R.id.tvTermsOfServiceLink);
    }

    private void setupListeners() {
        btnAnalyzeUrl.setOnClickListener(v -> startUrlAnalysis());

        btnSelectApk.setOnClickListener(v -> {
            try {
                // Prioriza selecionar pacotes Android (.apk)
                apkPickerLauncher.launch("application/vnd.android.package-archive");
            } catch (Exception e) {
                try {
                    apkPickerLauncher.launch("*/*");
                } catch (Exception ex) {
                    Toast.makeText(this, "Não foi possível abrir o seletor de arquivos.", Toast.LENGTH_SHORT).show();
                }
            }
        });

        // Ação manual de limpeza do alerta/resultado
        if (btnClearResult != null) {
            btnClearResult.setOnClickListener(v -> clearResultAndAlerts());
        }

        if (btnClearSizeBlocked != null) {
            btnClearSizeBlocked.setOnClickListener(v -> clearResultAndAlerts());
        }

        // Links de Botões Diretos para Órgãos Oficiais
        btnOfficialCertBr.setOnClickListener(v -> openExternalUrl("https://cert.br/"));
        btnOfficialConsumidorGov.setOnClickListener(v -> openExternalUrl("https://www.consumidor.gov.br/"));
        btnOfficialAnatel.setOnClickListener(v -> openExternalUrl("https://www.gov.br/anatel/"));
        btnOfficialBcb.setOnClickListener(v -> openExternalUrl("https://www.bcb.gov.br/meubancocentral/alerta-golpes"));
        btnOfficialPf.setOnClickListener(v -> openExternalUrl("https://www.gov.br/pf/pt-br"));

        // Rodapé: Termos de Serviço
        tvTermsOfServiceLink.setOnClickListener(v -> TermsDialog.showTermsDialog(this));
    }

    /**
     * Inicia a análise técnica da URL / Domínio informada.
     */
    private void startUrlAnalysis() {
        String input = etUrlInput.getText() != null ? etUrlInput.getText().toString().trim() : "";
        if (input.isEmpty()) {
            Toast.makeText(this, "Por favor, informe uma URL ou domínio para verificar.", Toast.LENGTH_SHORT).show();
            return;
        }

        clearResultAndAlerts();
        showProgress("Analisando estrutura de URL, domínio e reputação online...");

        executor.execute(() -> {
            AnalysisResult result = UrlAnalyzer.analyzeUrl(input);
            List<SourceStatus> onlineStatusList = OnlineSourcesChecker.performOnlineChecks(MainActivity.this, result);
            for (SourceStatus os : onlineStatusList) {
                result.addOnlineSource(os);
            }

            mainHandler.post(() -> {
                hideProgress();
                displayResult(result);
            });
        });
    }

    /**
     * Callback acionado ao selecionar um arquivo APK.
     * BLOQUEIA IMEDIATAMENTE antes de qualquer leitura se o tamanho ultrapassar 250 MB (262.144.000 bytes)
     * ou se o arquivo não for um APK válido.
     */
    private void onApkSelected(Uri uri) {
        if (uri == null) return;

        clearResultAndAlerts();

        String fileName = getFileNameFromUri(uri);

        // Validação da extensão / tipo de pacote APK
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
            // BLOQUEIA IMEDIATAMENTE ANTES DE ABRIR OU LER QUALQUER FLUXO DE DADOS!
            showSizeBlockedAlert(fileSize);
            showSizeBlockedDialog(fileSize);
            return;
        }

        // 2. Se o tamanho for <= 250 MB, executa a verificação técnica na Thread secundária
        String progressMsg = String.format(Locale.getDefault(), "Processando hash SHA-256 e permissões do APK (%s)...", FileSizeUtil.formatFileSize(fileSize));
        showProgress(progressMsg);

        executor.execute(() -> {
            AnalysisResult result = ApkAnalyzer.analyzeApk(MainActivity.this, uri, fileName);
            List<SourceStatus> onlineStatusList = OnlineSourcesChecker.performOnlineChecks(MainActivity.this, result);
            for (SourceStatus os : onlineStatusList) {
                result.addOnlineSource(os);
            }

            mainHandler.post(() -> {
                hideProgress();
                displayResult(result);
            });
        });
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

    /**
     * Exibe o card visual de alerta para arquivos que ultrapassam 250 MB.
     */
    private void showSizeBlockedAlert(long fileSize) {
        clearResultAndAlerts();
        cardSizeBlocked.setVisibility(View.VISIBLE);
        String formattedSize = FileSizeUtil.formatFileSize(fileSize);
        String message = String.format(Locale.getDefault(),
                "O arquivo selecionado possui %s, ultrapassando o limite estrito de segurança de 250 MB (262.144.000 bytes). A leitura foi interrompida imediatamente para evitar estouro de memória e travamento do dispositivo.",
                formattedSize);
        tvSizeBlockedMessage.setText(message);
    }

    /**
     * Exibe o diálogo pop-up explicando o bloqueio pré-leitura > 250 MB.
     */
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
     * Renderiza o resultado da análise técnica na tela com 3 níveis de cores (VERDE, AMARELO, VERMELHO).
     */
    private void displayResult(AnalysisResult result) {
        if (result == null) return;

        cardResultContainer.setVisibility(View.VISIBLE);

        RiskLevel level = result.getRiskLevel();
        int bgResId;
        int borderResId;
        int textResId;

        switch (level) {
            case RED:
                bgResId = R.color.alert_red_bg;
                borderResId = R.color.alert_red_border;
                textResId = R.color.alert_red_text;
                break;
            case YELLOW:
                bgResId = R.color.alert_yellow_bg;
                borderResId = R.color.alert_yellow_border;
                textResId = R.color.alert_yellow_text;
                break;
            case GREEN:
            default:
                bgResId = R.color.alert_green_bg;
                borderResId = R.color.alert_green_border;
                textResId = R.color.alert_green_text;
                break;
        }

        int bgColor = ContextCompat.getColor(this, bgResId);
        int borderColor = ContextCompat.getColor(this, borderResId);
        int textColor = ContextCompat.getColor(this, textResId);

        // Estilização dinâmica do Banner Header do Alerta
        layoutAlertBannerHeader.setBackgroundColor(bgColor);
        cardResultContainer.setStrokeColor(borderColor);
        tvAlertBannerTitle.setText(level.getTitle());
        tvAlertBannerTitle.setTextColor(textColor);
        tvAlertBannerSubtitle.setText(level.getSubtitle());
        tvAlertBannerSubtitle.setTextColor(textColor);

        // Estilização da Explicação (com a mesma cor do nível de alerta!)
        tvExplanationText.setText(result.getExplanationBody());
        tvExplanationText.setTextColor(textColor);

        // Evidências Técnicas Concretas
        StringBuilder evSb = new StringBuilder();
        if (result.getTechnicalEvidences() != null && !result.getTechnicalEvidences().isEmpty()) {
            for (String ev : result.getTechnicalEvidences()) {
                evSb.append("• ").append(ev).append("\n");
            }
        } else {
            evSb.append("• Análise sem ressalvas técnicas adicionais.");
        }
        tvTechnicalEvidences.setText(evSb.toString().trim());

        // Bloco 1: [FONTES OFFLINE CHECADAS]
        StringBuilder offSb = new StringBuilder();
        if (result.getOfflineSources() != null && !result.getOfflineSources().isEmpty()) {
            for (SourceStatus ss : result.getOfflineSources()) {
                offSb.append(ss.getFormattedText()).append("\n");
            }
        } else {
            offSb.append("• Nenhuma fonte offline registrada.");
        }
        tvOfflineSourcesBlock.setText(offSb.toString().trim());

        // Bloco 2: [FONTES ONLINE CHECADAS]
        StringBuilder onSb = new StringBuilder();
        if (result.getOnlineSources() != null && !result.getOnlineSources().isEmpty()) {
            for (SourceStatus ss : result.getOnlineSources()) {
                onSb.append(ss.getFormattedText()).append("\n");
            }
        } else {
            onSb.append("• Nenhuma fonte online consultada.");
        }
        tvOnlineSourcesBlock.setText(onSb.toString().trim());
    }

    /**
     * Método único para limpeza completa de diagnósticos, textos de evidências e ocultação de alertas.
     */
    private void clearResultAndAlerts() {
        if (cardSizeBlocked != null) cardSizeBlocked.setVisibility(View.GONE);
        if (cardResultContainer != null) cardResultContainer.setVisibility(View.GONE);

        if (tvAlertBannerTitle != null) tvAlertBannerTitle.setText("");
        if (tvAlertBannerSubtitle != null) tvAlertBannerSubtitle.setText("");
        if (tvExplanationText != null) tvExplanationText.setText("");
        if (tvTechnicalEvidences != null) tvTechnicalEvidences.setText("");
        if (tvOfflineSourcesBlock != null) tvOfflineSourcesBlock.setText("");
        if (tvOnlineSourcesBlock != null) tvOnlineSourcesBlock.setText("");
        if (tvSizeBlockedMessage != null) tvSizeBlockedMessage.setText("");
    }

    private void showProgress(String message) {
        layoutProgress.setVisibility(View.VISIBLE);
        tvProgressText.setText(message);
    }

    private void hideProgress() {
        layoutProgress.setVisibility(View.GONE);
    }

    /**
     * Abre uma URL externa em uma nova janela/aba do navegador com FLAG_ACTIVITY_NEW_TASK.
     */
    private void openExternalUrl(String urlStr) {
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(urlStr));
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(intent);
        } catch (Exception e) {
            Toast.makeText(this, "Não foi possível abrir o navegador para a URL solicitada.", Toast.LENGTH_SHORT).show();
        }
    }

    /**
     * Obtém o nome legível do arquivo a partir de um Uri.
     */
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
        executor.shutdown();
    }
}
