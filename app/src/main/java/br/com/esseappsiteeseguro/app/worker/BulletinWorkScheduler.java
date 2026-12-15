package br.com.esseappsiteeseguro.app.worker;

import android.content.Context;

import androidx.work.Constraints;
import androidx.work.ExistingPeriodicWorkPolicy;
import androidx.work.NetworkType;
import androidx.work.PeriodicWorkRequest;
import androidx.work.WorkManager;

import java.util.concurrent.TimeUnit;

/**
 * Agendador seguro de tarefas em segundo plano via WorkManager.
 * Aplica restrição de rede conectada e intervalo periódico prudente com ExistingPeriodicWorkPolicy.KEEP
 * para evitar reagendamentos desnecessários e eliminar qualquer risco de dreno de bateria.
 */
public class BulletinWorkScheduler {

    public static final String PERIODIC_WORK_NAME = "bulletin_periodic_check_work";

    /**
     * Agenda a tarefa periódica de verificação de boletins em segundo plano.
     */
    public static void schedulePeriodicCheck(Context context) {
        if (context == null) return;
        try {
            Constraints constraints = new Constraints.Builder()
                    .setRequiredNetworkType(NetworkType.CONNECTED)
                    .build();

            PeriodicWorkRequest workRequest = new PeriodicWorkRequest.Builder(
                    BulletinCheckWorker.class,
                    6, TimeUnit.HOURS
            )
                    .setConstraints(constraints)
                    .build();

            WorkManager.getInstance(context.getApplicationContext()).enqueueUniquePeriodicWork(
                    PERIODIC_WORK_NAME,
                    ExistingPeriodicWorkPolicy.KEEP,
                    workRequest
            );
        } catch (Throwable ignored) {
            // Silenciosamente ignorado se o WorkManager não estiver disponível ou falhar na inicialização
        }
    }
}
