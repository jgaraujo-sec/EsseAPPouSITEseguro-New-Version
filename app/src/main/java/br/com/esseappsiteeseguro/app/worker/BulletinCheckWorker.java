package br.com.esseappsiteeseguro.app.worker;

import android.content.Context;

import androidx.annotation.NonNull;
import androidx.work.Worker;
import androidx.work.WorkerParameters;

import br.com.esseappsiteeseguro.app.util.BulletinSyncManager;

/**
 * Worker do WorkManager para execução periódica e reforço de verificação de boletins em segundo plano.
 */
public class BulletinCheckWorker extends Worker {

    public BulletinCheckWorker(@NonNull Context context, @NonNull WorkerParameters workerParams) {
        super(context, workerParams);
    }

    @NonNull
    @Override
    public Result doWork() {
        try {
            BulletinSyncManager.performSync(getApplicationContext());
            return Result.success();
        } catch (Exception e) {
            return Result.retry();
        }
    }
}
