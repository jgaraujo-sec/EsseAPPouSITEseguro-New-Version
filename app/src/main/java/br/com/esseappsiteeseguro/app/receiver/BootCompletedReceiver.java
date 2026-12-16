package br.com.esseappsiteeseguro.app.receiver;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

import br.com.esseappsiteeseguro.app.worker.BulletinWorkScheduler;

/**
 * BroadcastReceiver para o evento BOOT_COMPLETED.
 * Reagenda o BulletinWorkScheduler quando o sistema Android completa a inicialização (boot),
 * sem depender da abertura manual da MainActivity pelo usuário.
 */
public class BootCompletedReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) return;
        String action = intent.getAction();
        if (Intent.ACTION_BOOT_COMPLETED.equals(action) ||
            "android.intent.action.QUICKBOOT_POWERON".equals(action)) {
            try {
                BulletinWorkScheduler.schedulePeriodicCheck(context);
            } catch (Exception ignored) {
            }
        }
    }
}
