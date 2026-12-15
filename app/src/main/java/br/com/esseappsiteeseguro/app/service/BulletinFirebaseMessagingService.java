package br.com.esseappsiteeseguro.app.service;

import androidx.annotation.NonNull;

import com.google.firebase.messaging.FirebaseMessagingService;
import com.google.firebase.messaging.RemoteMessage;

import br.com.esseappsiteeseguro.app.util.BulletinSyncManager;

/**
 * Serviço do Firebase Cloud Messaging para recepção de notificações de boletins de segurança em tempo real,
 * inclusive com o aplicativo fechado.
 */
public class BulletinFirebaseMessagingService extends FirebaseMessagingService {

    @Override
    public void onMessageReceived(@NonNull RemoteMessage remoteMessage) {
        super.onMessageReceived(remoteMessage);
        // Trata a mensagem de dados (data payload) recebida em segundo plano ou com app fechado
        try {
            BulletinSyncManager.performSync(getApplicationContext());
        } catch (Exception ignored) {
        }
    }

    @Override
    public void onNewToken(@NonNull String token) {
        super.onNewToken(token);
        // Ao renovar o token FCM, inscreve no tópico e busca atualizações de boletins
        try {
            BulletinSyncManager.subscribeToFirebaseTopic();
            BulletinSyncManager.performSync(getApplicationContext());
        } catch (Exception ignored) {
        }
    }
}
