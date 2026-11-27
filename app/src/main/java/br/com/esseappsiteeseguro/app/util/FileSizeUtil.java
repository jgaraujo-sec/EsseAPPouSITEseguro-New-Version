package br.com.esseappsiteeseguro.app.util;

import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.provider.OpenableColumns;

import java.io.File;
import java.util.Locale;

/**
 * Utilitário para verificação estrita de tamanho de arquivos com limite pré-leitura de 250 MB.
 */
public class FileSizeUtil {

    // Limite estrito de 250 MB (262.144.000 bytes)
    public static final long MAX_ALLOWED_FILE_SIZE_BYTES = 262_144_000L;

    /**
     * Obtém o tamanho em bytes de um Uri de arquivo sem abrir o fluxo de entrada.
     */
    public static long getUriFileSize(Context context, Uri uri) {
        if (uri == null) return -1;

        if ("file".equalsIgnoreCase(uri.getScheme())) {
            String path = uri.getPath();
            if (path != null) {
                File file = new File(path);
                if (file.exists()) {
                    return file.length();
                }
            }
        }

        if ("content".equalsIgnoreCase(uri.getScheme())) {
            try (Cursor cursor = context.getContentResolver().query(uri, null, null, null, null)) {
                if (cursor != null && cursor.moveToFirst()) {
                    int sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE);
                    if (sizeIndex != -1 && !cursor.isNull(sizeIndex)) {
                        return cursor.getLong(sizeIndex);
                    }
                }
            } catch (Exception e) {
                // Fallback para tentar pfd
                try (android.os.ParcelFileDescriptor pfd = context.getContentResolver().openFileDescriptor(uri, "r")) {
                    if (pfd != null) {
                        return pfd.getStatSize();
                    }
                } catch (Exception ignored) {
                }
            }
        }

        return -1;
    }

    /**
     * Verifica se o tamanho do arquivo ultrapassa o limite estrito de 250 MB.
     */
    public static boolean isExceedingSizeLimit(long sizeInBytes) {
        return sizeInBytes > MAX_ALLOWED_FILE_SIZE_BYTES;
    }

    /**
     * Formata o tamanho de bytes para uma exibição legível (ex: "14.50 MB").
     */
    public static String formatFileSize(long bytes) {
        if (bytes < 0) return "Tamanho desconhecido";
        if (bytes < 1024) return bytes + " Bytes";
        double kb = bytes / 1024.0;
        if (kb < 1024) return String.format(Locale.US, "%.2f KB", kb);
        double mb = kb / 1024.0;
        return String.format(Locale.US, "%.2f MB", mb);
    }
}
