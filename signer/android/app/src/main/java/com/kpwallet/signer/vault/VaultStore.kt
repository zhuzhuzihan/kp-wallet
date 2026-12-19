package com.kpwallet.signer.vault

import android.content.Context
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Local seed-envelope storage in `context.noBackupFilesDir` (excluded from
 * auto-backup and cloud sync). One file: `kp-wallet-envelope.json`.
 *
 * Writes are atomic: temp file -> flush + fd.sync -> ATOMIC_MOVE/REPLACE_EXISTING
 * -> best-effort directory fsync. A failed or interrupted write leaves the old
 * envelope intact. Nothing here logs or parses the envelope beyond presence.
 */
object VaultStore {
    const val FILE_NAME = "kp-wallet-envelope.json"
    private const val TMP_NAME = "$FILE_NAME.tmp"

    fun envelopeFile(context: Context): File = File(context.noBackupFilesDir, FILE_NAME)

    fun exists(context: Context): Boolean {
        val f = envelopeFile(context)
        return f.isFile && f.length() > 0L
    }

    fun read(context: Context): String? {
        val f = envelopeFile(context)
        return if (f.isFile && f.length() > 0L) f.readText(Charsets.UTF_8) else null
    }

    fun writeAtomic(context: Context, json: String): Boolean {
        val dir = context.noBackupFilesDir
        if (!dir.exists() && !dir.mkdirs()) return false
        val tmp = File(dir, TMP_NAME)
        val target = File(dir, FILE_NAME)
        return try {
            FileOutputStream(tmp).use { out ->
                out.write(json.toByteArray(Charsets.UTF_8))
                out.flush()
                out.fd.sync()
            }
            try {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING
                )
            } catch (unsupported: Exception) {
                if (!tmp.renameTo(target)) {
                    tmp.delete()
                    return false
                }
            }
            syncDir(dir)
            target.isFile && target.length() > 0L
        } catch (t: Throwable) {
            tmp.delete()
            false
        }
    }

    fun delete(context: Context) {
        val dir = context.noBackupFilesDir
        File(dir, FILE_NAME).delete()
        File(dir, TMP_NAME).delete()
        syncDir(dir)
    }

    private fun syncDir(dir: File) {
        try {
            val fd = Os.open(dir.absolutePath, OsConstants.O_RDONLY, 0)
            try {
                Os.fsync(fd)
            } finally {
                Os.close(fd)
            }
        } catch (ignored: Throwable) {
            // Directory fsync is best-effort; the file fsync above already
            // made the temp contents durable before the rename.
        }
    }
}
