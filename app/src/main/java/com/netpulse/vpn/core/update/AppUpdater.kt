package com.netpulse.vpn.core.update

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL

data class ReleaseAssetItem(
    val name: String,
    val downloadUrl: String,
    val sizeBytes: Long
)

data class AppReleaseInfo(
    val versionTag: String,
    val cleanVersion: String,
    val releaseNotes: String,
    val apkName: String,
    val apkDownloadUrl: String,
    val apkSizeBytes: Long,
    val htmlReleaseUrl: String,
    val isUpdateAvailable: Boolean
)

sealed class UpdateUiState {
    data object Idle : UpdateUiState()
    data object Checking : UpdateUiState()
    data class UpToDate(val currentVersion: String) : UpdateUiState()
    data class UpdateAvailable(val release: AppReleaseInfo) : UpdateUiState()
    data class Downloading(
        val release: AppReleaseInfo,
        val downloadedBytes: Long,
        val totalBytes: Long,
        val progressPercent: Int
    ) : UpdateUiState()
    data class ReadyToInstall(
        val release: AppReleaseInfo,
        val apkFilePath: String,
        val needsUnknownSourcePermission: Boolean = false
    ) : UpdateUiState()
    data class Error(val message: String) : UpdateUiState()
}

object AppUpdater {
    const val DEVELOPER_USERNAME = "SPW-SL"
    const val DEVELOPER_GITHUB_URL = "https://github.com/SPW-SL"
    const val ANDROID_REPO_URL = "https://github.com/SPW-SL/netpulse-vpn-android"
    const val WINDOWS_REPO_URL = "https://github.com/SPW-SL/netpulse-vpn"
    const val RELEASES_PAGE_URL = "https://github.com/SPW-SL/netpulse-vpn-android/releases"

    private const val LATEST_RELEASE_API =
        "https://api.github.com/repos/SPW-SL/netpulse-vpn-android/releases/latest"

    fun isRemoteNewer(currentVersion: String, remoteTag: String): Boolean {
        val curParts = parseVersionParts(currentVersion)
        val remParts = parseVersionParts(remoteTag)
        val maxLen = maxOf(curParts.size, remParts.size)
        for (i in 0 until maxLen) {
            val c = curParts.getOrElse(i) { 0 }
            val r = remParts.getOrElse(i) { 0 }
            if (r > c) return true
            if (r < c) return false
        }
        return false
    }

    private fun parseVersionParts(raw: String): List<Int> {
        return raw.trim()
            .removePrefix("v")
            .removePrefix("V")
            .substringBefore('-')
            .split('.')
            .map { it.toIntOrNull() ?: 0 }
    }

    fun selectBestApkAsset(
        assets: List<ReleaseAssetItem>,
        supportedAbis: List<String>
    ): ReleaseAssetItem? {
        val apks = assets.filter { it.name.endsWith(".apk", ignoreCase = true) }
        if (apks.isEmpty()) return null
        for (abi in supportedAbis) {
            val exact = apks.firstOrNull { it.name.contains(abi, ignoreCase = true) }
            if (exact != null) return exact
        }
        return apks.firstOrNull { it.name.contains("universal", ignoreCase = true) }
            ?: apks.first()
    }

    suspend fun checkLatestRelease(currentVersion: String): AppReleaseInfo = withContext(Dispatchers.IO) {
        val conn = (URL(LATEST_RELEASE_API).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 10_000
            readTimeout = 12_000
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "NetPulseVPN-Android/$currentVersion")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                error("GitHub update check returned HTTP $code.")
            }
            val bodyText = conn.inputStream.bufferedReader().use { it.readText() }
            val json = JSONObject(bodyText)
            val tagName = json.optString("tag_name", "").trim()
            require(tagName.isNotEmpty()) { "Latest release tag was empty." }

            val htmlUrl = json.optString("html_url", RELEASES_PAGE_URL).ifBlank { RELEASES_PAGE_URL }
            val notes = json.optString("body", "").trim()

            val assetsArr = json.optJSONArray("assets")
            val parsedAssets = ArrayList<ReleaseAssetItem>()
            if (assetsArr != null) {
                for (i in 0 until assetsArr.length()) {
                    val item = assetsArr.optJSONObject(i) ?: continue
                    val name = item.optString("name", "")
                    val url = item.optString("browser_download_url", "")
                    val size = item.optLong("size", 0L)
                    if (name.isNotBlank() && url.isNotBlank()) {
                        parsedAssets.add(ReleaseAssetItem(name, url, size))
                    }
                }
            }

            val bestApk = selectBestApkAsset(parsedAssets, Build.SUPPORTED_ABIS.toList())
                ?: error("No APK asset attached to release $tagName yet.")

            val cleanVer = tagName.removePrefix("v").removePrefix("V")
            AppReleaseInfo(
                versionTag = tagName,
                cleanVersion = cleanVer,
                releaseNotes = notes,
                apkName = bestApk.name,
                apkDownloadUrl = bestApk.downloadUrl,
                apkSizeBytes = bestApk.sizeBytes,
                htmlReleaseUrl = htmlUrl,
                isUpdateAvailable = isRemoteNewer(currentVersion, tagName)
            )
        } finally {
            conn.disconnect()
        }
    }

    suspend fun downloadReleaseApk(
        context: Context,
        release: AppReleaseInfo,
        onProgress: (downloaded: Long, total: Long, percent: Int) -> Unit
    ): File = withContext(Dispatchers.IO) {
        val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
        updatesDir.listFiles()?.forEach { runCatching { it.delete() } }

        val tempFile = File(updatesDir, "NetPulseVPN-${release.cleanVersion}.apk.part")
        val finalFile = File(updatesDir, "NetPulseVPN-${release.cleanVersion}.apk")

        var currentUrl = release.apkDownloadUrl
        var redirects = 0
        var activeConn: HttpURLConnection? = null

        try {
            while (true) {
                val conn = (URL(currentUrl).openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = false
                    connectTimeout = 15_000
                    readTimeout = 30_000
                    setRequestProperty("User-Agent", "NetPulseVPN-Android")
                }
                val code = conn.responseCode
                if (code in listOf(301, 302, 303, 307, 308)) {
                    val location = conn.getHeaderField("Location")
                    conn.disconnect()
                    if (location.isNullOrBlank() || ++redirects > 6) {
                        error("Too many redirects while downloading update APK.")
                    }
                    currentUrl = URL(URL(currentUrl), location).toString()
                    continue
                }
                if (code !in 200..299) {
                    conn.disconnect()
                    error("APK download failed with HTTP $code.")
                }
                activeConn = conn
                break
            }

            val conn = activeConn ?: error("Unable to open APK download connection.")
            val contentLen = conn.contentLengthLong.takeIf { it > 0L } ?: release.apkSizeBytes

            conn.inputStream.use { input ->
                FileOutputStream(tempFile).use { output ->
                    val buffer = ByteArray(16 * 1024)
                    var totalRead = 0L
                    var lastEmittedPct = -1
                    while (true) {
                        coroutineContext.ensureActive()
                        val read = input.read(buffer)
                        if (read < 0) break
                        output.write(buffer, 0, read)
                        totalRead += read
                        val pct = if (contentLen > 0L) {
                            ((totalRead * 100L) / contentLen).toInt().coerceIn(0, 100)
                        } else 0
                        if (pct != lastEmittedPct) {
                            lastEmittedPct = pct
                            onProgress(totalRead, contentLen, pct)
                        }
                    }
                    output.fd.sync()
                }
            }

            require(tempFile.length() > 1_000_000L && hasZipMagicHeader(tempFile)) {
                "Downloaded file was incomplete or corrupted. Please retry."
            }

            if (finalFile.exists()) finalFile.delete()
            check(tempFile.renameTo(finalFile)) { "Failed to finalize downloaded APK file." }
            finalFile
        } finally {
            activeConn?.disconnect()
        }
    }

    private fun hasZipMagicHeader(file: File): Boolean {
        return runCatching {
            val header = ByteArray(4)
            file.inputStream().use { it.read(header) } == 4 &&
                header[0] == 0x50.toByte() &&
                header[1] == 0x4B.toByte() &&
                header[2] == 0x03.toByte() &&
                header[3] == 0x04.toByte()
        }.getOrDefault(false)
    }

    /**
     * Launches the Android system APK upgrade prompt, or opens Android's "Install unknown apps"
     * toggle for NetPulse VPN on Android 8+ if not yet granted (returning false so the user can tap
     * "Install Downloaded Update" right after toggling without re-downloading).
     */
    fun launchApkInstaller(context: Context, apkFile: File): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            val permIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}")
            ).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(permIntent)
            return false
        }

        val apkUri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            apkFile
        )
        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(apkUri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(installIntent)
        return true
    }
}
