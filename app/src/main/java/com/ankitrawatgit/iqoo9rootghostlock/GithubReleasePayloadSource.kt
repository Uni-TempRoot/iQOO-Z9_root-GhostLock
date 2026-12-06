package com.ankitrawatgit.iqoo9rootghostlock

import android.content.Context
import android.system.Os
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import org.json.JSONObject

/** Downloads the exact supported-device payload pair from the latest GitHub release. */
class GithubReleasePayloadSource(private val context: Context) {
    fun resolve(snapshot: DeviceSnapshot): ResolvedTarget {
        val deviceProfile = PROFILES.singleOrNull { profile ->
            profile.models.any { it.equals(snapshot.model, ignoreCase = true) }
        } ?: throw IllegalArgumentException(
            "Unsupported model: ${snapshot.model}; expected one of ${SUPPORTED_MODELS.joinToString()}",
        )
        require(snapshot.kernelRelease == deviceProfile.kernelRelease) {
            "Unsupported kernel: ${snapshot.kernelRelease}; expected ${deviceProfile.kernelRelease}"
        }
        require(snapshot.abi == "arm64-v8a") {
            "Unsupported ABI: ${snapshot.abi}; this payload is arm64-v8a only"
        }
        val release = loadLatestRelease(deviceProfile.id)
        val profile = TargetProfile(
            profileId = deviceProfile.id,
            manufacturer = snapshot.manufacturer,
            model = snapshot.model,
            device = snapshot.device,
            kernelRelease = snapshot.kernelRelease,
            kernelBuildVersion = snapshot.kernelBuildVersion,
            buildDisplay = snapshot.buildId,
            buildFingerprint = snapshot.fingerprint,
            sdk = snapshot.sdk,
            abi = snapshot.abi,
            pageSize = snapshot.pageSize,
            exploit = release.exploit,
            kernelSu = KernelSuArtifact(
                artifact = release.kernelSu,
                kmi = KMI,
                managerPackage = KERNELSU_MANAGER_PACKAGE,
                managerVersionCode = KERNELSU_VERSION_CODE,
                managerVersionName = KERNELSU_VERSION_NAME,
                managerUrl = KERNELSU_MANAGER_URL,
                managerCustom = false,
                managerNote = "Use the matching KernelSU Manager for this payload.",
            ),
        )
        return ResolvedTarget(release.tag, profile)
    }

    fun download(
        target: ResolvedTarget,
        onProgress: (String) -> Unit,
    ): VerifiedPayloads {
        val profileId = target.profile.profileId
        val directory = File(context.filesDir, "payloads/$profileId").apply { mkdirs() }
        val exploit = downloadArtifact(
            target.profile.exploit,
            File(directory, "cve-2026-43499-app.so"),
            context.getString(R.string.artifact_exploit),
            onProgress,
        )
        val kernelSu = downloadArtifact(
            target.profile.kernelSu.artifact,
            File(directory, "ksud-$profileId"),
            context.getString(R.string.artifact_kernelsu),
            onProgress,
        )
        Os.chmod(exploit.absolutePath, 0b111101101)
        Os.chmod(kernelSu.absolutePath, 0b111101101)
        return VerifiedPayloads(target.profile, target.releaseTag, exploit, kernelSu)
    }

    private fun loadLatestRelease(profileId: String): GithubRelease {
        val latest = try {
            loadLatestFromApi()
        } catch (error: GitHubHttpError) {
            // api.github.com allows only 60 unauthenticated requests per IP per
            // hour and carrier NAT shares that budget across many devices. The
            // release web pages have no such cap; scrape them as a fallback.
            if (error.code == 403 || error.code == 429) loadLatestFromHtml() else throw error
        }
        return GithubRelease(
            tag = latest.tag,
            exploit = latest.resolveAsset(exploitSuffix(profileId)),
            kernelSu = latest.resolveAsset(ksudSuffix(profileId)),
        )
    }

    private fun loadLatestFromApi(): LatestRelease {
        val json = JSONObject(downloadBytes(RELEASE_API_URL, MAX_RELEASE_RESPONSE_BYTES).toString(Charsets.UTF_8))
        val tag = json.optString("tag_name").trim()
        require(tag.isNotEmpty()) {
            context.getString(R.string.repo_release_invalid)
        }
        val assets = json.optJSONArray("assets")
            ?: error(context.getString(R.string.repo_release_invalid))
        val list = buildList {
            for (index in 0 until assets.length()) {
                val asset = assets.getJSONObject(index)
                val name = asset.optString("name")
                val size = asset.optLong("size", -1L)
                if (name.isNotBlank() && size > 0L) {
                    add(ReleaseAsset(name = name, size = size, sha256 = null))
                }
            }
        }
        return LatestRelease(tag = tag, assets = list)
    }

    private fun loadLatestFromHtml(): LatestRelease {
        val tag = fetchLatestReleaseTag()
        val html = downloadBytes(
            "$RELEASE_ASSETS_PAGE_BASE/$tag",
            MAX_ASSETS_PAGE_RESPONSE_BYTES,
        ).toString(Charsets.UTF_8)
        val hrefs = ASSET_HREF_REGEX.findAll(html).toList()
        val list = hrefs.mapIndexedNotNull { index, match ->
            val name = match.groupValues[1].substringAfterLast('/')
            if (name.isBlank()) return@mapIndexedNotNull null
            val blockEnd = hrefs.getOrNull(index + 1)?.range?.first ?: html.length
            val block = html.substring(
                minOf(match.range.last + 1, html.length),
                minOf(blockEnd, html.length),
            )
            ReleaseAsset(
                name = name,
                size = -1L,
                sha256 = SHA256_REGEX.find(block)?.groupValues?.get(1),
            )
        }
        require(list.isNotEmpty()) {
            context.getString(R.string.repo_release_invalid)
        }
        return LatestRelease(tag = tag, assets = list)
    }

    private fun fetchLatestReleaseTag(): String {
        val connection = open(RELEASE_LATEST_URL, followRedirects = false)
        return try {
            val code = connection.responseCode
            require(code in 301..308) { "HTTP $code" }
            val location = connection.getHeaderField("Location").orEmpty()
            val tag = location.substringAfterLast("/tag/", "").substringBefore('?').trim()
            require(tag.isNotEmpty()) {
                context.getString(R.string.repo_release_invalid)
            }
            tag
        } finally {
            connection.disconnect()
        }
    }

    private fun LatestRelease.resolveAsset(suffix: String): RemoteArtifact {
        val matches = assets.filter { it.name.endsWith(suffix) }
        require(matches.size == 1) {
            context.getString(R.string.repo_feed_missing, suffix)
        }
        val asset = matches.single()
        return RemoteArtifact(
            url = "$RELEASE_DOWNLOAD_BASE/$tag/${asset.name}",
            size = asset.size,
            sha256 = asset.sha256,
        )
    }

    private fun downloadArtifact(
        artifact: RemoteArtifact,
        destination: File,
        label: String,
        onProgress: (String) -> Unit,
    ): File {
        onProgress(context.getString(R.string.repo_downloading, label))
        val temporary = File(destination.parentFile, ".${destination.name}.part")
        try {
            val connection = open(artifact.url)
            try {
                val code = connection.responseCode
                if (code != HttpURLConnection.HTTP_OK) throw GitHubHttpError(code)
                require(
                    connection.contentLengthLong == -1L ||
                        artifact.size <= 0L ||
                        connection.contentLengthLong == artifact.size,
                ) {
                    context.getString(R.string.repo_size_mismatch, label)
                }
                var total = 0L
                connection.inputStream.use { input ->
                    FileOutputStream(temporary).use { output ->
                        val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
                        while (true) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            total += count
                            if (artifact.size > 0L) {
                                require(total <= artifact.size) {
                                    context.getString(R.string.repo_size_exceeded, label)
                                }
                            }
                            output.write(buffer, 0, count)
                        }
                        output.fd.sync()
                    }
                }
                require(if (artifact.size > 0L) total == artifact.size else total > 0L) {
                    context.getString(R.string.repo_incomplete, label)
                }
            } finally {
                connection.disconnect()
            }
            artifact.sha256?.let { expected ->
                require(sha256Matches(temporary, expected)) {
                    context.getString(R.string.repo_digest_mismatch, label)
                }
            }
            if (destination.exists()) {
                require(destination.delete()) {
                    context.getString(R.string.repo_finalize_failed, label)
                }
            }
            require(temporary.renameTo(destination)) {
                context.getString(R.string.repo_finalize_failed, label)
            }
            onProgress(context.getString(R.string.repo_verified, label))
            return destination
        } catch (error: Throwable) {
            temporary.delete()
            throw error
        }
    }

    private fun downloadBytes(url: String, maximum: Int): ByteArray {
        val connection = open(url)
        return try {
            val code = connection.responseCode
            if (code != HttpURLConnection.HTTP_OK) throw GitHubHttpError(code)
            val output = ByteArrayOutputStream()
            connection.inputStream.use { input ->
                val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    require(output.size() + count <= maximum) {
                        context.getString(R.string.repo_response_too_large)
                    }
                    output.write(buffer, 0, count)
                }
            }
            output.toByteArray()
        } finally {
            connection.disconnect()
        }
    }

    private fun open(url: String, followRedirects: Boolean = true): HttpURLConnection =
        (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 15_000
            readTimeout = 60_000
            instanceFollowRedirects = followRedirects
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "iQOOZ9GhostLock/${BuildConfig.VERSION_NAME}")
            connect()
        }

    private fun sha256Matches(file: File, expected: String): Boolean {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        val actual = digest.digest()
            .joinToString("") { byte -> (byte.toInt() and 0xff).toString(16).padStart(2, '0') }
        return actual == expected.lowercase()
    }

    private data class GithubRelease(
        val tag: String,
        val exploit: RemoteArtifact,
        val kernelSu: RemoteArtifact,
    )

    private data class LatestRelease(
        val tag: String,
        val assets: List<ReleaseAsset>,
    )

    private data class ReleaseAsset(
        val name: String,
        val size: Long,
        val sha256: String?,
    )

    private class GitHubHttpError(val code: Int) : RuntimeException("HTTP $code")

    private data class DeviceProfile(
        val id: String,
        val models: Set<String>,
        val kernelRelease: String,
    )

    companion object {
        private val PROFILES = listOf(
            DeviceProfile(
                id = "iqoo-z9-5g",
                models = setOf("I2302", "V2334"),
                kernelRelease = "5.15.178-android13-8-g0ebe6a5da65d",
            ),
            DeviceProfile(
                id = "pd2361",
                models = setOf("V2361A"),
                kernelRelease = "5.15.197-g00fefc828120-dirty",
            ),
        )
        val SUPPORTED_MODELS = PROFILES.flatMap { it.models }.toSet()

        private fun exploitSuffix(profileId: String) = "-$profileId-app.so"
        private fun ksudSuffix(profileId: String) = "-$profileId-ksud"

        private const val RELEASE_API_URL =
            "https://api.github.com/repos/Uni-TempRoot/iQOO-Z9_root-GhostLock/releases/latest"
        private const val RELEASE_DOWNLOAD_BASE =
            "https://github.com/Uni-TempRoot/iQOO-Z9_root-GhostLock/releases/download"
        private const val RELEASE_LATEST_URL =
            "https://github.com/Uni-TempRoot/iQOO-Z9_root-GhostLock/releases/latest"
        private const val RELEASE_ASSETS_PAGE_BASE =
            "https://github.com/Uni-TempRoot/iQOO-Z9_root-GhostLock/releases/expanded_assets"
        private const val MAX_RELEASE_RESPONSE_BYTES = 128 * 1024
        private const val MAX_ASSETS_PAGE_RESPONSE_BYTES = 256 * 1024
        private val ASSET_HREF_REGEX = Regex(
            """
            href="(/[^"\s]+/releases/download/[^"]+)"
            """.trimIndent().trim(),
        )
        private val SHA256_REGEX = Regex("sha256:([0-9a-f]{64})")
        private const val KMI = "android13-5.15"
        private const val KERNELSU_MANAGER_PACKAGE = "me.weishu.kernelsu"
        private const val KERNELSU_VERSION_CODE = 32601
        private const val KERNELSU_VERSION_NAME = "3.3.0"
        private const val KERNELSU_MANAGER_URL = "https://github.com/tiann/KernelSU/releases"
    }
}
