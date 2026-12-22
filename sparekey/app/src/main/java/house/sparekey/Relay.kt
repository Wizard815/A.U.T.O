package house.sparekey

import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI

/** Talks to an ntfy server (https://docs.ntfy.sh), which only holds the sealed messages for a while. */
class Relay(private val base: String) {
    fun send(topic: String, text: String) {
        val c = connect("$base/$topic")
        try {
            c.requestMethod = "POST"
            c.doOutput = true
            c.outputStream.use { it.write(text.toByteArray()) }
            if (c.responseCode != 200) throw IOException("the relay answered ${c.responseCode}")
        } finally { c.disconnect() }
    }

    fun read(topic: String): List<String> {
        val c = connect("$base/$topic/json?poll=1&since=all")
        try {
            if (c.responseCode != 200) throw IOException("the relay answered ${c.responseCode}")
            return messages(c.inputStream.bufferedReader().useLines { it.take(500).toList() })
        } finally { c.disconnect() }
    }

    private fun connect(url: String) = (URI(url).toURL().openConnection() as HttpURLConnection).apply {
        connectTimeout = 10_000
        readTimeout = 10_000
        instanceFollowRedirects = false
        useCaches = false
    }

    companion object {
        fun messages(lines: List<String>): List<String> = lines.mapNotNull {
            try {
                val o = JSONObject(it)
                if (o.optString("event") == "message") o.optString("message") else null
            } catch (e: org.json.JSONException) { null }
        }

        /** The address without a trailing slash, or null when it isn't https (http only for the emulator's tests). */
        fun clean(typed: String, allowHttp: Boolean = false): String? {
            val s = typed.trim().trimEnd('/').let { if ("://" in it) it else "https://$it" }
            val u = try { URI(s) } catch (e: Exception) { return null }
            if (u.host.isNullOrBlank() || u.userInfo != null || u.query != null || u.fragment != null) return null
            return s.takeIf { u.scheme == "https" || (allowHttp && u.scheme == "http") }
        }
    }
}
