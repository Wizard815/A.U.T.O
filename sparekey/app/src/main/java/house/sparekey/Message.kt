package house.sparekey

import org.json.JSONObject
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Sealed messages (AES-256-GCM). The relay only ever sees the sealed text. */
object Message {
    const val COMMAND = "command"
    const val REPLY = "reply"
    const val VALID_MS = 7L * 24 * 60 * 60 * 1000

    data class SetPin(val id: String, val at: Long, val pin: String, val token: ByteArray)
    data class Reply(val id: String, val ok: Boolean, val text: String)

    fun seal(key: ByteArray, kind: String, json: JSONObject): String {
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val c = cipher(Cipher.ENCRYPT_MODE, key, iv, kind)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(iv + c.doFinal(json.toString().toByteArray()))
    }

    /** Null when it isn't ours, was changed, or is the other kind of message. */
    fun open(key: ByteArray, kind: String, sealed: String): JSONObject? = try {
        val raw = Base64.getUrlDecoder().decode(sealed.trim())
        if (raw.size < 29) null
        else JSONObject(String(cipher(Cipher.DECRYPT_MODE, key, raw.copyOf(12), kind).doFinal(raw, 12, raw.size - 12)))
    } catch (e: GeneralSecurityException) { null } catch (e: IllegalArgumentException) { null } catch (e: org.json.JSONException) { null }

    private fun cipher(mode: Int, key: ByteArray, iv: ByteArray, kind: String) =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
            updateAAD("spare-key v1 $kind".toByteArray())
        }

    fun setPin(key: ByteArray, c: SetPin): String = seal(key, COMMAND, JSONObject()
        .put("id", c.id).put("at", c.at).put("pin", c.pin).put("token", Phrase.hex(c.token)))

    fun reply(key: ByteArray, r: Reply): String = seal(key, REPLY, JSONObject()
        .put("id", r.id).put("ok", r.ok).put("text", r.text))

    fun readReply(key: ByteArray, sealed: String): Reply? =
        open(key, REPLY, sealed)?.let { Reply(it.optString("id"), it.optBoolean("ok"), it.optString("text")) }

    /**
     * The newest command worth running: newer than the last one run (so a copied message can't be
     * played back) and not older than a week.
     */
    fun newest(key: ByteArray, sealed: List<String>, lastAt: Long, now: Long): SetPin? =
        sealed.mapNotNull { open(key, COMMAND, it) }.mapNotNull {
            try {
                SetPin(it.getString("id"), it.getLong("at"), it.getString("pin"), Phrase.unhex(it.getString("token")))
            } catch (e: Exception) { null }
        }.filter { it.at > lastAt && now - it.at <= VALID_MS && pinProblem(it.pin) == null && it.token.size == 32 }
            .maxByOrNull { it.at }

    fun pinProblem(pin: String): String? = when {
        pin.length < 6 -> "Use at least 6 digits or letters."
        pin.length > 16 -> "Use at most 16 digits or letters."
        !pin.all { it in '!'..'~' } -> "Use plain letters, digits and symbols, with no spaces."
        pin.toSet().size < 3 -> "That one is too easy to guess."
        else -> null
    }
}
