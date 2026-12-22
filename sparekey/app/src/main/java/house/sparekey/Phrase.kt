package house.sparekey

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The recovery phrase: 130 random bits plus a 10-bit check, as 28 letters and digits in groups of 4.
 * Everything else comes from it, for different uses:
 *  - token: what Android needs to set a new PIN. The protected device never stores it.
 *  - messageKey and topic: how the two devices talk. The protected device keeps these.
 */
object Phrase {
    private const val ABC = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // no I, L, O or U
    private const val DATA = 26
    const val LENGTH = 28

    fun create(random: SecureRandom = SecureRandom()): String {
        val data = String(CharArray(DATA) { ABC[random.nextInt(32)] })
        return (data + check(data)).chunked(4).joinToString("-")
    }

    /** The 28 plain characters, or null when it's mistyped. */
    fun clean(typed: String): String? {
        val s = typed.uppercase().filter { !it.isWhitespace() && it != '-' }
            .replace('O', '0').replace('I', '1').replace('L', '1')
        if (s.length != LENGTH || s.any { it !in ABC }) return null
        return s.takeIf { check(s.take(DATA)) == s.drop(DATA) }
    }

    private fun check(data: String): String {
        val h = MessageDigest.getInstance("SHA-256").digest("spare-key check $data".toByteArray())
        return "${ABC[h[0].toInt() and 31]}${ABC[h[1].toInt() and 31]}"
    }

    fun token(clean: String): ByteArray = derive(clean, "reset token")
    fun messageKey(clean: String): ByteArray = derive(clean, "message key")
    fun topic(clean: String): String = "sparekey" + hex(derive(clean, "topic")).take(32)

    // The phrase is already fully random, so one HMAC per use is enough; no slow password hashing.
    private fun derive(clean: String, use: String): ByteArray {
        require(clean.length == LENGTH)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(clean.toByteArray(), "HmacSHA256"))
        return mac.doFinal("spare-key v1 $use".toByteArray())
    }

    fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}
