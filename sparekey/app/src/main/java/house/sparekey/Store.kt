package house.sparekey

import android.content.Context

/**
 * What the protected device keeps. It's in device-protected storage so it can be read before the
 * first unlock, which also means someone with the tablet in hand might read it. So the reset token
 * and the phrase must never be saved here.
 */
class Store(context: Context) {
    private val p = context.createDeviceProtectedStorageContext().getSharedPreferences("key", Context.MODE_PRIVATE)

    val ready get() = server.isNotEmpty()
    val server: String get() = p.getString("server", "")!!
    val topic: String get() = p.getString("topic", "")!!
    val messageKey: ByteArray get() = Phrase.unhex(p.getString("messageKey", "")!!)
    var lastAt: Long
        get() = p.getLong("lastAt", 0)
        set(v) { p.edit().putLong("lastAt", v).commit() }
    var lastCheck: Long
        get() = p.getLong("lastCheck", 0)
        set(v) { p.edit().putLong("lastCheck", v).apply() }

    fun save(server: String, clean: String, now: Long) {
        p.edit().putString("server", server).putString("topic", Phrase.topic(clean))
            .putString("messageKey", Phrase.hex(Phrase.messageKey(clean)))
            .putLong("lastAt", now).putLong("lastCheck", 0).commit()
    }

    fun clear() { p.edit().clear().commit() }
}
