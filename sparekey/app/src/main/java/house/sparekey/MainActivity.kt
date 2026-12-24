package house.sparekey

import android.app.Activity
import android.app.AlertDialog
import android.app.KeyguardManager
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.os.Bundle
import android.text.InputType
import android.text.format.DateUtils
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.security.SecureRandom
import java.util.UUID
import kotlin.concurrent.thread

class MainActivity : Activity() {
    private lateinit var page: LinearLayout
    private var phrase: String? = null // shown once, in memory only
    private var server = ""
    @Volatile private var waitingFor: String? = null

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE) // no screenshots of the phrase
        val pad = dp(20)
        page = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad, pad, pad) }
        setContentView(ScrollView(this).apply {
            addView(page)
            setOnApplyWindowInsetsListener { v, i ->
                if (android.os.Build.VERSION.SDK_INT >= 30) {
                    val b = i.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime())
                    v.setPadding(b.left, b.top, b.right, b.bottom)
                }
                i
            }
        })
        home()
    }

    override fun onDestroy() { waitingFor = null; super.onDestroy() }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (phrase == null && page.tag != "home") home() else super.onBackPressed()
    }

    private fun home() {
        waitingFor = null
        val store = Store(this)
        screen("home", "Spare Key")
        if (store.ready) {
            val seen = store.lastCheck
            text(if (seen == 0L) "This device is protected. It hasn't reached the relay yet."
                 else "This device is protected. Last check: ${DateUtils.getRelativeTimeSpanString(seen)}.")
            text("Relay: ${store.server}")
            button("Check now") {
                work({ Listener.check(this); "Reached the relay." }) { home(); text(it, live = true) }
            }
            button("Turn off on this device") {
                ask("Turn off Spare Key?", "You won't be able to set a new PIN from another device. The phrase you saved stops working.", "Turn off") { turnOff() }
            }
        } else {
            text("If you forget this device's PIN, or can't type it, another device with your recovery phrase can set a new one.")
            button("Protect this device") { protect() }
        }
        button("Unlock another device") { unlock() }
    }

    private fun protect() {
        screen("protect", "Protect this device")
        if (!isOwner(this)) {
            text("Android only lets a “device owner” app set a new PIN. Connect this device to a computer with USB debugging on, and run:")
            text("adb shell dpm set-device-owner house.sparekey/.Admin", mono = true)
            text("Android refuses while any account is signed in on the device, so do it right after a reset, before you set a PIN. Then open this page again.")
            button("Back") { home() }
            return
        }
        if (!getSystemService(KeyguardManager::class.java).isDeviceSecure) {
            text("Set a PIN or password for this device in Settings first. Then come back.")
            button("Back") { home() }
            return
        }
        val address = field("Relay address", "The ntfy server both devices can reach, like https://fmd.example.com", InputType.TYPE_TEXT_VARIATION_URI)
        button("Next") {
            val s = Relay.clean(address.text.toString(), BuildConfig.DEBUG)
            if (s == null) address.error = "Use an https address." else {
                server = s
                phrase = Phrase.create()
                showPhrase()
            }
        }
        button("Back") { home() }
    }

    private fun showPhrase() {
        screen("phrase", "Save your recovery phrase")
        text("Save this in your password manager now, not only on this device. It's shown once, and anyone who has it and this device can open it.")
        text(phrase!!, mono = true)
        text("Relay: $server", mono = true)
        val typed = field("Type the last 4 characters to show you saved it", "", InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS)
        button("I saved it") {
            if (typed.text.toString().trim().uppercase() != phrase!!.takeLast(4)) typed.error = "That doesn't match the end of the phrase."
            else confirmPin()
        }
        button("Cancel") { phrase = null; home() }
    }

    // Android switches the reset token on only after the current PIN is entered once more.
    private fun confirmPin() {
        val clean = Phrase.clean(phrase!!)!!
        val set = try { policy(this).setResetPasswordToken(admin(this), Phrase.token(clean)) } catch (e: Exception) { false }
        if (!set) { text("Android won't store a spare key on this device. That happens when it had a PIN before Spare Key became device owner. Only a factory reset brings it back: after it, run the device owner command first, then set the PIN.", live = true); return }
        if (policy(this).isResetPasswordTokenActive(admin(this))) return finishSetup()
        @Suppress("DEPRECATION")
        val i = getSystemService(KeyguardManager::class.java).createConfirmDeviceCredentialIntent("Spare Key", "Enter this device's PIN to switch the spare key on")
        if (i == null) finishSetup() else @Suppress("DEPRECATION") startActivityForResult(i, 1)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(request: Int, result: Int, data: android.content.Intent?) {
        if (request == 1 && phrase != null) finishSetup()
    }

    private fun finishSetup() {
        if (!policy(this).isResetPasswordTokenActive(admin(this))) {
            text("The PIN wasn't confirmed, so the spare key isn't on yet. Tap “I saved it” to try again.", live = true)
            return
        }
        Store(this).save(server, Phrase.clean(phrase!!)!!, System.currentTimeMillis())
        phrase = null
        Listener.start(this)
        home()
    }

    private fun turnOff() {
        Listener.stop(this)
        try { policy(this).clearResetPasswordToken(admin(this)) } catch (e: Exception) { }
        Store(this).clear()
        home()
        ask("Give up device owner too?", "Do this before uninstalling the app. To protect this device again you'd need a computer, and maybe a reset.", "Give up") {
            @Suppress("DEPRECATION") policy(this).clearDeviceOwnerApp(packageName)
            home()
        }
    }

    private fun unlock() {
        screen("unlock", "Unlock another device")
        text("This sets a new PIN. The other device's screen stays locked until someone types it. Only send it when you have the device, or trust the person who does.")
        val address = field("Relay address", "https://fmd.example.com", InputType.TYPE_TEXT_VARIATION_URI)
        val secret = field("Recovery phrase", "", InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS)
        val pin = field("New PIN or password", "", InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)
        button("Set the new PIN") {
            val s = Relay.clean(address.text.toString(), BuildConfig.DEBUG)
            val clean = Phrase.clean(secret.text.toString())
            val problem = Message.pinProblem(pin.text.toString())
            when {
                s == null -> address.error = "Use an https address."
                clean == null -> secret.error = "That isn't a full phrase. Check for a typing mistake."
                problem != null -> pin.error = problem
                else -> sendPin(s, clean, pin.text.toString())
            }
        }
        button("Back") { home() }
    }

    private fun sendPin(server: String, clean: String, pin: String) {
        val id = UUID(SecureRandom().nextLong(), SecureRandom().nextLong()).toString()
        val key = Phrase.messageKey(clean)
        val topic = Phrase.topic(clean)
        val relay = Relay(server)
        work({
            relay.send(topic, Message.setPin(key, Message.SetPin(id, System.currentTimeMillis(), pin, Phrase.token(clean))))
            ""
        }) { failed ->
            if (failed.isNotEmpty()) { text(failed, live = true); return@work }
            screen("sent", "Sent")
            text("It arrives the next time the device is online and checks, usually within 15 minutes.")
            val status = text("Waiting for the device to answer…", live = true)
            button("Done") { home() }
            waitingFor = id
            thread {
                while (waitingFor == id) {
                    val r = try { relay.read(topic).mapNotNull { Message.readReply(key, it) }.firstOrNull { it.id == id } } catch (e: Exception) { null }
                    if (r != null) {
                        runOnUiThread { status.text = if (r.ok) "Done. Type the new PIN on the device." else r.text }
                        waitingFor = null
                    } else Thread.sleep(10_000)
                }
            }
        }
    }

    // Small building blocks.

    private fun work(job: () -> String, then: (String) -> Unit) {
        thread {
            val said = try { job() } catch (e: Exception) { "Can't reach the relay. Check the address and this device's internet." }
            runOnUiThread { if (!isDestroyed) then(said) }
        }
    }

    private fun screen(tag: String, title: String) {
        page.removeAllViews()
        page.tag = tag
        page.addView(TextView(this).apply {
            text = title; textSize = 26f; typeface = Typeface.SERIF; isAccessibilityHeading = true
            setPadding(0, 0, 0, dp(12)); setTextColor(ink())
        })
    }

    private fun text(s: String, mono: Boolean = false, live: Boolean = false) = TextView(this).apply {
        text = s; textSize = if (mono) 18f else 16f; setPadding(0, dp(6), 0, dp(6)); setTextColor(ink())
        if (mono) { typeface = Typeface.MONOSPACE; setTextIsSelectable(true) }
        if (live) accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        page.addView(this)
    }

    private fun field(label: String, hint: String, type: Int): EditText {
        val l = text(label)
        val e = EditText(this).apply {
            id = View.generateViewId(); this.hint = hint; inputType = InputType.TYPE_CLASS_TEXT or type
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO; minHeight = dp(48); setSingleLine()
        }
        l.labelFor = e.id
        page.addView(e)
        return e
    }

    private fun button(label: String, tap: () -> Unit) = page.addView(Button(this).apply {
        text = label; isAllCaps = false; minHeight = dp(48); textSize = 16f
        backgroundTintList = ColorStateList.valueOf(getColor(R.color.gold)); setTextColor(getColor(R.color.paper))
        setOnClickListener { tap() }
        layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) }
    })

    private fun ask(title: String, body: String, yes: String, then: () -> Unit) {
        AlertDialog.Builder(this).setTitle(title).setMessage(body).setPositiveButton(yes) { _, _ -> then() }.setNegativeButton("Cancel", null).show()
    }

    private fun ink() = if (resources.configuration.isNight()) 0xFFEDE8DD.toInt() else 0xFF26231D.toInt()
    private fun android.content.res.Configuration.isNight() =
        uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK == android.content.res.Configuration.UI_MODE_NIGHT_YES
    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()
}
