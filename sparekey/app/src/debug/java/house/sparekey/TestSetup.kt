package house.sparekey

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import java.util.UUID
import kotlin.concurrent.thread

/** Debug builds only: lets scripts/e2e.sh play the other device. */
class TestSetup : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        val server = i.getStringExtra("server")
        val clean = Phrase.clean(i.getStringExtra("phrase") ?: "")
        when (i.getStringExtra("do")) {
            "send" -> { // what the other device does
                val done = goAsync()
                thread {
                    val id = UUID.randomUUID().toString()
                    try {
                        Relay(server!!).send(Phrase.topic(clean!!), Message.setPin(Phrase.messageKey(clean),
                            Message.SetPin(id, System.currentTimeMillis(), i.getStringExtra("pin")!!, Phrase.token(clean))))
                        say("sent $id")
                    } catch (e: Exception) { say("send failed $e") } finally { done.finish() }
                }
            }
            "network" -> Listener.job(c) // the same job a new network starts
            "replies" -> {
                val done = goAsync()
                thread {
                    try { say("replies " + Relay(server!!).read(Phrase.topic(clean!!)).mapNotNull { Message.readReply(Phrase.messageKey(clean), it) }) }
                    catch (e: Exception) { say("read failed $e") } finally { done.finish() }
                }
            }
        }
    }
    private fun say(s: String) { Log.i("SpareKeyTest", s) }
}
