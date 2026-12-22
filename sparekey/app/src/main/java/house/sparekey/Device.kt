package house.sparekey

import android.app.AlarmManager
import android.app.PendingIntent
import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import android.util.Log
import kotlin.concurrent.thread

private const val TAG = "SpareKey"

class Admin : DeviceAdminReceiver()

fun admin(c: Context) = ComponentName(c, Admin::class.java)
fun policy(c: Context): DevicePolicyManager = c.getSystemService(DevicePolicyManager::class.java)
fun isOwner(c: Context) = policy(c).isDeviceOwnerApp(c.packageName)

object Listener {
    private const val JOB = 1
    private const val EVERY = 15 * 60 * 1000L

    /**
     * Two ways to check, because each misses cases: an alarm that also fires while the device
     * sleeps, and a job that runs as soon as there is a network again.
     */
    fun start(c: Context) {
        if (!Store(c).ready) return
        c.getSystemService(AlarmManager::class.java)
            .setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + EVERY, alarm(c))
        job(c)
    }

    fun job(c: Context) {
        c.getSystemService(JobScheduler::class.java).schedule(
            JobInfo.Builder(JOB, ComponentName(c, CheckJob::class.java))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).build())
    }

    fun stop(c: Context) {
        c.getSystemService(AlarmManager::class.java).cancel(alarm(c))
        c.getSystemService(JobScheduler::class.java).cancel(JOB)
    }

    private fun alarm(c: Context) = PendingIntent.getBroadcast(c, 0, Intent(c, Wake::class.java), PendingIntent.FLAG_IMMUTABLE)

    /** One look at the relay. Throws when it can't be reached. */
    @Synchronized
    fun check(c: Context) {
        val store = Store(c)
        if (!store.ready || !isOwner(c)) return
        val relay = Relay(store.server)
        val key = store.messageKey
        val found = Message.newest(key, relay.read(store.topic), store.lastAt, System.currentTimeMillis())
        store.lastCheck = System.currentTimeMillis()
        if (found == null) return
        store.lastAt = found.at // first, so a crash can't make it run twice
        val reply = try {
            if (policy(c).resetPasswordWithToken(admin(c), found.pin, found.token, 0)) Message.Reply(found.id, true, "The new PIN is set.")
            else Message.Reply(found.id, false, "Android refused the new PIN. The device may need a longer one, or its spare key was never confirmed.")
        } catch (e: Exception) {
            Message.Reply(found.id, false, "Android refused the new PIN (${e.javaClass.simpleName}).")
        }
        Log.i(TAG, "new PIN command: ok=${reply.ok}")
        relay.send(store.topic, Message.reply(key, reply))
    }
}

class Wake : BroadcastReceiver() {
    override fun onReceive(c: Context, intent: Intent) {
        Listener.start(c)
        val done = goAsync()
        thread {
            try { Listener.check(c) } catch (e: Exception) { Log.i(TAG, "check failed: ${e.javaClass.simpleName}") } finally { done.finish() }
        }
    }
}

class CheckJob : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        thread {
            val again = try { Listener.check(this); false } catch (e: Exception) { Log.i(TAG, "check failed: ${e.javaClass.simpleName}"); true }
            jobFinished(params, again)
        }
        return true
    }
    override fun onStopJob(params: JobParameters) = true
}
