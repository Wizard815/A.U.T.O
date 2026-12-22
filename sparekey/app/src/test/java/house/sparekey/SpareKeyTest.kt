package house.sparekey

import org.junit.Assert.*
import org.junit.Test

class SpareKeyTest {
    private val phrase = Phrase.clean(Phrase.create())!!
    private val key = Phrase.messageKey(phrase)
    private fun command(at: Long, pin: String = "482913") = Message.setPin(key, Message.SetPin("id$at", at, pin, Phrase.token(phrase)))

    @Test fun phraseForgivesHowItIsTypedButNotMistakes() {
        val p = Phrase.create()
        assertEquals(Phrase.clean(p), Phrase.clean(p.lowercase().replace("-", " ")))
        val wrong = (if (p[0] == 'A') "B" else "A") + p.drop(1)
        assertNull(Phrase.clean(wrong))
        assertNull(Phrase.clean(p.dropLast(1)))
        assertNotEquals(Phrase.create(), Phrase.create())
    }

    @Test fun whatTheDeviceKeepsIsNotTheResetToken() {
        val token = Phrase.hex(Phrase.token(phrase))
        assertNotEquals(token, Phrase.hex(key))
        assertFalse(Phrase.topic(phrase).contains(token.take(16)))
        assertEquals(32, Phrase.token(phrase).size)
    }

    @Test fun onlyTheRightPhraseOpensAMessage() {
        val sealed = command(1000)
        assertNotNull(Message.open(key, Message.COMMAND, sealed))
        assertNull(Message.open(Phrase.messageKey(Phrase.clean(Phrase.create())!!), Message.COMMAND, sealed))
        assertNull(Message.open(key, Message.REPLY, sealed)) // a command can't pass as a reply
        val changed = sealed.dropLast(6) + (if (sealed.endsWith("AAAAAA")) "BBBBBB" else "AAAAAA")
        assertNull(Message.open(key, Message.COMMAND, changed))
        for (junk in listOf("", "hello", "%%%", "AAAA")) assertNull(Message.open(key, Message.COMMAND, junk))
    }

    @Test fun oldAndRepeatedCommandsAreIgnored() {
        val now = 10 * Message.VALID_MS
        assertEquals("id${now - 5}", Message.newest(key, listOf(command(now - 9), command(now - 5), "junk"), 0, now)!!.id)
        assertNull(Message.newest(key, listOf(command(now - 5)), now - 5, now))
        assertNull(Message.newest(key, listOf(command(now - Message.VALID_MS - 1)), 0, now))
        assertNull(Message.newest(key, listOf(command(now, pin = "1234")), 0, now))
    }

    @Test fun weakPinsAreRefused() {
        for (bad in listOf("", "12345", "111111", "12 3456", "1".repeat(17), "pässword")) assertNotNull(bad, Message.pinProblem(bad))
        for (good in listOf("482913", "correct-horse")) assertNull(good, Message.pinProblem(good))
    }

    @Test fun relayMustBeHttps() {
        assertEquals("https://a.example", Relay.clean(" a.example/ "))
        for (bad in listOf("http://a.example", "https://u:p@a.example", "", "https://a.example?x=1", "ftp://a.example")) assertNull(bad, Relay.clean(bad))
        assertEquals("http://10.0.2.2:8080", Relay.clean("http://10.0.2.2:8080", allowHttp = true))
    }

    @Test fun relayAnswersAreReadLineByLine() {
        assertEquals(listOf("hi"), Relay.messages(listOf("{\"event\":\"open\"}", "{\"event\":\"message\",\"message\":\"hi\"}", "oops")))
    }
}
