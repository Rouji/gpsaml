package at.r0.gpsaml

/**
 * Single-use, expiring bridge between MainActivity and the exported
 * [SamlCallbackActivity]. MainActivity calls [begin] when launching the
 * browser; the callback consumes the pending marker and stores the parsed
 * result via [storeResult]; MainActivity then [consumeResult]s it from
 * onNewIntent. Credential values are never carried in Intent extras on
 * the callback path. All entries expire after 5 minutes.
 */
object SamlSession {
    private const val TTL_MS = 5L * 60 * 1000

    data class PendingResult(val portal: String, val data: GpProtocol.SamlAuthData)

    /** Consumed pending marker. [headless] means the login was started from
     *  the Quick Settings tile: the callback starts the VPN directly,
     *  without MainActivity or its confirmation dialog. */
    data class Pending(val portal: String, val headless: Boolean)

    private var pendingPortal: String? = null
    private var pendingHeadless: Boolean = false
    private var pendingExpiresAt: Long = 0L
    private var resultPortal: String? = null
    private var result: GpProtocol.SamlAuthData? = null
    private var resultExpiresAt: Long = 0L

    fun begin(portal: String, headless: Boolean = false) {
        synchronized(this) {
            pendingPortal = portal
            pendingHeadless = headless
            pendingExpiresAt = System.currentTimeMillis() + TTL_MS
            resultPortal = null
            result = null
            resultExpiresAt = 0L
        }
    }

    fun hasPending(): Boolean = synchronized(this) {
        if (pendingPortal == null || System.currentTimeMillis() >= pendingExpiresAt) {
            pendingPortal = null
            pendingExpiresAt = 0L
            false
        } else true
    }

    /** Consumes the pending marker (single-use); null if absent/expired. */
    fun consumePending(): Pending? = synchronized(this) {
        if (!hasPendingLocked()) return@synchronized null
        val pending = Pending(pendingPortal!!, pendingHeadless)
        pendingPortal = null
        pendingHeadless = false
        pendingExpiresAt = 0L
        pending
    }

    private fun hasPendingLocked(): Boolean {
        if (pendingPortal == null || System.currentTimeMillis() >= pendingExpiresAt) {
            pendingPortal = null
            pendingExpiresAt = 0L
            return false
        }
        return true
    }

    fun storeResult(portal: String, data: GpProtocol.SamlAuthData) {
        synchronized(this) {
            resultPortal = portal
            result = data
            resultExpiresAt = System.currentTimeMillis() + TTL_MS
        }
    }

    /** Consumes the stored result (single-use); null if absent/expired. */
    fun consumeResult(): PendingResult? = synchronized(this) {
        val data = result
        val portal = resultPortal
        val expiresAt = resultExpiresAt
        // Always clear, even on expiry, so a result can never be replayed.
        result = null
        resultPortal = null
        resultExpiresAt = 0L
        if (data == null || portal == null || System.currentTimeMillis() >= expiresAt) return@synchronized null
        PendingResult(portal, data)
    }
}
