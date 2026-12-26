package at.r0.gpsaml

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.IBinder
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlin.concurrent.thread

/**
 * Quick Settings tile: one tap disconnects when the tunnel is up, or
 * starts a headless SAML login (browser only — MainActivity never
 * appears) when it is not. Tile state is refreshed live by
 * [GpVpnService] via [refreshTile], not only when the QS panel opens.
 */
class GpTileService : TileService() {

    companion object {
        /** Bound instance while QS is open; null otherwise. */
        @Volatile private var bound: GpTileService? = null

        /** Called by [GpVpnService] whenever [GpVpnService.active] changes. */
        fun refreshTile() = bound?.refresh()
    }

    override fun onBind(intent: Intent?): IBinder {
        bound = this
        return super.onBind(intent)!!
    }

    override fun onUnbind(intent: Intent?): Boolean {
        bound = null
        return super.onUnbind(intent)
    }

    override fun onStartListening() {
        super.onStartListening()
        refresh()
    }

    override fun onClick() {
        super.onClick()
        if (GpVpnService.active) {
            startService(Intent(this, GpVpnService::class.java).setAction(GpVpnService.ACTION_STOP))
            refresh()
        } else {
            headlessConnect()
        }
    }

    /** Prelogin + browser launch without MainActivity. Falls back to
     *  MainActivity (no auto-connect) if there is no saved portal or the
     *  prelogin fails, so the user can enter a portal manually. */
    private fun headlessConnect() {
        val portal = getSharedPreferences(MainActivity.PREFS, MODE_PRIVATE)
            .getString(MainActivity.KEY_LAST_PORTAL, null)
            ?.takeIf { it.isNotBlank() }
            ?: run { openMainActivity(); return }
        thread(name = "gp-tile-prelogin", isDaemon = true) {
            try {
                when (val result = GpHttp.portalPrelogin(portal, IdentityStore.load(this), true)) {
                    is GpProtocol.PreloginResult.Saml -> {
                        SamlSession.begin(portal, headless = true)
                        ExternalSaml.launch(this, result.saml) { intent ->
                            startActivityAndCollapse(
                                PendingIntent.getActivity(
                                    this, 0, intent,
                                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                                ),
                            )
                        }
                    }
                    else -> openMainActivity()
                }
            } catch (_: Exception) {
                openMainActivity()
            }
        }
    }

    private fun openMainActivity() {
        startActivityAndCollapse(
            PendingIntent.getActivity(
                this, 1,
                Intent(this, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                },
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            ),
        )
    }

    private fun refresh() {
        qsTile?.let { tile ->
            tile.state = if (GpVpnService.active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            tile.label = if (GpVpnService.active) "VPN Connected" else "GlobalProtect"
            // White-on-transparent: QS renders tile icons as monochrome
            // templates, so a light-background icon becomes a solid blob.
            tile.icon = Icon.createWithResource(this, R.drawable.ic_tile)
            tile.updateTile()
        }
    }
}
