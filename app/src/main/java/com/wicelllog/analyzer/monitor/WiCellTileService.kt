package com.wicelllog.analyzer.monitor

import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.wicelllog.analyzer.WiCellLogApp

class WiCellTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val repo = (application as WiCellLogApp).container.repository
        val wasActive = repo.isLoggingActive.value
        if (wasActive) {
            RfMonitorService.stop(this)
            updateTileState(active = false)
        } else {
            RfMonitorService.start(this, recordSession = true)
            updateTileState(active = true)
        }
    }

    private fun refreshTile() {
        val active = (application as WiCellLogApp).container.repository.isLoggingActive.value
        updateTileState(active)
    }

    private fun updateTileState(active: Boolean) {
        val tile = qsTile ?: return
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "WiCellLog"
        tile.updateTile()
    }
}
