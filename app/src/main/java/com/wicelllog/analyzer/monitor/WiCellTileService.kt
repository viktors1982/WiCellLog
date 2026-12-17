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
        if (repo.isLoggingActive.value) {
            RfMonitorService.stop(this)
        } else {
            RfMonitorService.start(this, recordSession = true)
        }
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val active = (application as WiCellLogApp).container.repository.isLoggingActive.value
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "WiCellLog"
        tile.updateTile()
    }
}
