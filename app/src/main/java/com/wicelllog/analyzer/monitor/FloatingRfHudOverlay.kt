package com.wicelllog.analyzer.monitor

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.provider.Settings
import android.view.Gravity
import android.view.MotionEvent
import android.view.WindowManager
import android.widget.TextView
import com.wicelllog.analyzer.R
import kotlin.math.roundToInt

/**
 * Compact always-on-top Floating RF HUD overlay (`5G n78 -84dBm • Wi-Fi -51dBm`).
 * Directly solves the #1 NetMonster / WiFiman user request. Supports both draggable
 * positioning and click-through (FLAG_NOT_TOUCHABLE) mode.
 */
class FloatingRfHudOverlay(private val context: Context) {

    private val windowManager = context.getSystemService(Context.WINDOW_SERVICE) as WindowManager
    private var hudView: TextView? = null
    private var params: WindowManager.LayoutParams? = null
    private var isClickThrough = false

    fun canDrawOverlays(): Boolean = Settings.canDrawOverlays(context)

    @SuppressLint("ClickableViewAccessibility")
    fun show(clickThrough: Boolean) {
        if (!canDrawOverlays()) return
        if (hudView != null) {
            updateClickThrough(clickThrough)
            return
        }
        isClickThrough = clickThrough

        val density = context.resources.displayMetrics.density
        val padH = (10 * density).roundToInt()
        val padV = (5 * density).roundToInt()

        val bg = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = 14 * density
            setColor(Color.argb(215, 8, 16, 24))
            setStroke((1 * density).roundToInt(), Color.argb(170, 46, 229, 157))
        }

        val tv = TextView(context).apply {
            text = context.getString(R.string.app_name)
            textSize = 11.5f
            setTextColor(Color.rgb(235, 245, 250))
            typeface = Typeface.MONOSPACE
            background = bg
            setPadding(padH, padV, padH, padV)
        }

        val layoutParams = WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            buildFlags(clickThrough),
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = (16 * density).roundToInt()
            y = (96 * density).roundToInt()
        }

        var startX = 0
        var startY = 0
        var touchX = 0f
        var touchY = 0f
        tv.setOnTouchListener { _, event ->
            if (isClickThrough) return@setOnTouchListener false
            when (event.action) {
                MotionEvent.ACTION_DOWN -> {
                    startX = layoutParams.x
                    startY = layoutParams.y
                    touchX = event.rawX
                    touchY = event.rawY
                    true
                }
                MotionEvent.ACTION_MOVE -> {
                    layoutParams.x = startX + (event.rawX - touchX).roundToInt()
                    layoutParams.y = startY + (event.rawY - touchY).roundToInt()
                    runCatching { windowManager.updateViewLayout(tv, layoutParams) }
                    true
                }
                else -> false
            }
        }

        runCatching {
            windowManager.addView(tv, layoutParams)
            hudView = tv
            params = layoutParams
        }
    }

    fun updateText(line: String) {
        val tv = hudView ?: return
        tv.post { tv.text = line }
    }

    fun updateClickThrough(clickThrough: Boolean) {
        isClickThrough = clickThrough
        val tv = hudView ?: return
        val lp = params ?: return
        lp.flags = buildFlags(clickThrough)
        runCatching { windowManager.updateViewLayout(tv, lp) }
    }

    fun hide() {
        val tv = hudView ?: return
        runCatching { windowManager.removeView(tv) }
        hudView = null
        params = null
    }

    private fun buildFlags(clickThrough: Boolean): Int {
        var flags = WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
            WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN
        if (clickThrough) {
            flags = flags or WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE
        }
        return flags
    }
}
