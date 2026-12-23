package org.nexus.android.ui

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.unit.dp
import kotlin.math.cos
import kotlin.math.sin
import org.nexus.android.ui.theme.NexusTheme

/** Decorative only. Read animation values while drawing, independently of traffic samples. */
@Composable
internal fun ConnectionRibbon(state: HeroConnectionState, exit: String, still: Boolean) {
    val colors = MaterialTheme.colorScheme
    val ext = NexusTheme.colors
    val connected = state == HeroConnectionState.CONNECTED
    val intensity = animateFloatAsState(
        when (state) {
            HeroConnectionState.CONNECTED -> 1f
            HeroConnectionState.STARTING -> .55f
            else -> .18f
        },
        tween(if (still) 0 else 420), label = "connectionLight",
    )
    val pulse = remember { Animatable(1f) }
    val previous = remember { mutableStateOf(exit) }
    LaunchedEffect(exit, connected, still) {
        val changed = previous.value != exit
        previous.value = exit
        if (changed && connected && !still) {
            pulse.snapTo(0f)
            pulse.animateTo(1f, tween(560))
        } else pulse.snapTo(1f)
    }
    Canvas(Modifier.fillMaxWidth().height(58.dp)) {
        val w = size.width / 12
        if (w == 0f) return@Canvas
        val h = size.height
        val light = intensity.value
        repeat(12) { index ->
            val t = index / 11f
            val progress = (pulse.value * 1.6f - t * .6f).coerceIn(0f, 1f)
            val lift = 4 * progress * (1 - progress)
            val angle = t * 6.28f + .3f
            val center = h * (.51f + .17f * sin(angle) - .12f * lift)
            val tilt = h * .17f * 6.28f * cos(angle) / (11 * w) * h * .30f
            val tint = if (t < .5f) lerp(colors.primary, ext.telemetryDownload, t * 2)
                else lerp(ext.telemetryDownload, ext.protocolQuic, t * 2 - 1)
            val x = index * w
            drawRect(
                Brush.linearGradient(
                    0f to tint.copy(alpha = 0f), .33f to tint.copy(alpha = .26f * light),
                    .48f to tint.copy(alpha = .76f * light), .50f to colors.onSurface.copy(alpha = light),
                    .53f to tint.copy(alpha = .44f * light), .61f to tint.copy(alpha = .75f * light),
                    1f to tint.copy(alpha = 0f),
                    start = Offset(x + w / 2 + tilt, center - h * .38f),
                    end = Offset(x + w / 2 - tilt, center + h * .38f),
                ),
                topLeft = Offset(x, 0f), size = Size(w, h),
            )
        }
    }
}
