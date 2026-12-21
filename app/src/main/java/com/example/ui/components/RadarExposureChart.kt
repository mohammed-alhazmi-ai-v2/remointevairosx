package com.example.ui.components

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.example.security.engine.RadarAxisScore
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

/**
 * Custom animated 5-axis Attack-Surface Radar Polygon Chart drawn on Compose Canvas.
 */
@Composable
fun RadarExposureChart(
    axes: List<RadarAxisScore>,
    accentColor: Color = MaterialTheme.colorScheme.primary,
    labelColor: Color = MaterialTheme.colorScheme.onSurface,
    gridColor: Color = MaterialTheme.colorScheme.outlineVariant,
    size: Dp = 250.dp,
    modifier: Modifier = Modifier,
) {
    val animFactor by animateFloatAsState(
        targetValue = 1f,
        animationSpec = tween(durationMillis = 850, easing = FastOutSlowInEasing),
        label = "radar_grow",
    )

    Box(
        modifier = modifier.size(size),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            if (axes.size < 3) return@Canvas
            val count = axes.size
            val center = Offset(this.size.width / 2f, this.size.height / 2f)
            val radius = (this.size.minDimension / 2f) - 34.dp.toPx()
            val angleStep = (2.0 * PI) / count
            val startAngle = -PI / 2.0

            // Draw concentric pentagon grid levels
            listOf(0.25f, 0.5f, 0.75f, 1f).forEach { level ->
                val poly = Path()
                for (i in 0 until count) {
                    val angle = startAngle + i * angleStep
                    val x = center.x + (radius * level * cos(angle)).toFloat()
                    val y = center.y + (radius * level * sin(angle)).toFloat()
                    if (i == 0) poly.moveTo(x, y) else poly.lineTo(x, y)
                }
                poly.close()
                drawPath(
                    path = poly,
                    color = gridColor.copy(alpha = if (level == 1f) 0.9f else 0.5f),
                    style = Stroke(width = if (level == 1f) 1.5.dp.toPx() else 1.dp.toPx()),
                )
            }

            // Draw axis spokes + labels
            val paint = android.graphics.Paint().apply {
                color = labelColor.toArgb()
                textSize = 12.dp.toPx()
                isAntiAlias = true
                textAlign = android.graphics.Paint.Align.CENTER
                isFakeBoldText = true
            }

            for (i in 0 until count) {
                val angle = startAngle + i * angleStep
                val endX = center.x + (radius * cos(angle)).toFloat()
                val endY = center.y + (radius * sin(angle)).toFloat()
                drawLine(
                    color = gridColor.copy(alpha = 0.55f),
                    start = center,
                    end = Offset(endX, endY),
                    strokeWidth = 1.dp.toPx(),
                )
                val labelX = center.x + ((radius + 20.dp.toPx()) * cos(angle)).toFloat()
                val labelY = center.y + ((radius + 20.dp.toPx()) * sin(angle)).toFloat() + 4.dp.toPx()
                drawContext.canvas.nativeCanvas.drawText(
                    "${axes[i].labelAr} ${axes[i].score}%",
                    labelX,
                    labelY,
                    paint,
                )
            }

            // Draw animated value polygon
            val dataPath = Path()
            val vertices = mutableListOf<Offset>()
            for (i in 0 until count) {
                val angle = startAngle + i * angleStep
                val ratio = (axes[i].score.coerceIn(0, 100) / 100f) * animFactor
                val x = center.x + (radius * ratio * cos(angle)).toFloat()
                val y = center.y + (radius * ratio * sin(angle)).toFloat()
                vertices.add(Offset(x, y))
                if (i == 0) dataPath.moveTo(x, y) else dataPath.lineTo(x, y)
            }
            dataPath.close()

            drawPath(
                path = dataPath,
                brush = Brush.radialGradient(
                    colors = listOf(
                        accentColor.copy(alpha = 0.42f),
                        accentColor.copy(alpha = 0.16f),
                    ),
                    center = center,
                    radius = radius,
                ),
            )
            drawPath(
                path = dataPath,
                color = accentColor,
                style = Stroke(width = 2.6.dp.toPx()),
            )

            // Draw glowing vertex dots
            vertices.forEach { v ->
                drawCircle(
                    color = accentColor.copy(alpha = 0.28f),
                    radius = 7.dp.toPx(),
                    center = v,
                )
                drawCircle(
                    color = accentColor,
                    radius = 4.dp.toPx(),
                    center = v,
                )
            }
        }
    }
}
