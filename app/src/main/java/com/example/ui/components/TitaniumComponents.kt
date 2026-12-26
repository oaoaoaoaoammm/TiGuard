package com.example.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.localization.AppStrings
import com.example.model.AppLanguage
import com.example.model.AuditCheckItem
import com.example.model.CheckStatus
import com.example.model.SettingsTarget
import com.example.ui.theme.BrandShieldBackdrop
import com.example.ui.theme.ExpressiveSpatialSpringFloat
import com.example.ui.theme.GeminiGradStartDark
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.LocalIsDarkTheme
import com.example.ui.theme.expressiveSpatialSpring
import com.example.ui.theme.geminiGradientColors
import com.example.ui.theme.liquidBorderBrush
import com.example.ui.theme.liquidSurfaceColor
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun GoogleShieldLogoMark(
    modifier: Modifier = Modifier
) {
    val isDark = LocalIsDarkTheme.current
    val backdrop = if (isDark) BrandShieldBackdrop else Color(0xFFF6F8FB)
    val borderColor = if (isDark) {
        Color.White.copy(alpha = 0.16f)
    } else {
        Color(0xFF1D2430).copy(alpha = 0.12f)
    }
    val shieldFillColor = if (isDark) Color(0xFFEDF2F7) else Color(0xFF1D2430)
    val accentCheckColor = if (isDark) Color(0xFF137333) else Color(0xFF46C978)
    val tileShape = RoundedCornerShape(11.dp)

    Box(
        modifier = modifier
            .sizeIn(minWidth = 36.dp, minHeight = 36.dp)
            .clip(tileShape)
            .background(backdrop)
            .border(1.dp, borderColor, tileShape),
        contentAlignment = Alignment.Center
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .drawWithCache {
                    val w = size.width
                    val h = size.height
                    if (w <= 2f || h <= 2f) {
                        return@drawWithCache onDrawBehind { }
                    }
                    fun sx(vx: Float) = ((vx - 54f) / 72f + 0.5f) * w
                    fun sy(vy: Float) = ((vy - 54f) / 72f + 0.5f) * h

                    val shield = Path().apply {
                        moveTo(sx(39f), sy(29f))
                        lineTo(sx(69f), sy(29f))
                        quadraticTo(sx(75f), sy(29f), sx(75f), sy(35f))
                        lineTo(sx(75f), sy(51f))
                        cubicTo(sx(75f), sy(64.8f), sx(66.2f), sy(73.8f), sx(54f), sy(79f))
                        cubicTo(sx(41.8f), sy(73.8f), sx(33f), sy(64.8f), sx(33f), sy(51f))
                        lineTo(sx(33f), sy(35f))
                        quadraticTo(sx(33f), sy(29f), sx(39f), sy(29f))
                        close()
                    }
                    val checkPath = Path().apply {
                        moveTo(sx(44.5f), sy(53.0f))
                        lineTo(sx(51.0f), sy(59.5f))
                        lineTo(sx(63.5f), sy(47.0f))
                    }
                    val checkStroke = Stroke(
                        width = (w * (6.0f / 72f)).coerceAtLeast(1.8f),
                        cap = StrokeCap.Round,
                        join = StrokeJoin.Round
                    )

                    onDrawBehind {
                        drawPath(path = shield, color = shieldFillColor)
                        drawPath(path = checkPath, color = accentCheckColor, style = checkStroke)
                    }
                }
        )
    }
}

@Composable
fun scoreAccentColor(score: Int): Color = when {
    score >= 70 -> MaterialTheme.colorScheme.secondary
    score >= 50 -> MaterialTheme.colorScheme.tertiary
    else -> MaterialTheme.colorScheme.error
}

@Composable
fun statusAccentColor(status: CheckStatus): Color = when (status) {
    CheckStatus.PASS -> MaterialTheme.colorScheme.secondary
    CheckStatus.WARNING -> MaterialTheme.colorScheme.tertiary
    CheckStatus.CRITICAL -> MaterialTheme.colorScheme.error
    CheckStatus.INFO -> MaterialTheme.colorScheme.primary
    CheckStatus.UNREADABLE -> MaterialTheme.colorScheme.onSurfaceVariant
}

@Composable
fun statusContainerColor(status: CheckStatus): Color = when (status) {
    CheckStatus.PASS -> MaterialTheme.colorScheme.secondaryContainer
    CheckStatus.WARNING -> MaterialTheme.colorScheme.tertiaryContainer
    CheckStatus.CRITICAL -> MaterialTheme.colorScheme.errorContainer
    CheckStatus.INFO -> MaterialTheme.colorScheme.primaryContainer
    CheckStatus.UNREADABLE -> MaterialTheme.colorScheme.surfaceContainerHigh
}

private val TIMESTAMP_FMT_RU = object : ThreadLocal<SimpleDateFormat>() {
    override fun initialValue(): SimpleDateFormat =
        SimpleDateFormat("dd MMM, HH:mm", Locale.forLanguageTag("ru-RU"))
}

private val TIMESTAMP_FMT_EN = object : ThreadLocal<SimpleDateFormat>() {
    override fun initialValue(): SimpleDateFormat =
        SimpleDateFormat("dd MMM, HH:mm", Locale.US)
}

fun formatTimestamp(timestamp: Long, language: AppLanguage): String {
    val fmt = if (language.resolved() == AppLanguage.RU) TIMESTAMP_FMT_RU.get() else TIMESTAMP_FMT_EN.get()
    return fmt?.format(Date(timestamp)).orEmpty()
}

/**
 * Minimal frosted liquid glass container with top-to-bottom specular hairline rim.
 */
@Composable
fun TitaniumCard(
    modifier: Modifier = Modifier,
    accentBorder: Color? = null,
    borderColor: Color? = null,
    backgroundColor: Color = liquidSurfaceColor(),
    contentPadding: PaddingValues = PaddingValues(16.dp),
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val shape = RoundedCornerShape(24.dp)
    val rimBrush = if (borderColor != null) {
        Brush.verticalGradient(listOf(borderColor, borderColor.copy(alpha = 0.55f)))
    } else {
        liquidBorderBrush(accentBorder)
    }

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .then(
                if (onClick != null) {
                    Modifier
                        .clip(shape)
                        .clickable(onClick = onClick)
                } else Modifier
            ),
        shape = shape,
        color = backgroundColor,
        contentColor = MaterialTheme.colorScheme.onSurface,
        border = BorderStroke(1.dp, rimBrush),
        tonalElevation = 0.dp,
        shadowElevation = 0.dp
    ) {
        Column(modifier = Modifier.padding(contentPadding), content = content)
    }
}

@Composable
fun LanguageTogglePill(
    current: AppLanguage,
    onToggle: () -> Unit,
    modifier: Modifier = Modifier
) {
    Box(
        modifier = modifier
            .minimumInteractiveComponentSize()
            .clip(RoundedCornerShape(50))
            .background(liquidSurfaceColor(strong = false))
            .border(1.dp, liquidBorderBrush(), RoundedCornerShape(50))
            .clickable(onClick = onToggle)
            .padding(horizontal = 12.dp, vertical = 7.dp)
            .testTag("language_toggle_button"),
        contentAlignment = Alignment.Center
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            val labelText = when (current) {
                AppLanguage.AUTO -> "AUTO"
                AppLanguage.RU -> "RU"
                AppLanguage.EN -> "EN"
            }
            Text(
                text = labelText,
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                softWrap = false
            )
        }
    }
}

@Composable
fun StatusPill(
    status: CheckStatus,
    text: String,
    modifier: Modifier = Modifier
) {
    val fg = statusAccentColor(status)
    val bg = statusContainerColor(status)
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(bg.copy(alpha = 0.88f))
            .padding(horizontal = 10.dp, vertical = 4.dp)
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = fg,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun TitaniumRadarGauge(
    score: Int,
    isScanning: Boolean,
    scanProgress: Float,
    statusText: String,
    subtitleText: String,
    modifier: Modifier = Modifier,
    hasScore: Boolean = true
) {
    val animatedScore by animateFloatAsState(
        targetValue = when {
            isScanning -> scanProgress * 100f
            !hasScore -> 0f
            else -> score.toFloat()
        },
        animationSpec = if (isScanning) tween(220, easing = FastOutSlowInEasing) else ExpressiveSpatialSpringFloat,
        label = "score_arc"
    )

    val isDark = LocalIsDarkTheme.current
    val gradientStops = geminiGradientColors()
    val accent = when {
        isScanning -> gradientStops[0]
        !hasScore -> MaterialTheme.colorScheme.onSurfaceVariant
        else -> scoreAccentColor(score)
    }
    val innerGlass = if (isDark) Color(0x99161E2C) else Color(0xB8FFFFFF)
    val innerRim = if (isDark) Color.White.copy(alpha = 0.14f) else Color.White.copy(alpha = 0.92f)
    val trackColor = if (isDark) Color.White.copy(alpha = 0.10f) else Color(0xFFCFD8E6).copy(alpha = 0.65f)

    Box(
        modifier = modifier.size(188.dp),
        contentAlignment = Alignment.Center
    ) {
        if (isScanning) {
            // Only allocate & tick infinite transitions while actively scanning (0 FPS idle drain!)
            ScanningRadarRing(
                gradientStops = gradientStops,
                innerGlass = innerGlass,
                innerRim = innerRim,
                trackColor = trackColor
            )
        } else {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val diameter = size.minDimension
                if (diameter <= 2f) return@Canvas
                val center = Offset(size.width / 2f, size.height / 2f)
                val outerRadius = (diameter * 0.48f).coerceAtLeast(1f)
                val arcRadius = (diameter * 0.42f).coerceAtLeast(1f)
                val strokePx = 9.dp.toPx()
                val discRadius = (arcRadius - strokePx * 1.15f).coerceAtLeast(1f)

                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(
                            accent.copy(alpha = if (isDark) 0.16f else 0.11f),
                            gradientStops[0].copy(alpha = if (isDark) 0.08f else 0.05f),
                            Color.Transparent
                        ),
                        center = center,
                        radius = outerRadius
                    ),
                    radius = outerRadius,
                    center = center
                )

                // Frosted inner glass disc
                drawCircle(
                    color = innerGlass,
                    radius = discRadius,
                    center = center
                )
                drawCircle(
                    color = innerRim,
                    radius = discRadius,
                    center = center,
                    style = Stroke(width = 1.dp.toPx())
                )

                drawArc(
                    color = trackColor,
                    startAngle = -225f,
                    sweepAngle = 270f,
                    useCenter = false,
                    topLeft = Offset(center.x - arcRadius, center.y - arcRadius),
                    size = Size(arcRadius * 2f, arcRadius * 2f),
                    style = Stroke(width = strokePx, cap = StrokeCap.Round)
                )

                val progressSweep = (animatedScore / 100f).coerceIn(0f, 1f) * 270f
                val arcColors = if (score >= 78) {
                    listOf(gradientStops[0], gradientStops[1], accent)
                } else {
                    listOf(gradientStops[0], accent)
                }
                if (progressSweep > 0.5f) {
                    drawArc(
                        brush = Brush.linearGradient(colors = arcColors),
                        startAngle = -225f,
                        sweepAngle = progressSweep,
                        useCenter = false,
                        topLeft = Offset(center.x - arcRadius, center.y - arcRadius),
                        size = Size(arcRadius * 2f, arcRadius * 2f),
                        style = Stroke(width = strokePx, cap = StrokeCap.Round)
                    )
                }
            }
        }

        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier
                .widthIn(max = 126.dp)
                .padding(horizontal = 4.dp)
        ) {
            Text(
                text = when {
                    isScanning -> "${(scanProgress * 100).toInt()}%"
                    !hasScore -> "—"
                    else -> "$score%"
                },
                style = MaterialTheme.typography.displayLarge.copy(
                    fontSize = 38.sp,
                    lineHeight = 40.sp,
                    fontWeight = FontWeight.Bold
                ),
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                softWrap = false
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = statusText,
                style = MaterialTheme.typography.labelSmall,
                color = accent,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (subtitleText.isNotBlank()) {
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = subtitleText,
                    style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun ScanningRadarRing(
    gradientStops: List<Color>,
    innerGlass: Color,
    innerRim: Color,
    trackColor: Color
) {
    val infinite = rememberInfiniteTransition(label = "ring_motion")
    val spinAngle by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1800, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "spin_angle"
    )
    val pulse by infinite.animateFloat(
        initialValue = 0.94f,
        targetValue = 1.03f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1400, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulse_ring"
    )
    Canvas(modifier = Modifier.fillMaxSize()) {
        val diameter = size.minDimension
        if (diameter <= 2f) return@Canvas
        val center = Offset(size.width / 2f, size.height / 2f)
        val outerRadius = (diameter * 0.48f).coerceAtLeast(1f)
        val arcRadius = (diameter * 0.42f).coerceAtLeast(1f)
        val strokePx = 9.dp.toPx()
        val discRadius = (arcRadius - strokePx * 1.15f).coerceAtLeast(1f)

        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(
                    gradientStops[0].copy(alpha = 0.18f),
                    gradientStops[2].copy(alpha = 0.10f),
                    Color.Transparent
                ),
                center = center,
                radius = (outerRadius * pulse).coerceAtLeast(1f)
            ),
            radius = (outerRadius * pulse).coerceAtLeast(1f),
            center = center
        )
        drawCircle(
            color = innerGlass,
            radius = discRadius,
            center = center
        )
        drawCircle(
            color = innerRim,
            radius = discRadius,
            center = center,
            style = Stroke(width = 1.dp.toPx())
        )
        drawArc(
            color = trackColor,
            startAngle = -225f,
            sweepAngle = 270f,
            useCenter = false,
            topLeft = Offset(center.x - arcRadius, center.y - arcRadius),
            size = Size(arcRadius * 2f, arcRadius * 2f),
            style = Stroke(width = strokePx, cap = StrokeCap.Round)
        )
        rotate(degrees = spinAngle, pivot = center) {
            drawArc(
                brush = Brush.sweepGradient(
                    colorStops = arrayOf(
                        0.0f to Color.Transparent,
                        0.38f to gradientStops[0].copy(alpha = 0.28f),
                        0.75f to gradientStops[1].copy(alpha = 0.90f),
                        1.0f to gradientStops[2]
                    ),
                    center = center
                ),
                startAngle = 0f,
                sweepAngle = 235f,
                useCenter = false,
                topLeft = Offset(center.x - arcRadius, center.y - arcRadius),
                size = Size(arcRadius * 2f, arcRadius * 2f),
                style = Stroke(width = strokePx, cap = StrokeCap.Round)
            )
        }
    }
}

@Composable
fun TitaniumScoreTrendChart(
    scores: List<Int>,
    modifier: Modifier = Modifier
) {
    if (scores.isEmpty()) return
    val chartScores = scores.takeLast(12)
    val gradientStops = geminiGradientColors()
    val gridColor = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.65f)
    val dotStrokeColor = liquidSurfaceColor(strong = true)
    val goodColor = MaterialTheme.colorScheme.secondary
    val warnColor = MaterialTheme.colorScheme.tertiary
    val badColor = MaterialTheme.colorScheme.error

    Canvas(
        modifier = modifier
            .fillMaxWidth()
            .height(148.dp)
            .padding(top = 10.dp, bottom = 4.dp, start = 4.dp, end = 4.dp)
    ) {
        val w = size.width
        val h = size.height
        if (w <= 2f || h <= 2f) return@Canvas
        val padTop = 14.dp.toPx()
        val padBottom = 14.dp.toPx()
        val usableH = (h - padTop - padBottom).coerceAtLeast(1f)
        val bottomY = (h - padBottom).coerceAtLeast(padTop + 1f)

        listOf(0f, 0.25f, 0.5f, 0.75f, 1f).forEach { fraction ->
            val y = padTop + usableH * (1f - fraction)
            drawLine(
                color = gridColor,
                start = Offset(0f, y),
                end = Offset(w, y),
                strokeWidth = 1.dp.toPx(),
                pathEffect = PathEffect.dashPathEffect(floatArrayOf(6f, 8f), 0f)
            )
        }

        val stepX = if (chartScores.size == 1) 0f else w / (chartScores.size - 1)
        val points = chartScores.mapIndexed { index, value ->
            val x = if (chartScores.size == 1) w / 2f else index * stepX
            val y = padTop + usableH * (1f - (value.coerceIn(0, 100) / 100f))
            Offset(x, y)
        }

        if (points.size >= 2) {
            val linePath = Path().apply {
                moveTo(points.first().x, points.first().y)
                for (i in 1 until points.size) {
                    val prev = points[i - 1]
                    val curr = points[i]
                    val midX = (prev.x + curr.x) / 2f
                    cubicTo(midX, prev.y, midX, curr.y, curr.x, curr.y)
                }
            }
            val fillPath = Path().apply {
                moveTo(points.first().x, bottomY)
                lineTo(points.first().x, points.first().y)
                for (i in 1 until points.size) {
                    val prev = points[i - 1]
                    val curr = points[i]
                    val midX = (prev.x + curr.x) / 2f
                    cubicTo(midX, prev.y, midX, curr.y, curr.x, curr.y)
                }
                lineTo(points.last().x, bottomY)
                close()
            }
            drawPath(
                path = fillPath,
                brush = Brush.verticalGradient(
                    colors = listOf(
                        gradientStops[0].copy(alpha = 0.22f),
                        gradientStops[1].copy(alpha = 0.06f),
                        Color.Transparent
                    ),
                    startY = padTop,
                    endY = bottomY
                )
            )
            drawPath(
                path = linePath,
                brush = Brush.horizontalGradient(colors = gradientStops),
                style = Stroke(width = 2.8.dp.toPx(), cap = StrokeCap.Round)
            )
        }

        points.forEachIndexed { idx, pt ->
            val score = chartScores[idx]
            val dotColor = when {
                score >= 78 -> goodColor
                score >= 52 -> warnColor
                else -> badColor
            }
            drawCircle(color = dotStrokeColor, radius = 6.dp.toPx(), center = pt)
            drawCircle(color = dotColor, radius = 3.8.dp.toPx(), center = pt)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AuditCheckRowCard(
    item: AuditCheckItem,
    strings: AppStrings,
    modifier: Modifier = Modifier,
    onOpenSettings: ((SettingsTarget) -> Unit)? = null,
    onInspectDetails: ((AuditCheckItem) -> Unit)? = null
) {
    var expanded by remember(item.key) { mutableStateOf(false) }
    val copy = strings.checkCopy(item.key)
    val accent = statusAccentColor(item.status)
    val icon = when (item.status) {
        CheckStatus.PASS -> Icons.Rounded.CheckCircle
        CheckStatus.WARNING -> Icons.Rounded.WarningAmber
        CheckStatus.CRITICAL -> Icons.Rounded.ErrorOutline
        CheckStatus.INFO -> Icons.Rounded.Info
        CheckStatus.UNREADABLE -> Icons.Rounded.Info
    }

    TitaniumCard(
        modifier = modifier.testTag("check_card_${item.key}"),
        accentBorder = if (expanded) accent else null,
        contentPadding = PaddingValues(14.dp),
        onClick = { expanded = !expanded }
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .background(statusContainerColor(item.status).copy(alpha = 0.85f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = strings.statusLabel(item.status),
                    tint = accent,
                    modifier = Modifier.size(20.dp)
                )
            }
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = copy.title,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = item.rawValue,
                    style = MaterialTheme.typography.labelMedium.copy(
                        fontFamily = JetBrainsMonoFontFamily
                    ),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            StatusPill(status = item.status, text = strings.statusLabel(item.status))
            Spacer(modifier = Modifier.width(2.dp))
            Icon(
                imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                contentDescription = if (expanded) "Collapse" else "Expand",
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp)
            )
        }

        AnimatedVisibility(
            visible = expanded,
            enter = expandVertically(animationSpec = expressiveSpatialSpring()),
            exit = shrinkVertically(animationSpec = expressiveSpatialSpring())
        ) {
            Column(modifier = Modifier.padding(top = 12.dp)) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f))
                Spacer(modifier = Modifier.height(10.dp))
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(50))
                            .background(MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.85f))
                            .padding(horizontal = 10.dp, vertical = 4.dp)
                    ) {
                        Text(
                            text = strings.confidenceLabel(item.confidence),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (item.pointsImpact > 0) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(50))
                                .background(statusContainerColor(item.status))
                                .padding(horizontal = 10.dp, vertical = 4.dp)
                        ) {
                            Text(
                                text = "-${item.pointsImpact} pts",
                                style = MaterialTheme.typography.labelSmall,
                                color = accent,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = item.rawValue,
                    style = MaterialTheme.typography.labelMedium.copy(
                        fontFamily = JetBrainsMonoFontFamily
                    ),
                    color = accent
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = copy.description,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (item.extraDetail.isNotBlank()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = item.extraDetail,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
                if (item.status != CheckStatus.PASS && copy.recommendation.isNotBlank()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = copy.recommendation,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
                if (onInspectDetails != null || (onOpenSettings != null && item.settingsTarget != SettingsTarget.NONE)) {
                    Spacer(modifier = Modifier.height(12.dp))
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (onInspectDetails != null) {
                            FilledTonalButton(
                                onClick = { onInspectDetails(item) },
                                shape = RoundedCornerShape(50),
                                colors = ButtonDefaults.filledTonalButtonColors(
                                    containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.90f),
                                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer
                                ),
                                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                                modifier = Modifier
                                    .minimumInteractiveComponentSize()
                                    .testTag("details_button_${item.key}")
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Policy,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = strings.detailsEvidenceButton,
                                    style = MaterialTheme.typography.labelLarge,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                        if (onOpenSettings != null && item.settingsTarget != SettingsTarget.NONE) {
                            OutlinedButton(
                                onClick = { onOpenSettings(item.settingsTarget) },
                                shape = RoundedCornerShape(50),
                                border = BorderStroke(1.dp, liquidBorderBrush(MaterialTheme.colorScheme.primary)),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    containerColor = liquidSurfaceColor(strong = false),
                                    contentColor = MaterialTheme.colorScheme.primary
                                ),
                                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
                                modifier = Modifier
                                    .minimumInteractiveComponentSize()
                                    .testTag("open_settings_${item.key}")
                            ) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = strings.openSettings,
                                    style = MaterialTheme.typography.labelLarge,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
