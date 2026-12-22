package com.example.ui.screens

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.R
import kotlin.math.ceil

private val SplashPureBlack = Color(0xFF000000)
private val SplashGoldDeep = Color(0xFF9C721D)
private val SplashGoldBright = Color(0xFFF6D365)
private val SplashGoldLight = Color(0xFFFFEBA8)
private val SplashGoldTrack = Color(0xFF1F1A10)
private val SplashMutedGold = Color(0xFFCBB279)

@Composable
fun SplashScreen(
    isArabic: Boolean,
    durationMillis: Int = 3500,
    onFinished: () -> Unit,
) {
    val progress = remember { Animatable(0f) }

    LaunchedEffect(Unit) {
        progress.animateTo(
            targetValue = 1f,
            animationSpec = tween(durationMillis = durationMillis, easing = LinearEasing),
        )
        onFinished()
    }

    val remainingSeconds = ceil((1f - progress.value) * (durationMillis / 1000f))
        .toInt()
        .coerceAtLeast(0)
    val percent = (progress.value * 100f).toInt().coerceIn(0, 100)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(SplashPureBlack)
            .windowInsetsPadding(WindowInsets.safeDrawing)
            .padding(horizontal = 18.dp, vertical = 28.dp)
            .testTag("splash_screen"),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        // Keep the attached 1659:948 artwork centered, bounded, and uncropped.
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth(),
            contentAlignment = Alignment.Center,
        ) {
            Image(
                painter = painterResource(id = R.drawable.img_splash_brand),
                contentDescription = if (isArabic) "شعار محمد الحزمي لبرمجة وتطوير تطبيقات الأندرويد" else "App developer brand splash screen",
                contentScale = ContentScale.Fit,
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 700.dp)
                    .aspectRatio(1659f / 948f),
            )
        }

        // Golden countdown and progress bar are placed below the artwork, not over it.
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 460.dp)
                .padding(top = 18.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = if (isArabic) "ريمو انتيفيروس • جارٍ تهيئة الدرع" else "Remo Antivirus • Initializing",
                    color = SplashMutedGold,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    textAlign = TextAlign.Start,
                )
                Text(
                    text = if (isArabic) "$remainingSeconds ث  •  $percent%" else "${remainingSeconds}s  •  $percent%",
                    color = SplashGoldLight,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.testTag("splash_countdown_text"),
                )
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(6.dp)
                    .clip(RoundedCornerShape(99.dp))
                    .background(SplashGoldTrack)
                    .border(
                        width = 0.75.dp,
                        color = SplashGoldDeep.copy(alpha = 0.45f),
                        shape = RoundedCornerShape(99.dp),
                    ),
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxHeight()
                        .fillMaxWidth(progress.value.coerceIn(0.02f, 1f))
                        .clip(RoundedCornerShape(99.dp))
                        .background(
                            Brush.horizontalGradient(
                                colors = listOf(SplashGoldDeep, SplashGoldBright, SplashGoldLight),
                            )
                        )
                        .testTag("splash_progress_bar"),
                )
            }

            Spacer(modifier = Modifier.height(2.dp))
        }
    }
}
