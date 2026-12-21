package com.example.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.LockClock
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.example.R
import kotlinx.coroutines.launch

private data class OnboardingPage(
    val icon: ImageVector,
    val titleAr: String,
    val bodyAr: String,
    val highlightAr: String,
    val titleEn: String,
    val bodyEn: String,
    val highlightEn: String,
)

private val onboardingPages = listOf(
    OnboardingPage(
        icon = Icons.Rounded.Radar,
        titleAr = "فحص عميق وحذف نهائي للتهديدات",
        bodyAr = "يفحص ريمو انتيفيروس التطبيقات المثبتة وملفات الهاتف والذاكرة الخارجية (SD) لاكتشاف الفيروسات وبرامج التجسس والفدية، مع إمكانية حذف الملفات الضارة نهائياً أو إزالة التطبيقات المشبوهة فوراً.",
        highlightAr = "كشف متعدد الطبقات + حذف فعلي",
        titleEn = "Deep Scan & Real Threat Removal",
        bodyEn = "Scans installed apps, phone files, and external SD cards for malware, spyware, and ransomware, with permanent SAF file deletion and instant app uninstall actions.",
        highlightEn = "Multi-layer detection + real removal",
    ),
    OnboardingPage(
        icon = Icons.Rounded.Shield,
        titleAr = "حظر محلي للتطبيقات وفحص الويب",
        bodyAr = "يستخدم الجدار VPN محليًا لتوجيه التطبيقات المحظورة إلى نفق يسقط حزمها؛ لا يمرر الإنترنت ولا يحلل DNS. كما يمكن فحص روابط الويب قبل فتحها للمساعدة على اكتشاف التصيّد.",
        highlightAr = "حظر تطبيقات محددة + فحص الروابط",
        titleEn = "Local App Blocking & Link Checks",
        bodyEn = "The local VPN sends selected apps' packets to a sinkhole and discards them; it does not forward internet traffic or inspect DNS. Web links can also be checked before opening to help detect phishing.",
        highlightEn = "Selected-app blocking + link checks",
    ),
    OnboardingPage(
        icon = Icons.Rounded.Security,
        titleAr = "ميزات حماية حصرية واستباقية",
        bodyAr = "استفد من مصائد الفدية (Canary) لكشف التشفير المبكر، وكاشف انتحال الروابط (Homograph)، وفاحص الحافظة، ومراقبة بصمة التطبيقات، ووضع الطوارئ الأقصى للإغلاق الفوري.",
        highlightAr = "أدوات أمان متقدمة في تبويب «الحماية»",
        titleEn = "Exclusive Proactive Security Tools",
        bodyEn = "Use Ransomware Canary traps, Homograph spoof detection, clipboard scanning, app integrity baselines, and one-tap Panic Lockdown.",
        highlightEn = "Available inside the Tools tab",
    ),
    OnboardingPage(
        icon = Icons.Rounded.LockClock,
        titleAr = "حماية بالخلفية ودون إنترنت",
        bodyAr = "تعمل الحماية والفحص التلقائي المجدول في الخلفية وأثناء قفل الشاشة وحتى عند انقطاع الإنترنت، مع تنبيهات فورية عند تثبيت تطبيق جديد أو تركيب ذاكرة خارجية.",
        highlightAr = "يُنصح باستثناء التطبيق من قيود البطارية في الإعدادات",
        titleEn = "Background & Offline Protection",
        bodyEn = "Scheduled scans, local firewall rules, and real-time install/SD alerts work offline and during screen lock without needing cloud access.",
        highlightEn = "Tip: Allow unrestricted battery in Settings",
    ),
)

@Composable
fun FirstLaunchOnboardingOverlay(
    isArabic: Boolean,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
) {
    BackHandler(onBack = onDismiss)

    val pagerState = rememberPagerState(pageCount = { onboardingPages.size })
    val scope = rememberCoroutineScope()
    val isLastPage = pagerState.currentPage == onboardingPages.lastIndex

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.scrim.copy(alpha = 0.68f))
            .safeDrawingPadding()
            .padding(horizontal = 20.dp, vertical = 24.dp),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 520.dp),
            shape = RoundedCornerShape(28.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 8.dp,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.30f)),
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 20.dp, vertical = 16.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                // Header: step counter, Skip button, and X close button
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Surface(
                        shape = RoundedCornerShape(50),
                        color = MaterialTheme.colorScheme.primaryContainer,
                    ) {
                        Text(
                            text = if (isArabic) {
                                "دليل الميزات • ${pagerState.currentPage + 1}/${onboardingPages.size}"
                            } else {
                                "Guide • ${pagerState.currentPage + 1}/${onboardingPages.size}"
                            },
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                        )
                    }

                    Row(verticalAlignment = Alignment.CenterVertically) {
                        TextButton(
                            onClick = onDismiss,
                            modifier = Modifier
                                .height(48.dp)
                                .testTag("onboarding_skip_button"),
                        ) {
                            Text(
                                text = if (isArabic) "تخطي" else "Skip",
                                fontWeight = FontWeight.Bold,
                            )
                        }
                        IconButton(
                            onClick = onDismiss,
                            modifier = Modifier.testTag("onboarding_close_button"),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Close,
                                contentDescription = if (isArabic) "إغلاق التعليمات" else "Close guide",
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }

                // Swipeable feature pages
                HorizontalPager(
                    state = pagerState,
                    modifier = Modifier.fillMaxWidth(),
                ) { pageIndex ->
                    val page = onboardingPages[pageIndex]
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 6.dp, vertical = 8.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(14.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(88.dp)
                                .clip(CircleShape)
                                .background(MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.85f)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = page.icon,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(44.dp),
                            )
                        }

                        Text(
                            text = if (isArabic) page.titleAr else page.titleEn,
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                            textAlign = TextAlign.Center,
                            color = MaterialTheme.colorScheme.onSurface,
                        )

                        Text(
                            text = if (isArabic) page.bodyAr else page.bodyEn,
                            style = MaterialTheme.typography.bodyMedium,
                            textAlign = TextAlign.Center,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )

                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.65f),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Check,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(16.dp),
                                )
                                Text(
                                    text = if (isArabic) page.highlightAr else page.highlightEn,
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer,
                                    textAlign = TextAlign.Center,
                                )
                            }
                        }
                    }
                }

                // Page indicator dots
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    repeat(onboardingPages.size) { idx ->
                        val selected = pagerState.currentPage == idx
                        val width by animateDpAsState(
                            targetValue = if (selected) 24.dp else 8.dp,
                            label = "onboarding_dot_width",
                        )
                        Box(
                            modifier = Modifier
                                .padding(horizontal = 4.dp)
                                .height(8.dp)
                                .width(width)
                                .clip(CircleShape)
                                .background(
                                    if (selected) {
                                        MaterialTheme.colorScheme.primary
                                    } else {
                                        MaterialTheme.colorScheme.outlineVariant
                                    }
                                ),
                        )
                    }
                }

                Spacer(modifier = Modifier.height(2.dp))

                // Bottom navigation buttons
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    if (pagerState.currentPage > 0) {
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    pagerState.animateScrollToPage(pagerState.currentPage - 1)
                                }
                            },
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("onboarding_prev_button"),
                            shape = RoundedCornerShape(14.dp),
                        ) {
                            Text(if (isArabic) "السابق" else "Previous")
                        }
                    }

                    Button(
                        onClick = {
                            if (isLastPage) {
                                onDismiss()
                            } else {
                                scope.launch {
                                    pagerState.animateScrollToPage(pagerState.currentPage + 1)
                                }
                            }
                        },
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag(if (isLastPage) "onboarding_start_button" else "onboarding_next_button"),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Text(
                            text = if (isLastPage) {
                                if (isArabic) "ابدأ الحماية" else "Start Protection"
                            } else {
                                if (isArabic) "التالي" else "Next"
                            },
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun DeveloperCreditNotice(
    visible: Boolean,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
) {
    AnimatedVisibility(
        visible = visible,
        enter = fadeIn() + slideInVertically(initialOffsetY = { it / 2 }),
        exit = fadeOut() + slideOutVertically(targetOffsetY = { it / 2 }),
        modifier = modifier,
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 460.dp)
                .clip(RoundedCornerShape(18.dp))
                .clickable(onClick = onDismiss)
                .testTag("developer_credit_notice"),
            shape = RoundedCornerShape(18.dp),
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            tonalElevation = 6.dp,
            shadowElevation = 6.dp,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.45f)),
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.primaryContainer),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Verified,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(22.dp),
                    )
                }

                Text(
                    text = stringResource(R.string.developer_credit_notice),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    textAlign = TextAlign.Start,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}
