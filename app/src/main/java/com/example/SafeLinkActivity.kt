package com.example

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.GppGood
import androidx.compose.material.icons.rounded.GppMaybe
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.security.engine.UrlPhishingAnalyzer
import com.example.security.model.RiskLevel
import com.example.security.model.ScanConfidence
import com.example.ui.components.RiskBadge
import com.example.ui.components.statusColorFor
import com.example.ui.components.statusContainerFor
import com.example.ui.theme.SecurityShieldTheme
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking

/**
 * Web Browsing Protection Shield Activity.
 * Intercepts shared/opened http(s) links from other apps, inspects them locally + via Cloudflare 1.1.1.2 DoH,
 * and shows an honest verdict before opening an external browser.
 */
class SafeLinkActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        val rawUrl = extractUrlFromIntent(intent) ?: ""
        val isApkDownload = rawUrl.lowercase().substringBefore("?").endsWith(".apk")

        val app = application as? SecurityShieldApp
        if (app != null && rawUrl.isNotBlank()) {
            val webEnabled = try {
                runBlocking {
                    app.repository.settingsFlow.first().webLinkProtectionEnabled
                }
            } catch (_: Exception) {
                true
            }
            if (!webEnabled) {
                openInExternalBrowser(rawUrl)
                return
            }
        }

        setContent {
            SecurityShieldTheme(darkTheme = isSystemInDarkTheme()) {
                var result by remember(rawUrl) { mutableStateOf(UrlPhishingAnalyzer.analyze(rawUrl)) }
                LaunchedEffect(rawUrl) {
                    if (rawUrl.isNotBlank()) {
                        result = UrlPhishingAnalyzer.analyzeLive(rawUrl)
                    }
                }
                val effectiveLevel = when {
                    isApkDownload && result.riskLevel == RiskLevel.SAFE -> RiskLevel.WARNING
                    result.confidence == ScanConfidence.NOT_FULLY_SCANNED && result.riskLevel == RiskLevel.SAFE -> RiskLevel.WARNING
                    else -> result.riskLevel
                }
                val accent = statusColorFor(effectiveLevel)
                val icon = when (effectiveLevel) {
                    RiskLevel.SAFE -> Icons.Rounded.GppGood
                    RiskLevel.WARNING -> Icons.Rounded.GppMaybe
                    RiskLevel.CRITICAL -> Icons.Rounded.GppBad
                }

                Scaffold(
                    containerColor = MaterialTheme.colorScheme.background,
                ) { innerPadding ->
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(innerPadding)
                            .safeDrawingPadding()
                            .padding(20.dp),
                        verticalArrangement = Arrangement.Center,
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(26.dp),
                            color = MaterialTheme.colorScheme.surface,
                            border = BorderStroke(1.5.dp, accent.copy(alpha = 0.45f)),
                            shadowElevation = 4.dp,
                        ) {
                            Column(
                                modifier = Modifier.padding(22.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                Icon(
                                    imageVector = icon,
                                    contentDescription = "نتيجة فحص الرابط",
                                    tint = accent,
                                    modifier = Modifier.size(64.dp),
                                )
                                Text(
                                    text = "حارس التصفح — ريمو انتيفيروس",
                                    style = MaterialTheme.typography.labelLarge,
                                    color = MaterialTheme.colorScheme.primary,
                                    fontWeight = FontWeight.Bold,
                                )
                                RiskBadge(
                                    level = effectiveLevel,
                                    customLabel = result.confidence.labelAr,
                                )
                                Text(
                                    text = result.verdictAr,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold,
                                )
                                Surface(
                                    modifier = Modifier.fillMaxWidth(),
                                    color = statusContainerFor(effectiveLevel).copy(alpha = 0.4f),
                                    shape = RoundedCornerShape(14.dp),
                                ) {
                                    Column(
                                        modifier = Modifier.padding(12.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Text(
                                            text = result.host.ifBlank { rawUrl },
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.Bold,
                                        )
                                        Text(
                                            text = rawUrl,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 3,
                                        )
                                        if (!result.dnsSecurityVerdictAr.isNullOrBlank()) {
                                            Text(
                                                text = result.dnsSecurityVerdictAr!!,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                        if (isApkDownload) {
                                            Text(
                                                text = "تنبيه: هذا الرابط يحمّل ملف APK خارجي مباشرة.",
                                                style = MaterialTheme.typography.labelMedium,
                                                color = statusColorFor(RiskLevel.WARNING),
                                                fontWeight = FontWeight.Bold,
                                            )
                                        }
                                    }
                                }

                                result.findings.take(3).forEach { f ->
                                    Surface(
                                        modifier = Modifier.fillMaxWidth(),
                                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                                        shape = RoundedCornerShape(12.dp),
                                    ) {
                                        Column(modifier = Modifier.padding(10.dp)) {
                                            Text(
                                                text = f.titleAr,
                                                style = MaterialTheme.typography.labelLarge,
                                                color = statusColorFor(f.severity),
                                                fontWeight = FontWeight.Bold,
                                            )
                                            Text(
                                                text = f.detailAr,
                                                style = MaterialTheme.typography.bodySmall,
                                            )
                                        }
                                    }
                                }

                                Spacer(modifier = Modifier.height(4.dp))

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    Button(
                                        onClick = { finish() },
                                        modifier = Modifier.weight(1f).height(48.dp),
                                        shape = RoundedCornerShape(14.dp),
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = if (effectiveLevel == RiskLevel.CRITICAL) accent else MaterialTheme.colorScheme.primary,
                                        ),
                                    ) {
                                        Icon(Icons.Rounded.Block, null, Modifier.size(18.dp))
                                        Spacer(Modifier.size(6.dp))
                                        Text(if (effectiveLevel == RiskLevel.SAFE && result.verificationComplete) "إغلاق" else "حظر والعودة")
                                    }
                                    if (rawUrl.isNotBlank()) {
                                        OutlinedButton(
                                            onClick = { openInExternalBrowser(result.normalizedUrl) },
                                            modifier = Modifier.weight(1f).height(48.dp),
                                            shape = RoundedCornerShape(14.dp),
                                        ) {
                                            Icon(Icons.AutoMirrored.Rounded.OpenInNew, null, Modifier.size(18.dp))
                                            Spacer(Modifier.size(6.dp))
                                            Text(if (effectiveLevel == RiskLevel.SAFE && result.verificationComplete) "متابعة" else "فتح على مسؤوليتي")
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun extractUrlFromIntent(intent: Intent?): String? {
        if (intent == null) return null
        if (intent.action == Intent.ACTION_VIEW) {
            return intent.dataString
        }
        if (intent.action == Intent.ACTION_SEND) {
            val shared = intent.getStringExtra(Intent.EXTRA_TEXT) ?: return null
            val match = Regex("https?://[^\\s]+", RegexOption.IGNORE_CASE).find(shared)
            return match?.value ?: shared.trim()
        }
        return null
    }

    private fun openInExternalBrowser(url: String) {
        try {
            val viewIntent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
                addCategory(Intent.CATEGORY_BROWSABLE)
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            }
            val chooser = Intent.createChooser(viewIntent, "اختر المتصفح")
            startActivity(chooser)
        } catch (_: Exception) {
        } finally {
            finish()
        }
    }
}
