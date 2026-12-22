package com.example.ui.screens

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Article
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Favorite
import androidx.compose.material.icons.filled.OpenInNew
import androidx.compose.material.icons.filled.Verified
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.R
import kotlinx.coroutines.delay

/** صفحات المطور المنقولة من مستودع زاد المسلم. */
object DeveloperInfo {
    const val NAME = "محمد عبده علي حسن الحزمي"
    const val SHORT_NAME = "محمد الحزمي"
    const val CREDIT = "برمجة وتطوير المطور محمد الحزمي"
    const val TRANSFER_NUMBER = "752490"
    const val WALLET = "محفظة جيب"
    const val TELEGRAM = "https://t.me/moh_alymani1"
    const val BLOG = "https://mohammedalhzmi.blogspot.com"
    const val PLATFORM = "https://mohammed-alhazmi-ai-complete-1.vercel.app/"
}

@Composable
fun SupportDeveloperScreen(onBackClick: () -> Unit) {
    val clipboard = LocalClipboardManager.current
    var copied by remember { mutableStateOf(false) }
    var showSupportNotice by remember { mutableStateOf(true) }

    BackHandler(onBack = onBackClick)

    LaunchedEffect(Unit) {
        delay(7000L)
        showSupportNotice = false
    }

    Scaffold { padding ->
        Box(Modifier.fillMaxSize()) {
            Column(
                modifier = Modifier.fillMaxSize().padding(padding).verticalScroll(rememberScrollState()),
            ) {
            DeveloperScreenHeader("ادعم المطور", "${DeveloperInfo.SHORT_NAME} · ${DeveloperInfo.WALLET}", onBackClick)
            Card(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                shape = RoundedCornerShape(22.dp),
                colors = CardDefaults.cardColors(containerColor = Color(0xFF102A42)),
            ) {
                Column(Modifier.padding(20.dp)) {
                    Icon(Icons.Default.Favorite, null, tint = Color(0xFFFF7A79), modifier = Modifier.size(30.dp))
                    Spacer(Modifier.height(12.dp))
                    Text("شكرًا لدعمك", color = Color.White, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(6.dp))
                    Text("دعمك اختياري ويساعد في تطوير Remo Antivirus. اختر الطريقة الأنسب لك لإتمام العملية خارج التطبيق.", color = Color(0xFFC5D6E8), fontSize = 13.sp, lineHeight = 21.sp)
                }
            }
            Spacer(Modifier.height(14.dp))
            Card(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                shape = RoundedCornerShape(22.dp),
                colors = CardDefaults.cardColors(containerColor = Color.White),
            ) {
                Column(Modifier.fillMaxWidth().padding(18.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Image(
                        painter = painterResource(R.drawable.jeeb_support_qr),
                        contentDescription = "رمز محفظة جيب لدعم المطور",
                        modifier = Modifier.size(250.dp).clip(RoundedCornerShape(12.dp)),
                        contentScale = ContentScale.Fit,
                    )
                    Spacer(Modifier.height(12.dp))
                    Surface(shape = RoundedCornerShape(14.dp), color = Color(0xFF10263B)) {
                        Text(DeveloperInfo.WALLET, color = Color.White, fontSize = 12.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp))
                    }
                }
            }
            Spacer(Modifier.height(14.dp))
            DeveloperSectionCard("كيفية تقديم الدعم") {
                DeveloperStep("1", "بعد تسجيل الدخول إلى حسابك في جيب، امسح رمز المحفظة لدعم المطور محمد الحزمي بأي مبلغ تختاره.")
                DeveloperStep("2", "أو افتح «تحويلات مالية»، ثم اختر «تحويل إلى مشترك»، وأدخل الرقم التالي:")
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.10f),
                    modifier = Modifier.fillMaxWidth().clickable { clipboard.setText(AnnotatedString(DeveloperInfo.TRANSFER_NUMBER)); copied = true },
                ) {
                    Column(Modifier.padding(14.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                        Text("رقم التحويل", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(if (copied) Icons.Default.CheckCircle else Icons.Default.ContentCopy, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(DeveloperInfo.TRANSFER_NUMBER, fontSize = 26.sp, fontWeight = FontWeight.Bold, letterSpacing = 3.sp)
                        }
                        Text(if (copied) "تم النسخ إلى الحافظة" else "اضغط لنسخ الرقم", fontSize = 10.sp, color = MaterialTheme.colorScheme.primary)
                    }
                }
                DeveloperStep("3", "أدخل المبلغ وتأكد قبل الإتمام أن اسم المستلم الظاهر هو:")
                Text(DeveloperInfo.NAME, fontSize = 13.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 8.dp))
            }
                Spacer(Modifier.height(26.dp))
            }

            if (showSupportNotice) {
                Surface(
                    modifier = Modifier.align(Alignment.TopCenter).fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                    shape = RoundedCornerShape(18.dp),
                    color = MaterialTheme.colorScheme.primaryContainer,
                    shadowElevation = 8.dp,
                ) {
                    Row(
                        modifier = Modifier.padding(start = 14.dp, top = 10.dp, end = 4.dp, bottom = 10.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Text(
                            text = "إن المطور محمد الحزمي يعمل جاهداً بكل طاقته وبجهوده الشخصية دون أي دعم من أحد، أن ينتج ويصنع لك تطبيقات مجانية ويوفر عليك عناء شراء التطبيقات المدفوعة، فلا تبخل عليه بالدعم بقدر ما تستطيع حتى بـ 100 ريال، كي يستطيع مواصلة تطوير هذا التطبيق وتحديثه بشكل متطور أكثر وأكبر.\n\nولك جزيل الشكر والتقدير.",
                            modifier = Modifier.weight(1f),
                            fontSize = 13.sp,
                            lineHeight = 21.sp,
                            fontWeight = FontWeight.Medium,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                        )
                        IconButton(onClick = { showSupportNotice = false }) {
                            Icon(Icons.Default.Close, contentDescription = "إغلاق الإشعار")
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun DeveloperLinkScreen(type: String, onBackClick: () -> Unit) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    BackHandler(onBack = onBackClick)
    val data = when (type) {
        "telegram" -> Triple("قناة المطور على تلجرام", DeveloperInfo.TELEGRAM, Icons.Default.Verified)
        "blog" -> Triple("مدونة المطور", DeveloperInfo.BLOG, Icons.Default.Article)
        else -> Triple("منصة محمد الحزمي للذكاء الاصطناعي", DeveloperInfo.PLATFORM, Icons.Default.AutoAwesome)
    }
    val body = when (type) {
        "telegram" -> "تابع قناة المطور على تلجرام لتصلك التحديثات وملاحظات الإصدارات وطرق التواصل المباشر."
        "blog" -> "مدونة المطور محمد الحزمي: مقالات وشروحات ومواضيع تقنية وتحديثات المشاريع والتطبيقات."
        else -> "منصة محمد الحزمي للذكاء الاصطناعي — مساحة لأدوات ذكية وتطبيقات مولّدة بالذكاء الاصطناعي."
    }
    Scaffold { padding ->
        Column(Modifier.fillMaxSize().padding(padding).verticalScroll(rememberScrollState())) {
            DeveloperScreenHeader(data.first, data.second, onBackClick)
            Card(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                shape = RoundedCornerShape(24.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.08f)),
            ) {
                Column(Modifier.fillMaxWidth().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Box(Modifier.size(78.dp).background(Brush.linearGradient(listOf(Color(0xFF1B4D3E), MaterialTheme.colorScheme.primary)), RoundedCornerShape(24.dp)), contentAlignment = Alignment.Center) {
                        Icon(data.third, null, tint = Color.White, modifier = Modifier.size(38.dp))
                    }
                    Spacer(Modifier.height(16.dp))
                    Text(data.first, fontSize = 19.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                    Spacer(Modifier.height(10.dp))
                    Text(body, fontSize = 13.sp, lineHeight = 22.sp, textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.78f))
                    Spacer(Modifier.height(18.dp))
                    Surface(shape = RoundedCornerShape(12.dp), color = MaterialTheme.colorScheme.surface, modifier = Modifier.fillMaxWidth()) {
                        Text(data.second, fontSize = 12.sp, textAlign = TextAlign.Center, modifier = Modifier.padding(12.dp), color = MaterialTheme.colorScheme.primary)
                    }
                }
            }
            Spacer(Modifier.height(18.dp))
            Button(onClick = { openDeveloperUrl(context, data.second) }, modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp).height(50.dp), shape = RoundedCornerShape(14.dp)) {
                Icon(Icons.Default.OpenInNew, null, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("فتح الرابط", fontWeight = FontWeight.Bold)
            }
            OutlinedButton(onClick = { clipboard.setText(AnnotatedString(data.second)); Toast.makeText(context, "تم نسخ الرابط", Toast.LENGTH_SHORT).show() }, modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp).height(48.dp), shape = RoundedCornerShape(14.dp)) {
                Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(17.dp)); Spacer(Modifier.width(8.dp)); Text("نسخ الرابط", fontSize = 13.sp)
            }
            Spacer(Modifier.height(26.dp))
        }
    }
}

private fun openDeveloperUrl(context: Context, url: String) {
    try { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) } catch (_: ActivityNotFoundException) { }
}

@Composable
private fun DeveloperScreenHeader(title: String, subtitle: String, onBackClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
        IconButton(onClick = onBackClick) { Text("‹", fontSize = 32.sp) }
        Column(Modifier.weight(1f)) { Text(title, fontSize = 19.sp, fontWeight = FontWeight.Bold); Text(subtitle, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant) }
    }
}

@Composable
private fun DeveloperSectionCard(title: String, content: @Composable ColumnScope.() -> Unit) {
    Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp), shape = RoundedCornerShape(20.dp)) { Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) { Text(title, fontSize = 14.sp, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary); content() } }
}

@Composable
private fun DeveloperStep(number: String, text: String) {
    Row(verticalAlignment = Alignment.Top) { Box(Modifier.size(24.dp).background(MaterialTheme.colorScheme.primary.copy(alpha = 0.15f), CircleShape), contentAlignment = Alignment.Center) { Text(number, fontSize = 11.sp, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary) }; Spacer(Modifier.width(9.dp)); Text(text, fontSize = 12.sp, lineHeight = 20.sp, color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.8f)) }
}
