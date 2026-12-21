package com.example.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.CloudDone
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Login
import androidx.compose.material.icons.rounded.PersonAdd
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.WifiOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.credentials.CredentialManager
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.R
import com.example.security.util.NetworkStatusMonitor
import com.example.ui.auth.attemptAutoSignIn
import com.example.ui.auth.isFirebaseConfigured
import com.example.ui.auth.onGoogleSignInClicked

internal val AuthBgTop = Color(0xFF040606)
internal val AuthBgBottom = Color(0xFF071614)
internal val AuthGold = Color(0xFFEBC86D)
internal val AuthEmerald = Color(0xFF00BFA5)
internal val AuthCard = Color(0xFF0D1816)
internal val AuthCardBorder = Color(0xFF2B423D)
internal val AuthTextPrimary = Color(0xFFF3F6F5)
internal val AuthTextMuted = Color(0xFFA2B5B0)

private enum class AuthStep {
    LANDING,
    SIGN_UP,
    SIGN_IN,
}

@Composable
fun AuthScreen(
    isArabic: Boolean,
    onAuthSuccess: (String?) -> Unit,
    onEmailAuthBusyChange: (Boolean) -> Unit = {},
    onContinueOffline: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val credentialManager = remember(context) { CredentialManager.create(context) }
    val networkFlow = remember(context) { NetworkStatusMonitor.observe(context.applicationContext) }
    val isOnline by networkFlow.collectAsStateWithLifecycle(
        initialValue = NetworkStatusMonitor.isOnline(context.applicationContext),
    )

    val firebaseReady = remember(context) { isFirebaseConfigured(context) }
    var currentStep by rememberSaveable { mutableStateOf(AuthStep.LANDING) }
    var isLoading by remember { mutableStateOf(false) }
    var isCheckingAuto by remember { mutableStateOf(isOnline && firebaseReady) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(isOnline, firebaseReady) {
        if (!isOnline || !firebaseReady) {
            isCheckingAuto = false
            return@LaunchedEffect
        }
        attemptAutoSignIn(
            context = context,
            credentialManager = credentialManager,
            onAuthSuccess = {
                isCheckingAuto = false
                onAuthSuccess(null)
            },
            onUnauthenticated = {
                isCheckingAuto = false
            },
            scope = scope,
        )
    }

    val startGoogleSignIn: () -> Unit = {
        errorMessage = null
        isLoading = true
        onGoogleSignInClicked(
            context = context,
            credentialManager = credentialManager,
            onAuthSuccess = {
                isLoading = false
                onAuthSuccess(null)
            },
            onAuthError = { msg ->
                isLoading = false
                errorMessage = msg
            },
            scope = scope,
            onAuthCancelled = {
                isLoading = false
            },
        )
    }

    BackHandler(enabled = currentStep != AuthStep.LANDING) {
        errorMessage = null
        currentStep = AuthStep.LANDING
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Brush.verticalGradient(colors = listOf(AuthBgTop, AuthBgBottom)))
            .windowInsetsPadding(WindowInsets.safeDrawing),
        contentAlignment = Alignment.Center,
    ) {
        AnimatedContent(
            targetState = currentStep,
            transitionSpec = { fadeIn() togetherWith fadeOut() },
            label = "auth_step_transition",
        ) { step ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .widthIn(max = 460.dp)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 24.dp, vertical = 24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                when (step) {
                    AuthStep.LANDING -> {
                        AuthLandingContent(
                            isArabic = isArabic,
                            isOnline = isOnline,
                            firebaseReady = firebaseReady,
                            isLoading = isLoading,
                            isCheckingAuto = isCheckingAuto,
                            errorMessage = errorMessage,
                            onOpenSignUp = {
                                errorMessage = null
                                currentStep = AuthStep.SIGN_UP
                            },
                            onOpenSignIn = {
                                errorMessage = null
                                currentStep = AuthStep.SIGN_IN
                            },
                            onGoogleQuickSignIn = startGoogleSignIn,
                            onContinueOffline = onContinueOffline,
                        )
                    }

                    AuthStep.SIGN_UP -> {
                        SignUpFormContent(
                            isArabic = isArabic,
                            isOnline = isOnline,
                            isGoogleLoading = isLoading || isCheckingAuto,
                            googleErrorMessage = errorMessage,
                            onBack = {
                                errorMessage = null
                                currentStep = AuthStep.LANDING
                            },
                            onSwitchToSignIn = {
                                errorMessage = null
                                currentStep = AuthStep.SIGN_IN
                            },
                            onEmailAuthBusyChange = onEmailAuthBusyChange,
                            onEmailAuthSuccess = onAuthSuccess,
                            onGoogleSignIn = startGoogleSignIn,
                        )
                    }

                    AuthStep.SIGN_IN -> {
                        SignInFormContent(
                            isArabic = isArabic,
                            isOnline = isOnline,
                            isGoogleLoading = isLoading || isCheckingAuto,
                            googleErrorMessage = errorMessage,
                            onBack = {
                                errorMessage = null
                                currentStep = AuthStep.LANDING
                            },
                            onSwitchToSignUp = {
                                errorMessage = null
                                currentStep = AuthStep.SIGN_UP
                            },
                            onEmailAuthBusyChange = onEmailAuthBusyChange,
                            onEmailAuthSuccess = onAuthSuccess,
                            onGoogleSignIn = startGoogleSignIn,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun AuthLandingContent(
    isArabic: Boolean,
    isOnline: Boolean,
    firebaseReady: Boolean,
    isLoading: Boolean,
    isCheckingAuto: Boolean,
    errorMessage: String?,
    onOpenSignUp: () -> Unit,
    onOpenSignIn: () -> Unit,
    onGoogleQuickSignIn: () -> Unit,
    onContinueOffline: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(28.dp),
        color = Color(0xFF050505),
        border = BorderStroke(1.2.dp, AuthGold.copy(alpha = 0.55f)),
        modifier = Modifier.size(98.dp),
    ) {
        Image(
            painter = painterResource(id = R.drawable.ic_launcher_art),
            contentDescription = if (isArabic) "أيقونة ريمو انتيفيروس" else "Remo Antivirus emblem",
            contentScale = ContentScale.Crop,
            modifier = Modifier
                .fillMaxSize()
                .clip(RoundedCornerShape(28.dp)),
        )
    }

    Spacer(modifier = Modifier.height(18.dp))

    Text(
        text = if (isArabic) "ريمو انتيفيروس" else "Remo Antivirus",
        color = AuthGold,
        fontSize = 28.sp,
        fontWeight = FontWeight.Bold,
        textAlign = TextAlign.Center,
    )

    Spacer(modifier = Modifier.height(6.dp))

    Text(
        text = if (isArabic) {
            "حماية ذكية متكاملة ومزامنة سحابية آمنة لحسابك وتقارير الفحص."
        } else {
            "Smart device protection with secure cloud sync for your scan reports."
        },
        color = AuthTextMuted,
        style = MaterialTheme.typography.bodyMedium,
        textAlign = TextAlign.Center,
    )

    Spacer(modifier = Modifier.height(22.dp))

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = AuthCard,
        border = BorderStroke(1.dp, AuthCardBorder),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            AuthFeatureRow(
                icon = Icons.Rounded.VerifiedUser,
                title = if (isArabic) "دخول فوري بحساب Google" else "Instant Google Sign-In",
                subtitle = if (isArabic) "بدون انتظار كود تحقق عبر البريد الإلكتروني" else "No email verification code required",
            )
            AuthFeatureRow(
                icon = Icons.Rounded.CloudDone,
                title = if (isArabic) "مزامنة تقارير الفحص" else "Scan Report Cloud Sync",
                subtitle = if (isArabic) "ربط مباشر وآمن مع Firebase Firestore" else "Direct secure sync with Firebase Firestore",
            )
            AuthFeatureRow(
                icon = Icons.Rounded.Lock,
                title = if (isArabic) "خصوصية كاملة لملفاتك" else "Zero File Uploads",
                subtitle = if (isArabic) "جميع عمليات الفحص تتم محلياً على جهازك" else "All scanning stays 100% on your device",
            )
        }
    }

    Spacer(modifier = Modifier.height(20.dp))

    if (!firebaseReady) {
        AuthNoticeCard(
            message = if (isArabic) {
                "إعداد Firebase السحابي غير مضاف في هذه النسخة (app/google-services.json مفقود). لن يتم تسجيل الدخول سحابياً، ويمكنك استخدام وضع الحماية المحلية بالكامل."
            } else {
                "Firebase cloud config (app/google-services.json) is missing in this build. Cloud login is disabled; Local Offline Protection remains fully active."
            },
            showConsoleButton = false,
            isArabic = isArabic,
            onOpenConsole = {},
        )
        Spacer(modifier = Modifier.height(12.dp))
    }

    if (errorMessage != null) {
        AuthErrorBanner(message = errorMessage)
        Spacer(modifier = Modifier.height(12.dp))
    }

    Button(
        onClick = onOpenSignUp,
        modifier = Modifier
            .fillMaxWidth()
            .height(52.dp)
            .testTag("auth_landing_signup_button"),
        shape = RoundedCornerShape(16.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = AuthGold,
            contentColor = Color(0xFF141005),
        ),
    ) {
        Icon(Icons.Rounded.PersonAdd, contentDescription = null, modifier = Modifier.size(20.dp))
        Spacer(Modifier.size(8.dp))
        Text(
            text = if (isArabic) "إنشاء حساب جديد" else "Create Account",
            fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
        )
    }

    Spacer(modifier = Modifier.height(10.dp))

    OutlinedButton(
        onClick = onOpenSignIn,
        modifier = Modifier
            .fillMaxWidth()
            .height(52.dp)
            .testTag("auth_landing_login_button"),
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.2.dp, AuthGold.copy(alpha = 0.55f)),
        colors = ButtonDefaults.outlinedButtonColors(contentColor = AuthGold),
    ) {
        Icon(Icons.Rounded.Login, contentDescription = null, modifier = Modifier.size(20.dp))
        Spacer(Modifier.size(8.dp))
        Text(
            text = if (isArabic) "تسجيل الدخول" else "Sign In",
            fontSize = 15.sp,
            fontWeight = FontWeight.Bold,
        )
    }

    Spacer(modifier = Modifier.height(12.dp))

    GoogleQuickButton(
        isArabic = isArabic,
        isLoading = isLoading || isCheckingAuto,
        labelAr = "دخول سريع عبر Google (مباشر)",
        labelEn = "Quick Sign in with Google",
        testTag = "google_sign_in_button",
        onClick = onGoogleQuickSignIn,
    )

    Spacer(modifier = Modifier.height(10.dp))

    OutlinedButton(
        onClick = onContinueOffline,
        modifier = Modifier
            .fillMaxWidth()
            .height(48.dp)
            .testTag("continue_offline_button"),
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, AuthCardBorder),
        colors = ButtonDefaults.outlinedButtonColors(contentColor = AuthTextPrimary),
    ) {
        Icon(Icons.Rounded.WifiOff, contentDescription = null, modifier = Modifier.size(18.dp), tint = AuthEmerald)
        Spacer(Modifier.size(8.dp))
        Text(
            text = when {
                !isOnline && isArabic -> "أنت بدون إنترنت — تشغيل الحماية المحلية"
                !isOnline -> "Offline — Launch Local Protection"
                isArabic -> "متابعة بالحماية المحلية (بدون إنترنت)"
                else -> "Continue Offline (Local Protection)"
            },
            style = MaterialTheme.typography.labelLarge,
        )
    }
}

@Composable
internal fun GoogleQuickButton(
    isArabic: Boolean,
    isLoading: Boolean,
    labelAr: String,
    labelEn: String,
    testTag: String,
    onClick: () -> Unit,
) {
    Button(
        onClick = onClick,
        enabled = !isLoading,
        modifier = Modifier
            .fillMaxWidth()
            .height(54.dp)
            .testTag(testTag),
        shape = RoundedCornerShape(16.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = AuthEmerald,
            contentColor = Color(0xFF031411),
        ),
    ) {
        if (isLoading) {
            CircularProgressIndicator(
                modifier = Modifier.size(22.dp),
                color = Color(0xFF031411),
                strokeWidth = 2.5.dp,
            )
            Spacer(Modifier.size(10.dp))
            Text(
                text = if (isArabic) "جارٍ التحقق من الحساب..." else "Verifying account...",
                fontWeight = FontWeight.Bold,
            )
        } else {
            Icon(Icons.Rounded.AccountCircle, contentDescription = null, modifier = Modifier.size(22.dp))
            Spacer(Modifier.size(10.dp))
            Text(
                text = if (isArabic) labelAr else labelEn,
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
            )
        }
    }
}

@Composable
internal fun AuthErrorBanner(message: String) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = Color(0xFF3E1616),
        border = BorderStroke(1.dp, Color(0xFFE57373).copy(alpha = 0.6f)),
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = Icons.Rounded.Shield,
                contentDescription = null,
                tint = Color(0xFFFF8A80),
                modifier = Modifier.size(20.dp),
            )
            Text(
                text = message,
                color = Color(0xFFFFCDD2),
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

@Composable
private fun AuthFeatureRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = AuthEmerald.copy(alpha = 0.14f),
            modifier = Modifier.size(40.dp),
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = AuthEmerald,
                    modifier = Modifier.size(20.dp),
                )
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = title,
                color = AuthTextPrimary,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
            )
            Text(
                text = subtitle,
                color = AuthTextMuted,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
