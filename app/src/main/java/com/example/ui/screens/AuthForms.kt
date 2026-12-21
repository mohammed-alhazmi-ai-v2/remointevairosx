package com.example.ui.screens

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Email
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.ui.auth.EmailAuthResult
import com.example.ui.auth.signInWithEmailPassword
import com.example.ui.auth.signUpWithEmailPassword
import com.example.ui.auth.validateSignInInputs
import com.example.ui.auth.validateSignUpInputs
import kotlinx.coroutines.launch

private const val FIREBASE_AUTH_PROVIDERS_URL =
    "https://console.firebase.google.com/project/gen-lang-client-0304049745/authentication/providers"

@Composable
internal fun SignUpFormContent(
    isArabic: Boolean,
    isOnline: Boolean,
    isGoogleLoading: Boolean,
    googleErrorMessage: String?,
    onBack: () -> Unit,
    onSwitchToSignIn: () -> Unit,
    onEmailAuthBusyChange: (Boolean) -> Unit,
    onEmailAuthSuccess: (String?) -> Unit,
    onGoogleSignIn: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var username by rememberSaveable { mutableStateOf("") }
    var email by rememberSaveable { mutableStateOf("") }
    var password by rememberSaveable { mutableStateOf("") }
    var confirmPassword by rememberSaveable { mutableStateOf("") }
    var showPassword by rememberSaveable { mutableStateOf(false) }
    var showConfirmPassword by rememberSaveable { mutableStateOf(false) }
    var isSubmitting by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var providerDisabledMessage by remember { mutableStateOf<String?>(null) }
    var profileWarning by remember { mutableStateOf<String?>(null) }

    val isBusy = isSubmitting || isGoogleLoading

    AuthFormHeader(
        title = if (isArabic) "إنشاء حساب جديد" else "Create Account",
        subtitle = if (isArabic) {
            "أدخل بياناتك لإنشاء حساب حقيقي عبر Firebase أو اختر الدخول السريع بحساب Google."
        } else {
            "Enter your details to create a Firebase account or sign in quickly with Google."
        },
        backContentDescription = if (isArabic) "رجوع" else "Back",
        onBack = onBack,
    )

    Spacer(modifier = Modifier.height(16.dp))

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        color = AuthCard,
        border = BorderStroke(1.dp, AuthCardBorder),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            OutlinedTextField(
                value = username,
                onValueChange = {
                    username = it
                    errorMessage = null
                    providerDisabledMessage = null
                },
                enabled = !isBusy,
                label = { Text(if (isArabic) "اسم المستخدم" else "Username") },
                leadingIcon = { Icon(Icons.Rounded.Person, contentDescription = null, tint = AuthGold) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                colors = authTextFieldColors(),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("signup_username_input"),
            )

            OutlinedTextField(
                value = email,
                onValueChange = {
                    email = it
                    errorMessage = null
                    providerDisabledMessage = null
                },
                enabled = !isBusy,
                label = { Text(if (isArabic) "البريد الإلكتروني" else "Email") },
                leadingIcon = { Icon(Icons.Rounded.Email, contentDescription = null, tint = AuthGold) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Email,
                    imeAction = ImeAction.Next,
                ),
                colors = authTextFieldColors(),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("signup_email_input"),
            )

            OutlinedTextField(
                value = password,
                onValueChange = {
                    password = it
                    errorMessage = null
                    providerDisabledMessage = null
                },
                enabled = !isBusy,
                label = { Text(if (isArabic) "كلمة السر" else "Password") },
                leadingIcon = { Icon(Icons.Rounded.Lock, contentDescription = null, tint = AuthGold) },
                trailingIcon = {
                    IconButton(onClick = { showPassword = !showPassword }, enabled = !isBusy) {
                        Icon(
                            imageVector = if (showPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                            contentDescription = if (isArabic) "إظهار أو إخفاء كلمة السر" else "Toggle password visibility",
                            tint = AuthTextMuted,
                        )
                    }
                },
                singleLine = true,
                visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Next,
                ),
                colors = authTextFieldColors(),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("signup_password_input"),
            )

            OutlinedTextField(
                value = confirmPassword,
                onValueChange = {
                    confirmPassword = it
                    errorMessage = null
                    providerDisabledMessage = null
                },
                enabled = !isBusy,
                label = { Text(if (isArabic) "إعادة إدخال كلمة السر" else "Confirm Password") },
                leadingIcon = { Icon(Icons.Rounded.Lock, contentDescription = null, tint = AuthGold) },
                trailingIcon = {
                    IconButton(onClick = { showConfirmPassword = !showConfirmPassword }, enabled = !isBusy) {
                        Icon(
                            imageVector = if (showConfirmPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                            contentDescription = if (isArabic) "إظهار أو إخفاء تأكيد كلمة السر" else "Toggle confirm password visibility",
                            tint = AuthTextMuted,
                        )
                    }
                },
                singleLine = true,
                visualTransformation = if (showConfirmPassword) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Done,
                ),
                colors = authTextFieldColors(),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("signup_confirm_password_input"),
            )

            if (errorMessage != null) {
                AuthErrorBanner(message = errorMessage ?: "")
            }

            if (profileWarning != null) {
                AuthNoticeCard(
                    message = profileWarning ?: "",
                    showConsoleButton = false,
                    isArabic = isArabic,
                    onOpenConsole = {},
                )
            }

            if (providerDisabledMessage != null) {
                AuthNoticeCard(
                    message = providerDisabledMessage ?: "",
                    showConsoleButton = true,
                    isArabic = isArabic,
                    onOpenConsole = { openFirebaseAuthConsole(context) },
                )
            }

            Button(
                onClick = {
                    if (isBusy) return@Button
                    val validationErr = validateSignUpInputs(
                        username = username,
                        email = email,
                        password = password,
                        confirmPassword = confirmPassword,
                        isArabic = isArabic,
                    )
                    if (validationErr != null) {
                        errorMessage = validationErr
                        providerDisabledMessage = null
                        return@Button
                    }
                    if (!isOnline) {
                        errorMessage = if (isArabic) {
                            "لا يوجد اتصال بالإنترنت حالياً. تحقق من الشبكة أو استخدم وضع الحماية المحلية."
                        } else {
                            "No internet connection. Check your network or continue in local offline mode."
                        }
                        providerDisabledMessage = null
                        return@Button
                    }
                    errorMessage = null
                    providerDisabledMessage = null
                    profileWarning = null
                    isSubmitting = true
                    onEmailAuthBusyChange(true)
                    scope.launch {
                        val result = try {
                            signUpWithEmailPassword(
                                context = context,
                                username = username,
                                email = email,
                                password = password,
                                isArabic = isArabic,
                            )
                        } finally {
                            isSubmitting = false
                        }
                        when (result) {
                            is EmailAuthResult.Success -> {
                                profileWarning = result.displayNameWarning
                                onEmailAuthBusyChange(false)
                                onEmailAuthSuccess(result.displayNameWarning)
                            }
                            is EmailAuthResult.ProviderNotEnabled -> {
                                onEmailAuthBusyChange(false)
                                providerDisabledMessage = result.message
                            }
                            is EmailAuthResult.Error -> {
                                onEmailAuthBusyChange(false)
                                errorMessage = result.message
                            }
                        }
                    }
                },
                enabled = !isBusy,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp)
                    .testTag("signup_submit_button"),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = AuthGold,
                    contentColor = Color(0xFF141005),
                ),
            ) {
                if (isSubmitting) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        color = Color(0xFF141005),
                        strokeWidth = 2.4.dp,
                    )
                    Spacer(Modifier.size(8.dp))
                    Text(
                        text = if (isArabic) "جارٍ إنشاء الحساب..." else "Creating account...",
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                    )
                } else {
                    Text(
                        text = if (isArabic) "إنشاء حساب" else "Create Account",
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                    )
                }
            }
        }
    }

    Spacer(modifier = Modifier.height(14.dp))

    OrDivider(isArabic = isArabic)

    Spacer(modifier = Modifier.height(14.dp))

    if (googleErrorMessage != null) {
        AuthErrorBanner(message = googleErrorMessage)
        Spacer(modifier = Modifier.height(10.dp))
    }

    GoogleQuickButton(
        isArabic = isArabic,
        isLoading = isBusy,
        labelAr = "إنشاء حساب سريع بحساب Google (بدون كود تحقق)",
        labelEn = "Quick Sign Up with Google",
        testTag = "signup_google_button",
        onClick = onGoogleSignIn,
    )

    Spacer(modifier = Modifier.height(8.dp))

    TextButton(
        onClick = onSwitchToSignIn,
        enabled = !isBusy,
        modifier = Modifier
            .height(48.dp)
            .testTag("signup_switch_to_login"),
    ) {
        Text(
            text = if (isArabic) "لديك حساب بالفعل؟ تسجيل الدخول" else "Already have an account? Sign In",
            color = AuthGold,
            fontWeight = FontWeight.Bold,
        )
    }
}

@Composable
internal fun SignInFormContent(
    isArabic: Boolean,
    isOnline: Boolean,
    isGoogleLoading: Boolean,
    googleErrorMessage: String?,
    onBack: () -> Unit,
    onSwitchToSignUp: () -> Unit,
    onEmailAuthBusyChange: (Boolean) -> Unit,
    onEmailAuthSuccess: (String?) -> Unit,
    onGoogleSignIn: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var email by rememberSaveable { mutableStateOf("") }
    var password by rememberSaveable { mutableStateOf("") }
    var showPassword by rememberSaveable { mutableStateOf(false) }
    var isSubmitting by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var providerDisabledMessage by remember { mutableStateOf<String?>(null) }

    val isBusy = isSubmitting || isGoogleLoading

    AuthFormHeader(
        title = if (isArabic) "تسجيل الدخول" else "Sign In",
        subtitle = if (isArabic) {
            "ادخل باستخدام البريد الإلكتروني وكلمة السر أو مباشرة عبر Google."
        } else {
            "Sign in with your email and password or continue directly with Google."
        },
        backContentDescription = if (isArabic) "رجوع" else "Back",
        onBack = onBack,
    )

    Spacer(modifier = Modifier.height(16.dp))

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        color = AuthCard,
        border = BorderStroke(1.dp, AuthCardBorder),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            OutlinedTextField(
                value = email,
                onValueChange = {
                    email = it
                    errorMessage = null
                    providerDisabledMessage = null
                },
                enabled = !isBusy,
                label = { Text(if (isArabic) "البريد الإلكتروني" else "Email") },
                leadingIcon = { Icon(Icons.Rounded.Email, contentDescription = null, tint = AuthGold) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Email,
                    imeAction = ImeAction.Next,
                ),
                colors = authTextFieldColors(),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("login_email_input"),
            )

            OutlinedTextField(
                value = password,
                onValueChange = {
                    password = it
                    errorMessage = null
                    providerDisabledMessage = null
                },
                enabled = !isBusy,
                label = { Text(if (isArabic) "كلمة السر" else "Password") },
                leadingIcon = { Icon(Icons.Rounded.Lock, contentDescription = null, tint = AuthGold) },
                trailingIcon = {
                    IconButton(onClick = { showPassword = !showPassword }, enabled = !isBusy) {
                        Icon(
                            imageVector = if (showPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                            contentDescription = if (isArabic) "إظهار أو إخفاء كلمة السر" else "Toggle password visibility",
                            tint = AuthTextMuted,
                        )
                    }
                },
                singleLine = true,
                visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Done,
                ),
                colors = authTextFieldColors(),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("login_password_input"),
            )

            if (errorMessage != null) {
                AuthErrorBanner(message = errorMessage ?: "")
            }

            if (providerDisabledMessage != null) {
                AuthNoticeCard(
                    message = providerDisabledMessage ?: "",
                    showConsoleButton = true,
                    isArabic = isArabic,
                    onOpenConsole = { openFirebaseAuthConsole(context) },
                )
            }

            Button(
                onClick = {
                    if (isBusy) return@Button
                    val validationErr = validateSignInInputs(email, password, isArabic)
                    if (validationErr != null) {
                        errorMessage = validationErr
                        providerDisabledMessage = null
                        return@Button
                    }
                    if (!isOnline) {
                        errorMessage = if (isArabic) {
                            "لا يوجد اتصال بالإنترنت حالياً. تحقق من الشبكة أو استخدم وضع الحماية المحلية."
                        } else {
                            "No internet connection. Check your network or continue in local offline mode."
                        }
                        providerDisabledMessage = null
                        return@Button
                    }
                    errorMessage = null
                    providerDisabledMessage = null
                    isSubmitting = true
                    onEmailAuthBusyChange(true)
                    scope.launch {
                        val result = try {
                            signInWithEmailPassword(
                                context = context,
                                email = email,
                                password = password,
                                isArabic = isArabic,
                            )
                        } finally {
                            isSubmitting = false
                        }
                        when (result) {
                            is EmailAuthResult.Success -> {
                                onEmailAuthBusyChange(false)
                                onEmailAuthSuccess(null)
                            }
                            is EmailAuthResult.ProviderNotEnabled -> {
                                onEmailAuthBusyChange(false)
                                providerDisabledMessage = result.message
                            }
                            is EmailAuthResult.Error -> {
                                onEmailAuthBusyChange(false)
                                errorMessage = result.message
                            }
                        }
                    }
                },
                enabled = !isBusy,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp)
                    .testTag("login_submit_button"),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = AuthGold,
                    contentColor = Color(0xFF141005),
                ),
            ) {
                if (isSubmitting) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        color = Color(0xFF141005),
                        strokeWidth = 2.4.dp,
                    )
                    Spacer(Modifier.size(8.dp))
                    Text(
                        text = if (isArabic) "جارٍ تسجيل الدخول..." else "Signing in...",
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                    )
                } else {
                    Text(
                        text = if (isArabic) "تسجيل الدخول" else "Sign In",
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                    )
                }
            }
        }
    }

    Spacer(modifier = Modifier.height(14.dp))

    OrDivider(isArabic = isArabic)

    Spacer(modifier = Modifier.height(14.dp))

    if (googleErrorMessage != null) {
        AuthErrorBanner(message = googleErrorMessage)
        Spacer(modifier = Modifier.height(10.dp))
    }

    GoogleQuickButton(
        isArabic = isArabic,
        isLoading = isBusy,
        labelAr = "تسجيل الدخول بحساب Google (مباشر)",
        labelEn = "Sign In with Google",
        testTag = "login_google_button",
        onClick = onGoogleSignIn,
    )

    Spacer(modifier = Modifier.height(8.dp))

    TextButton(
        onClick = onSwitchToSignUp,
        enabled = !isBusy,
        modifier = Modifier
            .height(48.dp)
            .testTag("login_switch_to_signup"),
    ) {
        Text(
            text = if (isArabic) "ليس لديك حساب؟ إنشاء حساب جديد" else "Don't have an account? Create one",
            color = AuthGold,
            fontWeight = FontWeight.Bold,
        )
    }
}

@Composable
private fun AuthFormHeader(
    title: String,
    subtitle: String,
    backContentDescription: String,
    onBack: () -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        IconButton(
            onClick = onBack,
            modifier = Modifier.testTag("auth_back_button"),
        ) {
            Icon(
                imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                contentDescription = backContentDescription,
                tint = AuthGold,
            )
        }
        Spacer(Modifier.size(4.dp))
        Column {
            Text(
                text = title,
                color = AuthGold,
                fontSize = 22.sp,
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

@Composable
private fun OrDivider(isArabic: Boolean) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        HorizontalDivider(modifier = Modifier.weight(1f), color = AuthCardBorder)
        Text(
            text = if (isArabic) "أو عبر Google" else "OR GOOGLE",
            color = AuthTextMuted,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.Bold,
        )
        HorizontalDivider(modifier = Modifier.weight(1f), color = AuthCardBorder)
    }
}

@Composable
internal fun AuthNoticeCard(
    message: String,
    showConsoleButton: Boolean,
    isArabic: Boolean,
    onOpenConsole: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = Color(0xFF1A170D),
        border = BorderStroke(1.dp, AuthGold.copy(alpha = 0.45f)),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.Top,
            ) {
                Icon(
                    imageVector = Icons.Rounded.Info,
                    contentDescription = null,
                    tint = AuthGold,
                    modifier = Modifier.size(18.dp),
                )
                Text(
                    text = message,
                    color = AuthGold.copy(alpha = 0.95f),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            if (showConsoleButton) {
                OutlinedButton(
                    onClick = onOpenConsole,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("open_firebase_console_button"),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, AuthGold.copy(alpha = 0.5f)),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = AuthGold),
                ) {
                    Icon(Icons.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.size(6.dp))
                    Text(
                        text = if (isArabic) "فتح لوحة Firebase Console" else "Open Firebase Console",
                        style = MaterialTheme.typography.labelLarge,
                    )
                }
            }
        }
    }
}

@Composable
private fun authTextFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedTextColor = AuthTextPrimary,
    unfocusedTextColor = AuthTextPrimary,
    focusedBorderColor = AuthGold,
    unfocusedBorderColor = AuthCardBorder,
    focusedLabelColor = AuthGold,
    unfocusedLabelColor = AuthTextMuted,
    cursorColor = AuthGold,
)

private fun openFirebaseAuthConsole(context: Context) {
    try {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(FIREBASE_AUTH_PROVIDERS_URL))
        context.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
    }
}
