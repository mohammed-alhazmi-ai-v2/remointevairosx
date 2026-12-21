package com.example.ui.auth

import android.content.Context
import com.google.firebase.Firebase
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseNetworkException
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.FirebaseAuthException
import com.google.firebase.auth.FirebaseAuthInvalidCredentialsException
import com.google.firebase.auth.FirebaseAuthInvalidUserException
import com.google.firebase.auth.FirebaseAuthUserCollisionException
import com.google.firebase.auth.FirebaseAuthWeakPasswordException
import com.google.firebase.auth.auth
import com.google.firebase.auth.userProfileChangeRequest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.tasks.await

private val EMAIL_REGEX = Regex("^[A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,}$")

sealed class EmailAuthResult {
    data class Success(val displayNameWarning: String? = null) : EmailAuthResult()
    data class ProviderNotEnabled(val message: String) : EmailAuthResult()
    data class Error(val message: String) : EmailAuthResult()
}

/**
 * Returns true only when Firebase has a real initialized app configuration
 * (for example, from a valid app/google-services.json). Prevents crashes in
 * clones missing Firebase config and avoids faking authentication success.
 */
fun isFirebaseConfigured(context: Context): Boolean {
    return try {
        if (FirebaseApp.getApps(context.applicationContext).isNotEmpty()) {
            true
        } else {
            FirebaseApp.initializeApp(context.applicationContext) != null
        }
    } catch (_: Exception) {
        false
    }
}

fun getFirebaseAuthOrNull(context: Context): FirebaseAuth? {
    if (!isFirebaseConfigured(context)) return null
    return try {
        Firebase.auth
    } catch (_: Exception) {
        null
    }
}

fun validateSignUpInputs(
    username: String,
    email: String,
    password: String,
    confirmPassword: String,
    isArabic: Boolean,
): String? {
    val cleanUser = username.trim()
    val cleanEmail = email.trim()
    return when {
        cleanUser.length < 2 ->
            if (isArabic) "يرجى إدخال اسم مستخدم صحيح (حرفان على الأقل)." else "Please enter a valid username (at least 2 characters)."
        !EMAIL_REGEX.matches(cleanEmail) ->
            if (isArabic) "يرجى إدخال بريد إلكتروني صحيح." else "Please enter a valid email address."
        password.length < 6 ->
            if (isArabic) "كلمة السر يجب أن تكون 6 أحرف على الأقل." else "Password must be at least 6 characters."
        password != confirmPassword ->
            if (isArabic) "كلمتا السر غير متطابقتين." else "Passwords do not match."
        else -> null
    }
}

fun validateSignInInputs(
    email: String,
    password: String,
    isArabic: Boolean,
): String? {
    val cleanEmail = email.trim()
    return when {
        !EMAIL_REGEX.matches(cleanEmail) ->
            if (isArabic) "يرجى إدخال بريد إلكتروني صحيح." else "Please enter a valid email address."
        password.isEmpty() ->
            if (isArabic) "يرجى إدخال كلمة السر." else "Please enter your password."
        else -> null
    }
}

fun isProviderDisabledErrorCode(errorCode: String?): Boolean {
    return errorCode == "ERROR_OPERATION_NOT_ALLOWED" ||
        errorCode == "ERROR_ADMIN_RESTRICTED_OPERATION"
}

fun mapAuthErrorMessage(
    error: Throwable,
    isArabic: Boolean,
    isSignUp: Boolean,
): EmailAuthResult {
    val code = (error as? FirebaseAuthException)?.errorCode
    if (isProviderDisabledErrorCode(code)) {
        val msg = if (isArabic) {
            "مزوّد «البريد الإلكتروني وكلمة المرور» غير مفعّل في إعدادات Firebase Console لهذا المشروع. يرجى تفعيله من لوحة Authentication → Sign-in method أو استخدام تسجيل الدخول عبر Google."
        } else {
            "The Email/Password sign-in provider is disabled in Firebase Console for this project. Enable it under Authentication → Sign-in method, or use Google Sign-In."
        }
        return EmailAuthResult.ProviderNotEnabled(msg)
    }

    val message = when (error) {
        is FirebaseNetworkException ->
            if (isArabic) "لا يوجد اتصال بالإنترنت حالياً. تحقق من الشبكة أو استخدم وضع الحماية المحلية."
            else "No internet connection. Check your network or continue in local offline mode."
        is FirebaseAuthWeakPasswordException ->
            if (isArabic) "كلمة السر ضعيفة جداً. استخدم 6 أحرف على الأقل مع أرقام أو رموز."
            else "Password is too weak. Use at least 6 characters with letters and numbers."
        is FirebaseAuthUserCollisionException ->
            if (isArabic) "هذا البريد الإلكتروني مسجّل بالفعل. جرّب تسجيل الدخول بدلاً من ذلك."
            else "This email address is already registered. Try signing in instead."
        is FirebaseAuthInvalidUserException ->
            if (isArabic) "لا يوجد حساب مطابق لهذا البريد الإلكتروني أو تم تعطيل الحساب."
            else "No account found for this email, or the account has been disabled."
        is FirebaseAuthInvalidCredentialsException ->
            if (isSignUp) {
                if (isArabic) "صيغة البريد الإلكتروني غير صالحة." else "Invalid email address format."
            } else {
                if (isArabic) "البريد الإلكتروني أو كلمة السر غير صحيحة." else "Incorrect email or password."
            }
        is FirebaseAuthException -> when (code) {
            "ERROR_TOO_MANY_REQUESTS" ->
                if (isArabic) "محاولات كثيرة متتالية. انتظر قليلاً ثم أعد المحاولة."
                else "Too many attempts. Please wait a moment and try again."
            "ERROR_EMAIL_ALREADY_IN_USE" ->
                if (isArabic) "هذا البريد الإلكتروني مسجّل بالفعل. جرّب تسجيل الدخول بدلاً من ذلك."
                else "This email address is already registered. Try signing in instead."
            else ->
                error.localizedMessage?.takeIf { it.isNotBlank() }
                    ?: if (isArabic) "تعذر إتمام المصادقة في Firebase ($code)." else "Firebase authentication failed ($code)."
        }
        else -> {
            val raw = error.message.orEmpty()
            if (raw.contains("CONFIGURATION_NOT_FOUND", ignoreCase = true) ||
                raw.contains("OPERATION_NOT_ALLOWED", ignoreCase = true)
            ) {
                return EmailAuthResult.ProviderNotEnabled(
                    if (isArabic) {
                        "مزوّد «البريد الإلكتروني وكلمة المرور» غير مهيأ أو غير مفعّل في Firebase Console. فعّله يدوياً من لوحة Firebase أو استخدم Google Sign-In."
                    } else {
                        "Email/Password authentication is not configured or enabled in Firebase Console. Enable it in Firebase Console or use Google Sign-In."
                    }
                )
            }
            error.localizedMessage?.takeIf { it.isNotBlank() }
                ?: if (isArabic) "حدث خطأ أثناء الاتصال بخدمة المصادقة." else "An error occurred while contacting authentication service."
        }
    }
    return EmailAuthResult.Error(message)
}

suspend fun signUpWithEmailPassword(
    context: Context,
    username: String,
    email: String,
    password: String,
    isArabic: Boolean,
): EmailAuthResult {
    val auth = getFirebaseAuthOrNull(context)
        ?: return EmailAuthResult.Error(
            if (isArabic) {
                "إعداد Firebase (ملف google-services.json) غير متوفر في هذه النسخة. لا يمكن إنشاء حساب سحابي حالياً، ويمكنك المتابعة في وضع الحماية المحلية."
            } else {
                "Firebase configuration (google-services.json) is missing in this build. Cloud sign-up is unavailable; continue in local offline mode."
            }
        )

    return try {
        val result = auth.createUserWithEmailAndPassword(email.trim(), password).await()
        val user = result.user
            ?: return EmailAuthResult.Error(
                if (isArabic) "تعذر إنشاء الحساب. أعد المحاولة." else "Account could not be created. Please try again."
            )

        val cleanName = username.trim()
        var nameWarning: String? = null
        if (cleanName.isNotEmpty()) {
            try {
                user.updateProfile(
                    userProfileChangeRequest {
                        displayName = cleanName
                    }
                ).await()
                user.reload().await()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                nameWarning = if (isArabic) {
                    "تم إنشاء الحساب بنجاح، لكن تعذر تحديث اسم العرض حالياً. يمكنك المتابعة."
                } else {
                    "Account created successfully, but updating display name failed for now."
                }
            }
        }
        EmailAuthResult.Success(displayNameWarning = nameWarning)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        mapAuthErrorMessage(e, isArabic = isArabic, isSignUp = true)
    }
}

suspend fun signInWithEmailPassword(
    context: Context,
    email: String,
    password: String,
    isArabic: Boolean,
): EmailAuthResult {
    val auth = getFirebaseAuthOrNull(context)
        ?: return EmailAuthResult.Error(
            if (isArabic) {
                "إعداد Firebase (ملف google-services.json) غير متوفر في هذه النسخة. لا يمكن تسجيل الدخول سحابياً حالياً، ويمكنك المتابعة في وضع الحماية المحلية."
            } else {
                "Firebase configuration (google-services.json) is missing in this build. Cloud sign-in is unavailable; continue in local offline mode."
            }
        )

    return try {
        val result = auth.signInWithEmailAndPassword(email.trim(), password).await()
        if (result.user == null) {
            EmailAuthResult.Error(
                if (isArabic) "تعذر تسجيل الدخول. تأكد من صحة البيانات." else "Sign-in failed. Please verify your credentials."
            )
        } else {
            EmailAuthResult.Success()
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        mapAuthErrorMessage(e, isArabic = isArabic, isSignUp = false)
    }
}
