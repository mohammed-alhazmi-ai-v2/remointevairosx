package com.example.security.engine

import com.example.security.model.RiskLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import kotlin.math.log2

data class PasswordHealthResult(
    val score: Int,
    val strengthLabelAr: String,
    val strengthLabelEn: String,
    val riskLevel: RiskLevel,
    val entropyBits: Int,
    val warningsAr: List<String>,
    val warningsEn: List<String>,
    val onlineChecked: Boolean = false,
    val breachCount: Int = 0,
    val onlineStatusNoteAr: String? = null,
    val onlineStatusNoteEn: String? = null,
)

/**
 * Privacy-first Password Health & Data Breach Checker.
 * - Offline analyzer computes real character-space entropy, keyboard-walk patterns,
 *   repetitions, and common breached passwords locally without storing anything.
 * - Optional online check uses HaveIBeenPwned Range API with k-Anonymity:
 *   only the first 5 characters of the SHA-1 hash leave the device.
 */
object PasswordLeakChecker {

    private val COMMON_WEAK_PASSWORDS = setOf(
        "123456", "12345678", "123456789", "1234567890", "password", "qwerty",
        "111111", "000000", "123123", "abc123", "admin", "welcome", "letmein",
        "iloveyou", "monkey", "dragon", "football", "baseball", "passw0rd",
        "password1", "qwerty123", "1q2w3e4r", "zaq12wsx", "p@ssw0rd", "1234",
        "12345", "654321", "987654321", "a123456", "test123",
    )

    private val KEYBOARD_PATTERNS = listOf(
        "qwerty", "asdfgh", "zxcvbn", "12345", "23456", "34567",
        "45678", "56789", "98765", "87654", "76543", "abcdef",
    )

    fun evaluateOffline(password: String): PasswordHealthResult {
        if (password.isEmpty()) {
            return PasswordHealthResult(
                score = 0,
                strengthLabelAr = "أدخل كلمة مرور للفحص",
                strengthLabelEn = "Enter a password to audit",
                riskLevel = RiskLevel.WARNING,
                entropyBits = 0,
                warningsAr = emptyList(),
                warningsEn = emptyList(),
            )
        }

        val lower = password.lowercase()
        val hasLower = password.any { it.isLowerCase() }
        val hasUpper = password.any { it.isUpperCase() }
        val hasDigit = password.any { it.isDigit() }
        val hasSymbol = password.any { !it.isLetterOrDigit() }

        var charsetSize = 0
        if (hasLower) charsetSize += 26
        if (hasUpper) charsetSize += 26
        if (hasDigit) charsetSize += 10
        if (hasSymbol) charsetSize += 32
        if (charsetSize == 0) charsetSize = 26

        val entropyBits = (password.length * log2(charsetSize.toDouble())).toInt()
        val warningsAr = mutableListOf<String>()
        val warningsEn = mutableListOf<String>()
        var penalty = 0

        if (lower in COMMON_WEAK_PASSWORDS) {
            penalty += 75
            warningsAr.add("كلمة المرور ضمن أكثر الكلمات المسربة شيوعاً عالمياً!")
            warningsEn.add("Password appears in top globally leaked password lists!")
        }

        if (password.length < 8) {
            penalty += 40
            warningsAr.add("طول كلمة المرور قصير جداً (يُوصى بـ 12 حرفاً على الأقل).")
            warningsEn.add("Too short (minimum 12 characters recommended).")
        } else if (password.length < 12) {
            penalty += 16
            warningsAr.add("يفضل زيادة الطول إلى 12 حرفاً أو أكثر لمقاومة التخمين.")
            warningsEn.add("Consider increasing length to 12+ characters.")
        }

        if (!hasUpper) {
            penalty += 10
            warningsAr.add("تفتقر إلى أحرف إنجليزية كبيرة (A-Z).")
            warningsEn.add("Missing uppercase letters (A-Z).")
        }
        if (!hasDigit) {
            penalty += 10
            warningsAr.add("تفتقر إلى أرقام (0-9).")
            warningsEn.add("Missing digits (0-9).")
        }
        if (!hasSymbol) {
            penalty += 12
            warningsAr.add("تفتقر إلى رموز خاصة مثل (!@#\$%).")
            warningsEn.add("Missing special symbols (!@#\$%).")
        }

        if (KEYBOARD_PATTERNS.any { lower.contains(it) }) {
            penalty += 24
            warningsAr.add("تحتوي على تسلسل لوحة مفاتيح سهل التخمين.")
            warningsEn.add("Contains predictable keyboard or sequential pattern.")
        }

        val hasTripleRepeat = Regex("(.)\\1{2,}").containsMatchIn(password)
        if (hasTripleRepeat) {
            penalty += 14
            warningsAr.add("تحتوي على أحرف أو أرقام متكررة بشكل متتالٍ.")
            warningsEn.add("Contains repeated consecutive characters.")
        }

        val rawScore = ((entropyBits * 1.15).toInt().coerceIn(0, 100) - penalty).coerceIn(5, 100)
        val level = when {
            rawScore >= 75 -> RiskLevel.SAFE
            rawScore >= 45 -> RiskLevel.WARNING
            else -> RiskLevel.CRITICAL
        }
        val (labelAr, labelEn) = when (level) {
            RiskLevel.SAFE -> "قوية وآمنة" to "Strong"
            RiskLevel.WARNING -> "متوسطة — يمكن تقويتها" to "Moderate"
            RiskLevel.CRITICAL -> "ضعيفة وعُرضة للاختراق" to "Weak / Vulnerable"
        }

        return PasswordHealthResult(
            score = rawScore,
            strengthLabelAr = labelAr,
            strengthLabelEn = labelEn,
            riskLevel = level,
            entropyBits = entropyBits,
            warningsAr = warningsAr,
            warningsEn = warningsEn,
        )
    }

    /**
     * Checks password against HaveIBeenPwned k-Anonymity range endpoint.
     * Never transmits the plaintext password or full SHA-1 hash.
     */
    suspend fun checkBreachKAnonymity(password: String): PasswordHealthResult =
        withContext(Dispatchers.IO) {
            val base = evaluateOffline(password)
            if (password.isEmpty()) return@withContext base

            val sha1 = MessageDigest.getInstance("SHA-1")
                .digest(password.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02X".format(it) }
            val prefix = sha1.take(5)
            val suffix = sha1.drop(5)

            var conn: HttpURLConnection? = null
            try {
                val url = URL("https://api.pwnedpasswords.com/range/$prefix")
                conn = (url.openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 6000
                    readTimeout = 6000
                    setRequestProperty("Add-Padding", "true")
                    setRequestProperty("User-Agent", "RemoAntivirus-Android-kAnon")
                }
                val code = conn.responseCode
                if (code != HttpURLConnection.HTTP_OK) {
                    return@withContext base.copy(
                        onlineChecked = false,
                        onlineStatusNoteAr = "تعذر الوصول لخادم فحص التسريبات (HTTP $code) — تم اعتماد الفحص المحلي.",
                        onlineStatusNoteEn = "Breach service unreachable (HTTP $code) — offline audit applied.",
                    )
                }

                var foundCount = 0
                conn.inputStream.bufferedReader().useLines { lines ->
                    for (line in lines) {
                        val idx = line.indexOf(':')
                        if (idx > 0) {
                            val candidateSuffix = line.substring(0, idx).trim()
                            if (candidateSuffix.equals(suffix, ignoreCase = true)) {
                                foundCount = line.substring(idx + 1).trim().toIntOrNull() ?: 1
                                break
                            }
                        }
                    }
                }

                return@withContext if (foundCount > 0) {
                    val newWarningsAr = listOf(
                        "تحذير حرج: ظهرت كلمة المرور هذه $foundCount مرة في تسريبات بيانات حقيقية!"
                    ) + base.warningsAr
                    val newWarningsEn = listOf(
                        "Critical: Found $foundCount times in real-world data breaches!"
                    ) + base.warningsEn
                    base.copy(
                        score = minOf(base.score, 15),
                        strengthLabelAr = "مسرّبة في قواعد الاختراق!",
                        strengthLabelEn = "Exposed in Data Breaches!",
                        riskLevel = RiskLevel.CRITICAL,
                        warningsAr = newWarningsAr,
                        warningsEn = newWarningsEn,
                        onlineChecked = true,
                        breachCount = foundCount,
                        onlineStatusNoteAr = "تم الفحص بتقنية k-Anonymity الآمنة: كلمة المرور غير آمنة لأنها مسربة مسبقاً.",
                        onlineStatusNoteEn = "k-Anonymity check complete: password is compromised ($foundCount breaches).",
                    )
                } else {
                    base.copy(
                        onlineChecked = true,
                        breachCount = 0,
                        onlineStatusNoteAr = "تم الفحص بتقنية k-Anonymity الآمنة: لم تُرصد في قواعد التسريبات المعروفة.",
                        onlineStatusNoteEn = "k-Anonymity check complete: 0 known breaches found.",
                    )
                }
            } catch (_: Exception) {
                base.copy(
                    onlineChecked = false,
                    onlineStatusNoteAr = "تعذر الاتصال بخدمة التحقق السحابي (بدون إنترنت أو مهلة الشبكة) — الفحص المحلي مكتمل.",
                    onlineStatusNoteEn = "Offline or network timeout — local entropy audit applied.",
                )
            } finally {
                conn?.disconnect()
            }
        }

    fun generateStrongPassword(length: Int = 16): String {
        val upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
        val lower = "abcdefghijkmnopqrstuvwxyz"
        val digits = "23456789"
        val symbols = "!@#\$%^&*-_=+"
        val all = upper + lower + digits + symbols
        val rng = SecureRandom()

        val chars = mutableListOf(
            upper[rng.nextInt(upper.length)],
            lower[rng.nextInt(lower.length)],
            digits[rng.nextInt(digits.length)],
            symbols[rng.nextInt(symbols.length)],
        )
        while (chars.size < length) {
            chars.add(all[rng.nextInt(all.length)])
        }
        chars.shuffle(rng)
        return chars.joinToString("")
    }
}
