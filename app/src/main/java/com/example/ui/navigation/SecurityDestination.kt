package com.example.ui.navigation

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.ui.graphics.vector.ImageVector
import com.example.R

enum class SecurityTab(
    val route: String,
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
) {
    HOME("home", R.string.nav_home, Icons.Rounded.Home, Icons.Outlined.Home),
    SCAN("scan", R.string.nav_scan, Icons.Rounded.Radar, Icons.Outlined.Radar),
    FIREWALL("firewall", R.string.nav_firewall, Icons.Rounded.Shield, Icons.Outlined.Shield),
    TOOLS("tools", R.string.nav_tools, Icons.Rounded.Security, Icons.Outlined.Security),
    SETTINGS("settings", R.string.nav_settings, Icons.Rounded.Settings, Icons.Outlined.Settings),
}

enum class ToolSection(val labelAr: String) {
    OVERVIEW("الأدوات"),
    RADAR_LAB("خريطة الهجوم الصامت"),
    WIFI_INSPECTOR("فاحص Wi-Fi والشبكة"),
    BREACH_CHECK("فاحص كلمات المرور والتسريب"),
    CANARY_TRAP("فخاخ الفدية الطُعم"),
    HOMOGRAPH_LAB("مختبر الخداع البصري"),
    DEVICE_AUDIT("فحص الجهاز"),
    URL_CHECKER("حارس التصفح والروابط"),
    PASTE_LINK("مفحّص الروابط اللاصقة"),
    THERMAL_PULSE("نبض البطارية والحرارة"),
    PERFORMANCE("مسرّع الهاتف وفحص الرام"),
    INTEGRITY_WATCH("بصمة سلامة التطبيقات"),
    CLIPBOARD_GUARD("حارس الحافظة الذكي"),
    PERMISSIONS("مدقق الصلاحيات"),
    QUARANTINE("الحجر الصحي"),
}
