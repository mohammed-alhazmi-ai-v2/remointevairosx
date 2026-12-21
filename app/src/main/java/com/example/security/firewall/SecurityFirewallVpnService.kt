package com.example.security.firewall

import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.example.MainActivity
import com.example.R
import com.example.SecurityShieldApp
import com.example.security.receiver.PackageInstallReceiver
import com.example.security.receiver.StorageMountReceiver
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.nio.ByteBuffer

/**
 * Persistent always-on local per-app sinkhole VPN Firewall using Android VpnService.
 * Also dynamically hosts PackageInstallReceiver so Android 8+ reliably delivers
 * newly installed app events for instant real-time scanning.
 */
class SecurityFirewallVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var vpnInterface: ParcelFileDescriptor? = null
    private var sinkholeJob: Job? = null
    private var installReceiver: PackageInstallReceiver? = null
    private var storageReceiver: StorageMountReceiver? = null
    private var userRequestedStop = false

    override fun onCreate() {
        super.onCreate()
        registerDynamicInstallReceiver()
        registerDynamicStorageReceiver()
    }

    private fun registerDynamicInstallReceiver() {
        if (installReceiver != null) return
        val receiver = PackageInstallReceiver()
        val filter = IntentFilter(Intent.ACTION_PACKAGE_ADDED).apply {
            addDataScheme("package")
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
            } else {
                registerReceiver(receiver, filter)
            }
            installReceiver = receiver
        } catch (_: Exception) {
        }
    }

    private fun registerDynamicStorageReceiver() {
        if (storageReceiver != null) return
        val receiver = StorageMountReceiver()
        val filter = IntentFilter(Intent.ACTION_MEDIA_MOUNTED).apply {
            addDataScheme("file")
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
            } else {
                registerReceiver(receiver, filter)
            }
            storageReceiver = receiver
        } catch (_: Exception) {
        }
    }

    private fun unregisterDynamicInstallReceiver() {
        val receiver = installReceiver ?: return
        try {
            unregisterReceiver(receiver)
        } catch (_: Exception) {
        }
        installReceiver = null
    }

    private fun unregisterDynamicStorageReceiver() {
        val receiver = storageReceiver ?: return
        try {
            unregisterReceiver(receiver)
        } catch (_: Exception) {
        }
        storageReceiver = null
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                userRequestedStop = true
                stopFirewall()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_RELOAD, ACTION_START, null -> {
                userRequestedStop = false
                startOrReloadFirewall()
            }
        }
        return START_STICKY
    }

    private fun startOrReloadFirewall() {
        val app = application as SecurityShieldApp
        serviceScope.launch {
            val blockedPackages = app.repository.getBlockedPackagesSnapshot()
                .filter { it != packageName }
            val settings = app.repository.settingsFlow.first()
            val lockdown = settings.firewallLockdownMode
            val dnsGuard = settings.dnsThreatGuardEnabled

            val notif = buildNotification(
                blockedCount = blockedPackages.size,
                lockdown = lockdown,
            )

            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startForeground(
                        NOTIFICATION_ID,
                        notif,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                    )
                } else {
                    startForeground(NOTIFICATION_ID, notif)
                }
            } catch (_: Exception) {
            }

            rebuildTunnel(blockedPackages, lockdown, dnsGuard)

            val wasRunning = FirewallStateBus.state.value.isRunning
            FirewallStateBus.updateRunning(
                isRunning = vpnInterface != null,
                isLockdownActive = lockdown,
                blockedAppCount = blockedPackages.size,
            )
            if (!wasRunning && vpnInterface != null) {
                app.repository.logFirewallEvent(
                    packageName = packageName,
                    appName = getString(R.string.app_name),
                    action = "VPN_STARTED",
                )
            }
        }
    }

    private fun rebuildTunnel(
        blockedPackages: List<String>,
        lockdown: Boolean,
        dnsGuard: Boolean,
    ) {
        sinkholeJob?.cancel()
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null

        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .addAddress("10.8.0.2", 32)
            .addAddress("fd00:1:fd00::2", 128)
            .setMtu(1500)

        if (dnsGuard) {
            try {
                // Security-filtering DNS (blocks known malware domains on routed interfaces)
                builder.addDnsServer("1.1.1.2")
                builder.addDnsServer("1.0.0.2")
            } catch (_: Exception) {
            }
        }

        var routeCount = 0
        when {
            lockdown -> {
                try {
                    builder.addDisallowedApplication(packageName)
                } catch (_: Exception) {
                }
                builder.addRoute("0.0.0.0", 0)
                builder.addRoute("::", 0)
                routeCount = 1
            }
            blockedPackages.isNotEmpty() -> {
                blockedPackages.forEach { pkg ->
                    try {
                        builder.addAllowedApplication(pkg)
                        routeCount++
                    } catch (_: Exception) {
                    }
                }
                if (routeCount > 0) {
                    builder.addRoute("0.0.0.0", 0)
                    builder.addRoute("::", 0)
                } else {
                    builder.addRoute("198.51.100.1", 32)
                }
            }
            else -> {
                builder.addRoute("198.51.100.1", 32)
            }
        }

        val pfd = try {
            builder.establish()
        } catch (_: Exception) {
            null
        } ?: return

        vpnInterface = pfd
        val app = application as SecurityShieldApp

        sinkholeJob = serviceScope.launch {
            val buffer = ByteBuffer.allocate(32767)
            var pendingPackets = 0L
            var pendingBytes = 0L
            var lastFlushTime = System.currentTimeMillis()
            try {
                FileInputStream(pfd.fileDescriptor).use { input ->
                    while (isActive) {
                        val length = input.read(buffer.array())
                        if (length > 0) {
                            FirewallStateBus.recordDroppedPacket(length.toLong())
                            pendingPackets++
                            pendingBytes += length.toLong()
                            val now = System.currentTimeMillis()
                            if (now - lastFlushTime > 3000L || pendingPackets >= 20L) {
                                app.repository.addBlockedTraffic(pendingPackets, pendingBytes)
                                app.repository.logFirewallEvent(
                                    packageName = if (lockdown) "ALL" else "RULED",
                                    appName = if (lockdown) "وضع الإغلاق الكامل" else "تطبيق محظور",
                                    action = "BLOCKED_PACKET",
                                    bytesCount = pendingBytes,
                                )
                                pendingPackets = 0L
                                pendingBytes = 0L
                                lastFlushTime = now
                            }
                            buffer.clear()
                        } else if (length < 0) {
                            break
                        }
                    }
                }
            } catch (_: Exception) {
            } finally {
                if (pendingPackets > 0L) {
                    serviceScope.launch {
                        app.repository.addBlockedTraffic(pendingPackets, pendingBytes)
                    }
                }
            }
        }
    }

    private fun stopFirewall() {
        sinkholeJob?.cancel()
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null
        FirewallStateBus.updateRunning(
            isRunning = false,
            isLockdownActive = false,
            blockedAppCount = 0,
        )
        val app = application as SecurityShieldApp
        serviceScope.launch {
            app.repository.logFirewallEvent(
                packageName = packageName,
                appName = getString(R.string.app_name),
                action = "VPN_STOPPED",
            )
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        if (!userRequestedStop) {
            val app = application as SecurityShieldApp
            serviceScope.launch {
                val settings = app.repository.settingsFlow.first()
                if (settings.masterProtectionEnabled && settings.persistentFirewallEnabled) {
                    start(applicationContext)
                }
            }
        }
        super.onTaskRemoved(rootIntent)
    }

    private fun buildNotification(blockedCount: Int, lockdown: Boolean): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val contentPendingIntent = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = Intent(this, SecurityFirewallVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val bodyText = when {
            lockdown -> getString(R.string.vpn_notif_body_lockdown)
            blockedCount > 0 -> getString(R.string.vpn_notif_body, blockedCount)
            else -> getString(R.string.vpn_notif_body_zero)
        }

        return NotificationCompat.Builder(this, SecurityShieldApp.CHANNEL_FIREWALL)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(getString(R.string.vpn_notif_title))
            .setContentText(bodyText)
            .setOngoing(true)
            .setSilent(true)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .setContentIntent(contentPendingIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "إيقاف", stopPendingIntent)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    override fun onRevoke() {
        stopFirewall()
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterDynamicInstallReceiver()
        unregisterDynamicStorageReceiver()
        sinkholeJob?.cancel()
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        FirewallStateBus.updateRunning(false, false, 0)
        serviceScope.cancel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.example.security.firewall.START"
        const val ACTION_STOP = "com.example.security.firewall.STOP"
        const val ACTION_RELOAD = "com.example.security.firewall.RELOAD"
        private const val NOTIFICATION_ID = 4001

        fun start(context: Context) {
            val intent = Intent(context, SecurityFirewallVpnService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun reload(context: Context) {
            if (!FirewallStateBus.state.value.isRunning) return
            val intent = Intent(context, SecurityFirewallVpnService::class.java).apply {
                action = ACTION_RELOAD
            }
            context.startService(intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, SecurityFirewallVpnService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }
}
