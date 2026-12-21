package com.example.security.scheduler

import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import com.example.data.local.AutoScanInterval

object AutoScanScheduler {
    private const val AUTO_SCAN_JOB_ID = 9101

    fun schedule(
        context: Context,
        enabled: Boolean,
        interval: AutoScanInterval,
        chargingOnly: Boolean,
    ): Boolean {
        val scheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler
            ?: return false

        scheduler.cancel(AUTO_SCAN_JOB_ID)
        if (!enabled) return true

        val component = ComponentName(context, AutoScanJobService::class.java)
        val periodMillis = interval.hours * 60L * 60L * 1000L

        val jobInfo = JobInfo.Builder(AUTO_SCAN_JOB_ID, component)
            .setPeriodic(periodMillis)
            .setPersisted(true)
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_NONE)
            .setRequiresDeviceIdle(false)
            .setRequiresCharging(chargingOnly)
            .build()

        return scheduler.schedule(jobInfo) == JobScheduler.RESULT_SUCCESS
    }

    fun isScheduled(context: Context): Boolean {
        val scheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler
            ?: return false
        return scheduler.allPendingJobs.any { it.id == AUTO_SCAN_JOB_ID }
    }
}
