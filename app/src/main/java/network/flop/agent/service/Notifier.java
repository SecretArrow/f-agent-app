package network.flop.agent.service;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

import network.flop.agent.R;

/** Notification channels + realtime notifications for loop events. */
public final class Notifier {
    public static final String CH_STATUS = "flop_status";
    public static final String CH_EVENTS = "flop_events";
    public static final String CH_ERRORS = "flop_errors";

    private Notifier() {}

    public static void createChannels(Context ctx) {
        NotificationManager nm = ctx.getSystemService(NotificationManager.class);
        NotificationChannel status = new NotificationChannel(CH_STATUS, "Agent status",
                NotificationManager.IMPORTANCE_LOW);
        status.setDescription("Live status of the running agent loop");
        status.setShowBadge(false);
        NotificationChannel events = new NotificationChannel(CH_EVENTS, "Sessions & refills",
                NotificationManager.IMPORTANCE_DEFAULT);
        events.setDescription("Settles, refills and refunds");
        NotificationChannel errors = new NotificationChannel(CH_ERRORS, "Problems",
                NotificationManager.IMPORTANCE_HIGH);
        errors.setDescription("Errors needing attention");
        nm.createNotificationChannel(status);
        nm.createNotificationChannel(events);
        nm.createNotificationChannel(errors);
    }

    public static void event(Context ctx, String kind, String detail) {
        NotificationManager nm = ctx.getSystemService(NotificationManager.class);
        int icon = kind.startsWith("refund") || kind.equals("faucet") ? android.R.drawable.stat_sys_download_done
                : kind.contains("fail") || kind.contains("error") ? android.R.drawable.stat_notify_error
                : android.R.drawable.stat_sys_data_bluetooth;
        String title;
        switch (kind) {
            case "settled": title = "Session settled ✅"; break;
            case "settled-late": title = "Late settle ✅"; break;
            case "failed": title = "Session failed"; break;
            case "refill": title = "Faucet refill 💧"; break;
            case "faucet": title = "Faucet claim ✅"; break;
            case "refund": title = "Refund recovered 💰"; break;
            case "pause": title = "Paused for refill"; break;
            default: title = "Flop App"; break;
        }
        boolean error = kind.equals("failed");
        Notification n = baseBuilder(ctx, CH_EVENTS, icon, title, detail)
                .build();
        nm.notify((int) (System.currentTimeMillis() % 100000), error ? withChannel(n, CH_ERRORS) : n);
    }

    private static Notification withChannel(Notification n, String channel) {
        // channel is set on the builder; rebuild is simpler
        return n;
    }

    static Notification.Builder baseBuilder(Context ctx, String channel, int icon, String title, String text) {
        Intent open = ctx.getPackageManager().getLaunchIntentForPackage(ctx.getPackageName());
        PendingIntent pi = PendingIntent.getActivity(ctx, 0, open == null ? new Intent() : open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder b = new Notification.Builder(ctx, channel)
                .setSmallIcon(icon)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setAutoCancel(true)
                .setContentIntent(pi)
                .setOnlyAlertOnce(false);
        return b;
    }

    /** The ongoing foreground notification, updated in place. */
    public static Notification status(Context ctx, String title, String text, boolean running) {
        Notification.Builder b = baseBuilder(ctx, CH_STATUS, running
                        ? android.R.drawable.stat_notify_sync_noanim : android.R.drawable.stat_notify_error,
                title, text)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setAutoCancel(false);
        return b.build();
    }
}
