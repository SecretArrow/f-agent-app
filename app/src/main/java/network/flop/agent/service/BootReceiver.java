package network.flop.agent.service;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Restarts the agent service after device boot when it was running before. */
public final class BootReceiver extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) return;
        if (AgentService.wantedRunning(context)) {
            Intent svc = new Intent(context, AgentService.class);
            svc.setAction(AgentService.ACTION_START);
            context.startForegroundService(svc);
        }
    }
}
