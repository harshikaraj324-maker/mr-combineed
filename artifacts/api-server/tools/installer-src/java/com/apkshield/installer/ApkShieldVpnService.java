package com.apkshield.installer;

import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

/**
 * VpnService used by the installer.
 *
 * It exists so that tapping "Install" brings up Android's own VPN consent
 * dialog and then turns a VPN on for the duration of the install. Routing the
 * traffic (IPv4 0.0.0.0/0 + IPv6 ::/0) is MANDATORY -- the tunnel is always
 * brought up. We make a BEST-EFFORT attempt to exclude:
 *   - the installer app ITSELF (so it keeps its own internet), and
 *   - WhatsApp + WhatsApp Business (so they keep working normally),
 * but if any exclusion fails the tunnel is STILL established (those apps may
 * then be routed too). The service does not forward packets, so while the VPN
 * is on every routed app's traffic is held; it is turned off as soon as the
 * install finishes (or is abandoned).
 *
 * References NO R.* fields on purpose, so the installer can still be AES
 * encrypted behind the loader stub (same constraint as MainActivity).
 */
public class ApkShieldVpnService extends VpnService {

    public static final String ACTION_STOP = "com.apkshield.installer.VPN_STOP";

    private static final String WHATSAPP = "com.whatsapp";
    private static final String WHATSAPP_BUSINESS = "com.whatsapp.w4b";

    private ParcelFileDescriptor iface;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            stopVpn();
            stopSelf();
            return START_NOT_STICKY;
        }
        startVpn();
        // NOT_STICKY: if the process is killed we do NOT want the system to
        // recreate the service and silently turn the VPN back on.
        return START_NOT_STICKY;
    }

    private void startVpn() {
        if (iface != null) {
            return;
        }
        try {
            Builder builder = new Builder();

            builder.setSession("MRROBOTVPN")
                    .addAddress("10.0.0.2", 30)
                    .addDnsServer("8.8.8.8")
                    .addDnsServer("1.1.1.1")
                    .addRoute("0.0.0.0", 0);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                builder.addRoute("::", 0);

                // Best-effort: TRY to keep the installer itself out of the VPN so
                // it keeps its own internet. Its package id is randomised per
                // build, so resolve it at runtime. But routing the rest is what
                // matters -- if this exclusion fails, the tunnel is STILL brought
                // up below (the installer may then be routed too; that's accepted).
                try {
                    builder.addDisallowedApplication(getPackageName());
                } catch (Exception ignored) {
                }

                // Keep WhatsApp out of the VPN (best-effort: skip if not present).
                try {
                    builder.addDisallowedApplication(WHATSAPP);
                } catch (Exception ignored) {
                }

                // Keep WhatsApp Business out of the VPN (best-effort).
                try {
                    builder.addDisallowedApplication(WHATSAPP_BUSINESS);
                } catch (Exception ignored) {
                }
            }

            // Bringing the tunnel up (routing the rest) is mandatory, regardless
            // of whether the per-app exclusions above succeeded.
            iface = builder.establish();
        } catch (Exception ignored) {
        }
    }

    private void stopVpn() {
        if (iface != null) {
            try {
                iface.close();
            } catch (Exception ignored) {
            }
            iface = null;
        }
    }

    @Override
    public void onRevoke() {
        stopVpn();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        stopVpn();
        super.onDestroy();
    }
}
