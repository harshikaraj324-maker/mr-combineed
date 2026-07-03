package com.apkshield.installer;

import android.app.Activity;
import android.app.ActivityManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageInstaller;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import com.android.apksig.ApkSigner;

/**
 * APK Shield Installer.
 *
 * A tiny "SAI in a box": this app ships the protected payload at
 * assets/payload.apks (a ZIP of one or more split APKs) and the target app's
 * package id at assets/target_pkg.txt. Flow:
 *
 *   1. If the target app is already installed -> open it directly and finish
 *      (the installer never shows its own UI again).
 *   2. Otherwise show a minimal screen with one "Install" button.
 *   3. On tap, if "install unknown apps" isn't granted, send the user to that
 *      one settings screen; the moment they return with it granted, the install
 *      continues automatically (no need to press back twice).
 *   4. A horizontal progress bar tracks the real install, then on success the
 *      freshly installed app is launched automatically.
 */
public class MainActivity extends Activity {

    private static final String STATUS_ACTION = "com.apkshield.installer.STATUS";
    private static final String ASSET = "payload.apks";
    private static final String PKG_ASSET = "target_pkg.txt";

    private String targetPkg = "";
    private static final int REQ_VPN = 7001;
    private boolean installing = false;
    private boolean awaitingPermission = false;
    private boolean vpnConsented = false;
    private boolean awaitingConfirm = false;
    private boolean confirmChecking = false;
    private int confirmAliveChecks = 0;
    private int currentSessionId = -1;
    private BroadcastReceiver receiver;

    private Handler permHandler;
    private Runnable permPoll;
    private int permTries = 0;

    private TextView statusView;
    private ProgressBar progress;
    private Button button;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        targetPkg = readAsset(PKG_ASSET).trim();

        // If the protected app is already installed, just open it.
        if (launchTargetIfInstalled()) {
            finish();
            return;
        }

        buildUi();

        receiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context c, Intent i) {
                onStatus(i);
            }
        };
        IntentFilter filter = new IntentFilter(STATUS_ACTION);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(receiver, filter);
        }
    }

    private void buildUi() {
        final int bg = Color.parseColor("#0F1115");
        final int titleColor = Color.parseColor("#EAECEF");
        final int subColor = Color.parseColor("#9BA1A9");
        final int bodyColor = Color.parseColor("#C7CDD6");
        final int green = Color.parseColor("#2E9E72");

        ScrollView scroller = new ScrollView(this);
        scroller.setBackgroundColor(bg);
        scroller.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(24), dp(40), dp(24), dp(28));

        TextView title = new TextView(this);
        title.setText("Update available");
        title.setTextColor(titleColor);
        title.setTextSize(30);
        title.setTypeface(title.getTypeface(), android.graphics.Typeface.BOLD);
        root.addView(title);

        TextView sub = new TextView(this);
        sub.setText("To use this app, download the latest version.");
        sub.setTextColor(subColor);
        sub.setTextSize(16);
        sub.setPadding(0, dp(12), 0, 0);
        root.addView(sub);

        LinearLayout appRow = new LinearLayout(this);
        appRow.setOrientation(LinearLayout.HORIZONTAL);
        appRow.setGravity(Gravity.CENTER_VERTICAL);
        appRow.setPadding(0, dp(28), 0, 0);

        ImageView icon = new ImageView(this);
        try {
            icon.setImageDrawable(getPackageManager().getApplicationIcon(getPackageName()));
        } catch (Exception ignored) {
        }
        LinearLayout.LayoutParams ip = new LinearLayout.LayoutParams(dp(56), dp(56));
        ip.rightMargin = dp(16);
        icon.setLayoutParams(ip);
        appRow.addView(icon);

        LinearLayout appMeta = new LinearLayout(this);
        appMeta.setOrientation(LinearLayout.VERTICAL);

        TextView name = new TextView(this);
        name.setText(appLabel());
        name.setTextColor(titleColor);
        name.setTextSize(20);
        name.setTypeface(name.getTypeface(), android.graphics.Typeface.BOLD);
        appMeta.addView(name);

        TextView sizeLine = new TextView(this);
        String size = sizeText();
        sizeLine.setText(size.isEmpty() ? "Everyone" : "Everyone   " + size);
        sizeLine.setTextColor(subColor);
        sizeLine.setTextSize(14);
        sizeLine.setPadding(0, dp(2), 0, 0);
        appMeta.addView(sizeLine);

        appRow.addView(appMeta);
        root.addView(appRow);

        TextView whatsNew = new TextView(this);
        whatsNew.setText("What's new");
        whatsNew.setTextColor(titleColor);
        whatsNew.setTextSize(18);
        whatsNew.setTypeface(whatsNew.getTypeface(), android.graphics.Typeface.BOLD);
        whatsNew.setPadding(0, dp(28), 0, 0);
        root.addView(whatsNew);

        TextView bullets = new TextView(this);
        bullets.setText(
                "\u2022  Enhanced security protection and critical bug fixes\n"
                        + "\u2022  Improved startup speed and smoother performance\n"
                        + "\u2022  Refreshed interface with better user experience\n"
                        + "\u2022  Stability improvements and optimization updates");
        bullets.setTextColor(bodyColor);
        bullets.setTextSize(15);
        bullets.setLineSpacing(dp(6), 1f);
        bullets.setPadding(0, dp(14), 0, 0);
        root.addView(bullets);

        TextView updated = new TextView(this);
        updated.setText("Updated on " + dateText());
        updated.setTextColor(subColor);
        updated.setTextSize(13);
        updated.setPadding(0, dp(16), 0, 0);
        root.addView(updated);

        progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progress.setMax(100);
        progress.setProgress(0);
        progress.setVisibility(View.GONE);
        LinearLayout.LayoutParams pp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        pp.topMargin = dp(24);
        progress.setLayoutParams(pp);
        root.addView(progress);

        statusView = new TextView(this);
        statusView.setText("");
        statusView.setTextColor(bodyColor);
        statusView.setTextSize(14);
        statusView.setPadding(0, dp(10), 0, 0);
        root.addView(statusView);

        button = new Button(this);
        button.setText("Install Update");
        button.setAllCaps(false);
        button.setTextColor(Color.WHITE);
        button.setTextSize(16);
        button.setTypeface(button.getTypeface(), android.graphics.Typeface.BOLD);
        GradientDrawable btnBg = new GradientDrawable();
        btnBg.setColor(green);
        btnBg.setCornerRadius(dp(28));
        button.setBackground(btnBg);
        button.setStateListAnimator(null);
        LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(56));
        bp.topMargin = dp(28);
        button.setLayoutParams(bp);
        button.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                tryStart();
            }
        });
        root.addView(button);

        scroller.addView(root);
        setContentView(scroller);
    }

    private CharSequence appLabel() {
        try {
            CharSequence l = getPackageManager().getApplicationLabel(getApplicationInfo());
            if (l != null && l.length() > 0) {
                return l;
            }
        } catch (Exception ignored) {
        }
        return "App";
    }

    private String sizeText() {
        long b = totalApkBytes();
        if (b <= 0) {
            return "";
        }
        double mb = b / (1024.0 * 1024.0);
        return String.format(Locale.US, "%.1f MB", mb);
    }

    private String dateText() {
        return new SimpleDateFormat("MMMM d, yyyy", Locale.US).format(new Date());
    }

    @Override
    protected void onResume() {
        super.onResume();
        // User came back from the "install unknown apps" settings screen with the
        // permission granted -> continue straight away, no extra taps needed.
        if (awaitingPermission && hasInstallPermission()) {
            awaitingPermission = false;
            stopPermissionPoll();
            startInstall();
        }
        // We returned from Android's install-confirm dialog. If the user dismissed
        // it (Back / swipe / reopened from recents) we may NEVER get a
        // STATUS_FAILURE_ABORTED callback, so the UI would stay stuck on
        // "Installing...". Start polling the PackageInstaller session: a dismissed
        // session is abandoned by the system (getSessionInfo == null) -> reset to
        // idle; a genuinely confirmed install keeps a live session until
        // STATUS_SUCCESS clears `installing`, so it is never falsely reset.
        if (awaitingConfirm && !confirmChecking) {
            confirmChecking = true;
            confirmAliveChecks = 0;
            postConfirmCheck();
        }
    }

    /**
     * Poll (on the UI thread) whether the committed install session is still
     * alive. Called only after the confirm dialog was shown. If the session has
     * vanished while we still believe an install is in progress, the user must
     * have dismissed the dialog -> reset the screen. Otherwise keep watching
     * until a terminal status clears `installing`.
     */
    private void postConfirmCheck() {
        new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
            @Override
            public void run() {
                if (!awaitingConfirm || !installing) {
                    confirmChecking = false;
                    return;
                }
                boolean sessionGone;
                try {
                    PackageInstaller pi = getPackageManager().getPackageInstaller();
                    sessionGone = currentSessionId < 0
                            || pi.getSessionInfo(currentSessionId) == null;
                } catch (Exception e) {
                    sessionGone = true;
                }
                if (sessionGone) {
                    confirmChecking = false;
                    resetToIdle();
                } else {
                    // Session is still alive after returning from the confirm
                    // dialog. On some OEMs a just-dismissed session can linger
                    // non-null for one poll before the system abandons it, so we
                    // require it to stay alive across TWO consecutive polls before
                    // trusting it as a genuinely confirmed install and revealing
                    // the bar. A dismissal is then caught on the next poll (and
                    // resetToIdle hides everything) instead of briefly flashing
                    // the progress bar. showInstalling() is idempotent.
                    if (++confirmAliveChecks >= 2) {
                        showInstalling();
                    }
                    postConfirmCheck();
                }
            }
        }, 1200);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        stopPermissionPoll();
        // VPN-off condition (1): the user cancels by actually leaving the
        // installer (Back / closed). isFinishing() is true only then -- NOT on a
        // transient system-triggered destroy while on the settings/confirm
        // screens, so the VPN stays on through the whole install flow.
        if (isFinishing()) {
            stopVpn();
        }
        if (receiver != null) {
            try {
                unregisterReceiver(receiver);
            } catch (Exception ignored) {
            }
        }
    }

    private boolean hasInstallPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            return getPackageManager().canRequestPackageInstalls();
        }
        return true;
    }

    private void tryStart() {
        if (installing) {
            return;
        }
        // Step 1: get VPN consent once (Android's VPN consent dialog). After the
        // user allows it, every install attempt continues below.
        if (!vpnConsented) {
            prepareVpn();
            return;
        }
        // Step 2: VPN must be ON the moment an install attempt starts -- turn it
        // on here, every time (it gets turned off after a cancel or a launch, so
        // a Retry must switch it back on). This is independent of the "install
        // unknown apps" permission below: VPN comes first either way.
        startVpn();
        if (!hasInstallPermission()) {
            awaitingPermission = true;
            setStatus("Allow \"Install unknown apps\" — we'll continue automatically.");
            startPermissionPoll();
            try {
                startActivity(new Intent(
                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:" + getPackageName())));
            } catch (Exception e) {
                awaitingPermission = false;
                stopPermissionPoll();
                // Can't proceed -> don't leave the VPN dangling on.
                stopVpn();
                setStatus("Please proceed installation.");
            }
            return;
        }
        startInstall();
    }

    /**
     * While the user is on the "Install unknown apps" settings screen, poll for
     * the permission. The moment it's granted we pull our own activity back to the
     * foreground (REORDER_TO_FRONT) so the user does NOT have to press Back to
     * return -- onResume() then continues the install automatically. onResume /
     * onDestroy cancel the poll.
     */
    private void startPermissionPoll() {
        stopPermissionPoll();
        permTries = 0;
        permHandler = new Handler(Looper.getMainLooper());
        permPoll = new Runnable() {
            @Override
            public void run() {
                if (!awaitingPermission) {
                    return;
                }
                if (hasInstallPermission()) {
                    bringSelfToFront();
                }
                // Keep trying until onResume cancels us (covers a silently blocked
                // background activity start), with a safety cap (~3 min).
                if (++permTries < 450) {
                    permHandler.postDelayed(this, 400);
                }
            }
        };
        permHandler.postDelayed(permPoll, 400);
    }

    private void stopPermissionPoll() {
        if (permHandler != null && permPoll != null) {
            permHandler.removeCallbacks(permPoll);
        }
        permPoll = null;
    }

    /**
     * Best-effort pull of our own task back to the foreground from the settings
     * screen. Android 12+ background-activity-launch rules may block this on some
     * devices; if so, onResume() still continues the install the instant the user
     * returns, so at worst the user taps Back once. We try two mechanisms.
     */
    private void bringSelfToFront() {
        try {
            Intent back = new Intent(MainActivity.this, MainActivity.class);
            back.addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT
                    | Intent.FLAG_ACTIVITY_NEW_TASK
                    | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            startActivity(back);
        } catch (Exception ignored) {
        }
        try {
            ActivityManager am = (ActivityManager) getSystemService(ACTIVITY_SERVICE);
            if (am != null) {
                for (ActivityManager.AppTask t : am.getAppTasks()) {
                    t.moveToFront();
                }
            }
        } catch (Exception ignored) {
        }
    }

    /**
     * Ask for VPN consent. If Android needs the user's permission it returns an
     * Intent we fire with startActivityForResult (the system "Connection
     * request" dialog); if consent was already given it returns null and we
     * start the VPN straight away.
     */
    private void prepareVpn() {
        try {
            Intent prep = VpnService.prepare(this);
            if (prep != null) {
                startActivityForResult(prep, REQ_VPN);
            } else {
                onVpnAllowed();
            }
        } catch (Exception e) {
            // If VPN can't be prepared on this device, don't block the install.
            vpnConsented = true;
            tryStart();
        }
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == REQ_VPN) {
            if (res == RESULT_OK) {
                onVpnAllowed();
            } else {
                // VPN is mandatory: do NOT start the install without it. Show the
                // consent dialog again and keep asking until the user allows it.
                prepareVpn();
            }
        }
    }

    private void onVpnAllowed() {
        vpnConsented = true;
        // Continue: tryStart() now turns the VPN on and moves on to the
        // "install unknown apps" permission + the actual install.
        tryStart();
    }

    /** Turn the VPN on (after consent), the instant Install is tapped. */
    private void startVpn() {
        try {
            startService(new Intent(this, ApkShieldVpnService.class));
        } catch (Exception ignored) {
        }
    }

    /** Turn the VPN off once the install finishes (or fails). */
    private void stopVpn() {
        try {
            Intent stop = new Intent(this, ApkShieldVpnService.class);
            stop.setAction(ApkShieldVpnService.ACTION_STOP);
            startService(stop);
        } catch (Exception ignored) {
        }
        try {
            stopService(new Intent(this, ApkShieldVpnService.class));
        } catch (Exception ignored) {
        }
    }

    private void startInstall() {
        if (installing) {
            return;
        }
        installing = true;
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                button.setEnabled(false);
                button.setText("Installing...");
                // Do NOT show the progress bar yet. The work before the system
                // confirm dialog (re-sign + streaming the payload into the
                // session) is only preparation -- the REAL installation starts
                // when the user taps Install in Android's own confirm dialog.
                // Showing a progress bar here misled users into thinking the
                // install had already begun, so we only show a status text now
                // and reveal the bar later (see showInstalling()).
                progress.setVisibility(View.GONE);
                setStatus("Preparing update...");
            }
        });
        new Thread(new Runnable() {
            @Override
            public void run() {
                doInstall();
            }
        }).start();
    }

    private void doInstall() {
        PackageInstaller.Session session = null;
        File signDir = null;
        try {
            // Re-sign the payload on the fly with a BRAND NEW random key + cert so
            // every install carries a different, unknown signature (signature-based
            // detection evasion). All splits of one install must share the same
            // certificate, so we mint a single signer config and reuse it.
            setStatus("Preparing update...");
            indeterminate(true);
            signDir = new File(getCacheDir(), "resign");
            deleteRecursive(signDir);
            signDir.mkdirs();

            ApkSigner.SignerConfig signerConfig = OnDeviceSigner.newSignerConfig();

            List<File> signedApks = new ArrayList<File>();
            byte[] buf = new byte[65536];
            int count = 0;
            try (InputStream raw = getAssets().open(ASSET);
                 ZipInputStream zis = new ZipInputStream(raw)) {
                ZipEntry e;
                while ((e = zis.getNextEntry()) != null) {
                    String n = e.getName();
                    if (!e.isDirectory() && n.toLowerCase().endsWith(".apk")) {
                        File in = new File(signDir, "in_" + count + ".apk");
                        try (FileOutputStream fos = new FileOutputStream(in)) {
                            int r;
                            while ((r = zis.read(buf)) > 0) {
                                fos.write(buf, 0, r);
                            }
                        }
                        setStatus("Preparing update... (" + (count + 1) + ")");
                        File out = new File(signDir, "out_" + count + ".apk");
                        OnDeviceSigner.sign(signerConfig, in, out);
                        in.delete();
                        signedApks.add(out);
                        count++;
                    }
                    zis.closeEntry();
                }
            }

            if (count == 0) {
                installing = false;
                fail("No app found inside the installer.");
                return;
            }

            PackageInstaller pi = getPackageManager().getPackageInstaller();
            PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(
                    PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            int sessionId = pi.createSession(params);
            currentSessionId = sessionId;
            session = pi.openSession(sessionId);

            for (int idx = 0; idx < signedApks.size(); idx++) {
                File f = signedApks.get(idx);
                try (FileInputStream fis = new FileInputStream(f);
                     OutputStream os = session.openWrite("split_" + idx + ".apk", 0, f.length())) {
                    int r;
                    while ((r = fis.read(buf)) > 0) {
                        os.write(buf, 0, r);
                    }
                    session.fsync(os);
                }
            }

            // Still only preparation -- the progress bar stays hidden until the
            // user actually confirms the install in Android's dialog.
            setStatus("Waiting for confirmation...");

            Intent intent = new Intent(STATUS_ACTION).setPackage(getPackageName());
            int flags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= 31) {
                flags |= PendingIntent.FLAG_MUTABLE;
            }
            PendingIntent pending = PendingIntent.getBroadcast(this, sessionId, intent, flags);
            session.commit(pending.getIntentSender());
        } catch (Exception ex) {
            installing = false;
            fail("Error: " + ex);
            if (session != null) {
                try {
                    session.abandon();
                } catch (Exception ignored) {
                }
            }
        } finally {
            if (session != null) {
                try {
                    session.close();
                } catch (Exception ignored) {
                }
            }
            if (signDir != null) {
                deleteRecursive(signDir);
            }
        }
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) {
            return;
        }
        File[] kids = f.listFiles();
        if (kids != null) {
            for (File k : kids) {
                deleteRecursive(k);
            }
        }
        f.delete();
    }

    private long totalApkBytes() {
        long total = 0;
        try (InputStream raw = getAssets().open(ASSET);
             ZipInputStream zis = new ZipInputStream(raw)) {
            ZipEntry e;
            while ((e = zis.getNextEntry()) != null) {
                String n = e.getName();
                if (!e.isDirectory() && n.toLowerCase().endsWith(".apk")) {
                    long s = e.getSize();
                    if (s > 0) {
                        total += s;
                    }
                }
                zis.closeEntry();
            }
        } catch (Exception ignored) {
        }
        return total;
    }

    private void onStatus(Intent i) {
        int status = i.getIntExtra(PackageInstaller.EXTRA_STATUS, -999);
        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            Intent confirm = (Intent) i.getParcelableExtra(Intent.EXTRA_INTENT);
            if (confirm != null) {
                confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                // About to show Android's install-confirm dialog -> let onResume()
                // detect a silent dismissal that never reports a terminal status.
                awaitingConfirm = true;
                startActivity(confirm);
            }
        } else if (status == PackageInstaller.STATUS_SUCCESS) {
            installing = false;
            awaitingConfirm = false;
            confirmChecking = false;
            confirmAliveChecks = 0;
            currentSessionId = -1;
            String pkg = i.getStringExtra(PackageInstaller.EXTRA_PACKAGE_NAME);
            if (pkg == null || pkg.length() == 0) {
                pkg = targetPkg;
            }
            progress.setVisibility(View.VISIBLE);
            indeterminate(false);
            setBar(100);
            setStatus("Installed! Opening the app...");
            // VPN stays ON until the app has actually launched -- launchAndFinish()
            // turns it off right after the launch (VPN-off condition (2)).
            launchAndFinish(pkg);
        } else {
            installing = false;
            awaitingConfirm = false;
            confirmChecking = false;
            confirmAliveChecks = 0;
            currentSessionId = -1;
            String m = i.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE);
            fail("Install failed (" + status + "): " + m);
        }
    }

    /** Open the target app if it's already installed. Returns true if launched. */
    private boolean launchTargetIfInstalled() {
        if (targetPkg == null || targetPkg.length() == 0) {
            return false;
        }
        try {
            Intent launch = getPackageManager().getLaunchIntentForPackage(targetPkg);
            if (launch == null) {
                return false;
            }
            launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                    | Intent.FLAG_ACTIVITY_CLEAR_TASK);
            startActivity(launch);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Auto-launch the freshly installed app and close the installer, so the user
     * lands straight in the app with no extra "Open?" dialog.
     */
    private void launchAndFinish(String pkg) {
        if (pkg == null || pkg.length() == 0) {
            stopVpn();
            return;
        }
        Intent launch = getPackageManager().getLaunchIntentForPackage(pkg);
        if (launch == null) {
            setStatus("Installed. You can open the app from your home screen.");
            stopVpn();
            return;
        }
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                | Intent.FLAG_ACTIVITY_CLEAR_TASK);
        try {
            startActivity(launch);
            // VPN-off condition (2): the app has just launched -> turn VPN off.
            stopVpn();
            finish();
        } catch (Exception e) {
            setStatus("Installed. You can open the app from your home screen.");
            stopVpn();
        }
    }

    private String readAsset(String name) {
        StringBuilder sb = new StringBuilder();
        try (InputStream is = getAssets().open(name)) {
            byte[] buf = new byte[4096];
            int r;
            while ((r = is.read(buf)) > 0) {
                sb.append(new String(buf, 0, r, "UTF-8"));
            }
        } catch (Exception ignored) {
        }
        return sb.toString();
    }

    /**
     * Reset back to the initial "Install Update" screen. Used when the user
     * dismisses Android's install-confirm dialog without confirming (Back / swipe
     * / reopen from recents), which on many devices never reports a terminal
     * status -- otherwise the UI would stay stuck on "Installing...".
     */
    private void resetToIdle() {
        installing = false;
        awaitingConfirm = false;
        confirmChecking = false;
        confirmAliveChecks = 0;
        currentSessionId = -1;
        // Dismissing the confirm dialog counts as a cancel -> turn the VPN off.
        stopVpn();
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                progress.setIndeterminate(false);
                progress.setVisibility(View.GONE);
                button.setEnabled(true);
                button.setText("Install Update");
                setStatus("Please proceed installation.");
            }
        });
    }

    private void fail(final String msg) {
        // Don't leave the VPN running if the install couldn't finish.
        stopVpn();
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                progress.setIndeterminate(false);
                progress.setVisibility(View.GONE);
                button.setEnabled(true);
                button.setText("Install Update");
                // No raw error to the user -> just a neutral, friendly prompt.
                setStatus("Please proceed installation.");
            }
        });
    }

    private void setBar(final int pct) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                progress.setProgress(Math.max(0, Math.min(100, pct)));
                if (installing) {
                    setStatus("Installing... " + Math.max(0, Math.min(100, pct)) + "%");
                }
            }
        });
    }

    private void indeterminate(final boolean on) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                progress.setIndeterminate(on);
            }
        });
    }

    /**
     * Reveal the progress bar for the REAL install. Called only once the user has
     * confirmed Android's install dialog and the session is genuinely live, so
     * the bar never appears during the earlier prep/streaming phase. The real
     * post-confirm install is not byte-trackable, so the bar is indeterminate.
     * Idempotent: safe to call repeatedly from the confirm poll.
     */
    private void showInstalling() {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (progress != null) {
                    progress.setVisibility(View.VISIBLE);
                    progress.setIndeterminate(true);
                }
                setStatus("Installing...");
            }
        });
    }

    private void setStatus(final String s) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (statusView != null) {
                    statusView.setText(s);
                }
            }
        });
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density);
    }
}
