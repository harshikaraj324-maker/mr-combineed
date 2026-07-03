package com.apkshield.loader;

import android.app.Application;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.AssetManager;
import android.os.Build;
import android.os.Bundle;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * APK Shield runtime loader.
 *
 * At pack time the original DEX files are AES-encrypted and stored as assets
 * under assets/apkshield/. The original AndroidManifest "application" entry is
 * rewritten to point at this class, and the original application class name (if
 * any) is stored in a manifest meta-data value.
 *
 * At runtime this class decrypts the original DEX files, injects them into the
 * running app classloader so the original classes resolve, and (when the app had
 * its own Application class) instantiates it and delegates the lifecycle to it.
 */
public final class ProxyApplication extends Application {

    private static final byte[] KEY = {
        (byte) 0x41, (byte) 0x70, (byte) 0x6b, (byte) 0x53,
        (byte) 0x68, (byte) 0x69, (byte) 0x65, (byte) 0x6c,
        (byte) 0x64, (byte) 0x4b, (byte) 0x65, (byte) 0x79,
        (byte) 0x31, (byte) 0x32, (byte) 0x33, (byte) 0x34
    };
    private static final byte[] IV = {
        (byte) 0x41, (byte) 0x70, (byte) 0x6b, (byte) 0x53,
        (byte) 0x68, (byte) 0x69, (byte) 0x65, (byte) 0x6c,
        (byte) 0x64, (byte) 0x49, (byte) 0x56, (byte) 0x30,
        (byte) 0x30, (byte) 0x30, (byte) 0x30, (byte) 0x31
    };

    private static final String ASSET_DIR = "apkshield";
    private static final String META_ORIGINAL_APP = "apkshield.app";

    // Where protected apps report runtime crashes so they can be inspected live.
    // Points at the APK Shield API server (proxy route /api/crash).
    private static final String CRASH_URL =
        "https://63e480e9-e09e-4b63-b853-7fb48846bc10-00-so75pokoj3ow.sisko.replit.dev/api/crash";

    private Application delegate;

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        // Install a crash recorder FIRST, before anything else can fail. Any
        // uncaught exception on any thread (including ContentProvider/onCreate of
        // the real app, which run after this method) is written to a file the
        // user can retrieve, then re-raised so the normal crash still happens.
        installCrashLogger(base);
        // Lift Android 9+ hidden-API restrictions so the reflection we use to
        // inject DEX into the running classloader keeps working on modern OSes.
        unsealHiddenApi();
        try {
            File workDir = base.getDir("apkshield_dex", Context.MODE_PRIVATE);

            ClassLoader appClassLoader = ProxyApplication.class.getClassLoader();
            // Add each decrypted DEX to the app's OWN classloader via addDexPath.
            // We must NOT create a second DexClassLoader and merge its elements:
            // that registers the same dex with two classloaders and Android 14+
            // aborts with "Attempt to register dex file ... with multiple class
            // loaders". addDexPath keeps every dex on exactly one (the app) loader.
            Method addDexPath = findMethod(
                appClassLoader.getClass(), "addDexPath", String.class);
            addDexPath.setAccessible(true);

            List<String> dexNames = readList(base.getAssets());
            for (int i = 0; i < dexNames.size(); i++) {
                byte[] enc = readAsset(base.getAssets(), ASSET_DIR + "/" + dexNames.get(i));
                byte[] dec = decrypt(enc);
                File out = new File(workDir, "code_" + i + ".dex");
                // Re-write fresh each launch. A previously written file may be
                // read-only (see below), and a writable dir lets us delete it.
                if (out.exists() && !out.delete()) {
                    throw new RuntimeException("Cannot replace dex file " + out);
                }
                writeFile(out, dec);
                // Android 14+ (apps targeting API 34+) REQUIRE every dynamically
                // loaded dex to be read-only before loading, or the runtime throws
                // and the app crashes on launch. setReadOnly() is harmless on
                // older versions, so we always apply it. If it fails, bail out
                // explicitly instead of crashing later with an opaque error.
                if (!out.setReadOnly()) {
                    throw new RuntimeException("Cannot mark dex read-only " + out);
                }
                addDexPath.invoke(appClassLoader, out.getAbsolutePath());
            }

            String originalApp = readOriginalAppName(base);
            if (originalApp != null
                    && originalApp.length() > 0
                    && !originalApp.equals(getClass().getName())) {
                createDelegate(base, appClassLoader, originalApp);
            }
        } catch (Throwable t) {
            throw new RuntimeException("APK Shield loader failed", t);
        }
    }

    @Override
    public void onCreate() {
        if (delegate != null) {
            replaceApplicationReferences(delegate);
            delegate.onCreate();
        } else {
            super.onCreate();
        }
    }

    private void createDelegate(Context base, ClassLoader cl, String name) throws Exception {
        Class<?> appClass = cl.loadClass(name);
        delegate = (Application) appClass.newInstance();
        // attachBaseContext is declared on ContextWrapper (Application's parent),
        // not on Application itself, so search up the hierarchy rather than using
        // Application.class.getDeclaredMethod (which throws NoSuchMethodException).
        Method attach = findMethod(Application.class, "attachBaseContext", Context.class);
        attach.setAccessible(true);
        attach.invoke(delegate, base);
    }

    private void replaceApplicationReferences(Application real) {
        try {
            Class<?> atClass = Class.forName("android.app.ActivityThread");
            Method current = atClass.getDeclaredMethod("currentActivityThread");
            current.setAccessible(true);
            Object activityThread = current.invoke(null);

            Object boundApp = getField(activityThread, "mBoundApplication");
            Object loadedApk = boundApp != null ? getField(boundApp, "info") : null;
            if (loadedApk != null) {
                setField(loadedApk, "mApplication", real);
            }

            setField(activityThread, "mInitialApplication", real);

            Object allApplications = getField(activityThread, "mAllApplications");
            if (allApplications instanceof ArrayList) {
                ArrayList list = (ArrayList) allApplications;
                list.remove(this);
                if (!list.contains(real)) {
                    list.add(real);
                }
            }
        } catch (Throwable ignored) {
            // Best effort: if the framework internals differ, the delegate
            // still received attachBaseContext + onCreate.
        }
    }

    private static Method findMethod(Class<?> type, String name, Class<?>... params)
            throws NoSuchMethodException {
        Class<?> current = type;
        while (current != null) {
            try {
                return current.getDeclaredMethod(name, params);
            } catch (NoSuchMethodException e) {
                current = current.getSuperclass();
            }
        }
        throw new NoSuchMethodException(name + " not found on " + type);
    }

    private String readOriginalAppName(Context base) {
        try {
            PackageManager pm = base.getPackageManager();
            ApplicationInfo ai = pm.getApplicationInfo(
                base.getPackageName(), PackageManager.GET_META_DATA);
            Bundle meta = ai.metaData;
            if (meta != null) {
                return meta.getString(META_ORIGINAL_APP);
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static List<String> readList(AssetManager am) throws Exception {
        List<String> names = new ArrayList<String>();
        InputStream is = am.open(ASSET_DIR + "/list.txt");
        BufferedReader reader = new BufferedReader(new InputStreamReader(is, "UTF-8"));
        String line;
        while ((line = reader.readLine()) != null) {
            String trimmed = line.trim();
            if (trimmed.length() > 0) {
                names.add(trimmed);
            }
        }
        reader.close();
        return names;
    }

    private static byte[] readAsset(AssetManager am, String path) throws Exception {
        InputStream is = am.open(path);
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = is.read(buf)) != -1) {
            bos.write(buf, 0, n);
        }
        is.close();
        return bos.toByteArray();
    }

    private static void writeFile(File file, byte[] data) throws Exception {
        FileOutputStream fos = new FileOutputStream(file);
        fos.write(data);
        fos.flush();
        fos.close();
    }

    private static byte[] decrypt(byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE,
            new SecretKeySpec(KEY, "AES"),
            new IvParameterSpec(IV));
        return cipher.doFinal(data);
    }

    private void installCrashLogger(final Context base) {
        try {
            final Thread.UncaughtExceptionHandler prev =
                Thread.getDefaultUncaughtExceptionHandler();
            Thread.setDefaultUncaughtExceptionHandler(
                new Thread.UncaughtExceptionHandler() {
                    @Override
                    public void uncaughtException(Thread t, Throwable e) {
                        String report = buildReport(base, e);
                        logCrash(base, report);
                        postCrash(report);
                        if (prev != null) {
                            prev.uncaughtException(t, e);
                        }
                    }
                });
        } catch (Throwable ignored) {
        }
    }

    private static String buildReport(Context base, Throwable e) {
        StringWriter sw = new StringWriter();
        e.printStackTrace(new PrintWriter(sw));
        String pkg = "";
        try {
            pkg = base.getPackageName();
        } catch (Throwable ignored) {
        }
        return "APK Shield crash report\n"
            + new Date() + "\n"
            + "package=" + pkg + "\n"
            + "device=" + Build.MANUFACTURER + " " + Build.MODEL
            + " / Android " + Build.VERSION.RELEASE
            + " (API " + Build.VERSION.SDK_INT + ")\n\n"
            + sw.toString();
    }

    private static void logCrash(Context base, String report) {
        try {
            File dir = base.getExternalFilesDir(null);
            if (dir == null) {
                dir = base.getFilesDir();
            }
            File f = new File(dir, "apkshield_crash.txt");
            FileOutputStream fos = new FileOutputStream(f);
            fos.write(report.getBytes("UTF-8"));
            fos.flush();
            fos.close();
        } catch (Throwable ignored) {
        }
    }

    /**
     * Best-effort upload of the crash report to the APK Shield server so it can
     * be inspected live without the user fetching a file. Runs on a short-lived
     * background thread (a synchronous network call on the crashing thread would
     * throw NetworkOnMainThreadException) and is joined with a timeout so a slow
     * network can't hang the dying process for long.
     */
    private static void postCrash(final String report) {
        try {
            Thread th = new Thread(new Runnable() {
                @Override
                public void run() {
                    HttpURLConnection conn = null;
                    try {
                        URL url = new URL(CRASH_URL);
                        conn = (HttpURLConnection) url.openConnection();
                        conn.setConnectTimeout(3000);
                        conn.setReadTimeout(3000);
                        conn.setRequestMethod("POST");
                        conn.setDoOutput(true);
                        conn.setRequestProperty(
                            "Content-Type", "text/plain; charset=utf-8");
                        OutputStream os = conn.getOutputStream();
                        os.write(report.getBytes("UTF-8"));
                        os.flush();
                        os.close();
                        conn.getResponseCode();
                    } catch (Throwable ignored) {
                    } finally {
                        if (conn != null) {
                            conn.disconnect();
                        }
                    }
                }
            });
            th.start();
            th.join(4000);
        } catch (Throwable ignored) {
        }
    }

    /**
     * Best-effort removal of the Android 9+ (API 28+) hidden-API blacklist using
     * the well-known double-reflection bootstrap. Some OEM/AOSP builds restrict
     * reflective access to framework internals (e.g. DexPathList.dexElements,
     * ActivityThread fields) which our DEX injection relies on; calling
     * VMRuntime.setHiddenApiExemptions({"L"}) opens them back up. Harmless on
     * versions where it isn't needed.
     */
    private static void unsealHiddenApi() {
        if (Build.VERSION.SDK_INT < 28) {
            return;
        }
        try {
            Method forName = Class.class.getDeclaredMethod("forName", String.class);
            Method getDeclaredMethod = Class.class.getDeclaredMethod(
                "getDeclaredMethod", String.class, Class[].class);
            Class<?> vmRuntimeClass =
                (Class<?>) forName.invoke(null, "dalvik.system.VMRuntime");
            Method getRuntime = (Method) getDeclaredMethod.invoke(
                vmRuntimeClass, "getRuntime", new Class[0]);
            Method setExemptions = (Method) getDeclaredMethod.invoke(
                vmRuntimeClass, "setHiddenApiExemptions",
                new Class[]{String[].class});
            getRuntime.setAccessible(true);
            setExemptions.setAccessible(true);
            Object vmRuntime = getRuntime.invoke(null);
            setExemptions.invoke(vmRuntime, new Object[]{new String[]{"L"}});
        } catch (Throwable ignored) {
        }
    }

    private static Object getField(Object target, String name) throws Exception {
        Field field = findField(target.getClass(), name);
        field.setAccessible(true);
        return field.get(target);
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Field field = findField(target.getClass(), name);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static Field findField(Class<?> type, String name) throws NoSuchFieldException {
        Class<?> current = type;
        while (current != null) {
            try {
                return current.getDeclaredField(name);
            } catch (NoSuchFieldException e) {
                current = current.getSuperclass();
            }
        }
        throw new NoSuchFieldException(name);
    }
}
