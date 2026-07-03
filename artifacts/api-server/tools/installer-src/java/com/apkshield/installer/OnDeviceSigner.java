package com.apkshield.installer;

import com.android.apksig.ApkSigner;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collections;

/**
 * On-device APK (re)signer.
 *
 * Every call to {@link #signFresh(File, File)} mints a BRAND NEW RSA key pair +
 * self-signed certificate and signs the input APK with it (APK Signature Scheme
 * v1 + v2). Because the certificate is different each time, every install gets a
 * different, unknown signature -- the whole point is signature-based detection
 * evasion (Play Protect / antivirus signature blocklists).
 *
 * v2 is required: Android 11+ refuses to install APKs that carry only a v1
 * (JAR) signature. v3 (key rotation) is deliberately not used -- we WANT a fresh
 * unrelated key each time, not a rotation lineage.
 *
 * The self-signed X.509 certificate is built by hand (minimal DER) so we do NOT
 * need BouncyCastle on the device -- only java.security, which Android ships.
 */
final class OnDeviceSigner {

    private OnDeviceSigner() {
    }

    /** sha256WithRSAEncryption AlgorithmIdentifier (OID 1.2.840.113549.1.1.11). */
    private static final byte[] SHA256_RSA_ALGID = {
            0x30, 0x0D, 0x06, 0x09, 0x2A, (byte) 0x86, 0x48, (byte) 0x86,
            (byte) 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00
    };

    /**
     * Mint ONE fresh key + self-signed cert. Reuse the returned config to sign
     * every split of a single install -- the PackageInstaller requires all splits
     * of an app to share the exact same signing certificate, and each call to
     * this method produces a brand new (unrelated) certificate.
     */
    static ApkSigner.SignerConfig newSignerConfig() throws Exception {
        KeyPair kp = newKeyPair();
        X509Certificate cert = selfSignedCert(kp);
        return new ApkSigner.SignerConfig.Builder(
                "APKSHIELD", kp.getPrivate(), Collections.singletonList(cert)).build();
    }

    /**
     * Sign {@code in} into {@code out} with v1 + v2 signatures using the given
     * config. Any existing signatures on the input are dropped.
     */
    static void sign(ApkSigner.SignerConfig signerConfig, File in, File out)
            throws Exception {
        ApkSigner signer = new ApkSigner.Builder(Collections.singletonList(signerConfig))
                .setInputApk(in)
                .setOutputApk(out)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setOtherSignersSignaturesPreserved(false)
                .build();
        signer.sign();
    }

    /** Convenience: mint a fresh cert and sign a single APK with it. */
    static void signFresh(File in, File out) throws Exception {
        sign(newSignerConfig(), in, out);
    }

    private static KeyPair newKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048, new SecureRandom());
        return kpg.generateKeyPair();
    }

    /** Build a minimal self-signed X.509 v3 certificate for the given key pair. */
    private static X509Certificate selfSignedCert(KeyPair kp) throws Exception {
        // version [0] EXPLICIT INTEGER v3(2)
        byte[] version = tlv(0xA0, tlv(0x02, new byte[]{0x02}));

        // serialNumber INTEGER (positive, random)
        byte[] serialBytes = new byte[8];
        new SecureRandom().nextBytes(serialBytes);
        serialBytes[0] = (byte) ((serialBytes[0] & 0x7F) | 0x01);
        byte[] serial = tlv(0x02, serialBytes);

        // Name: CN=APK Shield (issuer == subject for a self-signed cert)
        byte[] cnOid = {0x06, 0x03, 0x55, 0x04, 0x03};
        byte[] cnVal = tlv(0x0C, "APK Shield".getBytes("UTF-8"));
        byte[] name = tlv(0x30, tlv(0x31, tlv(0x30, cat(cnOid, cnVal))));

        // Validity: 2020-01-01 .. 2048-01-01 (both < 2050 so UTCTime is valid)
        byte[] notBefore = tlv(0x17, "200101000000Z".getBytes("UTF-8"));
        byte[] notAfter = tlv(0x17, "480101000000Z".getBytes("UTF-8"));
        byte[] validity = tlv(0x30, cat(notBefore, notAfter));

        // subjectPublicKeyInfo is already a full DER SubjectPublicKeyInfo
        byte[] spki = kp.getPublic().getEncoded();

        byte[] tbs = tlv(0x30, cat(
                version, serial, SHA256_RSA_ALGID, name, validity, name, spki));

        Signature sg = Signature.getInstance("SHA256withRSA");
        sg.initSign(kp.getPrivate());
        sg.update(tbs);
        byte[] sigValue = sg.sign();
        byte[] sigBitString = tlv(0x03, cat(new byte[]{0x00}, sigValue));

        byte[] certDer = tlv(0x30, cat(tbs, SHA256_RSA_ALGID, sigBitString));

        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(certDer));
    }

    /** DER TLV: tag + length + value. */
    private static byte[] tlv(int tag, byte[] val) {
        byte[] len = encodeLen(val.length);
        byte[] out = new byte[1 + len.length + val.length];
        out[0] = (byte) tag;
        System.arraycopy(len, 0, out, 1, len.length);
        System.arraycopy(val, 0, out, 1 + len.length, val.length);
        return out;
    }

    /** DER definite length (short or long form). */
    private static byte[] encodeLen(int n) {
        if (n < 0x80) {
            return new byte[]{(byte) n};
        }
        byte[] b = java.math.BigInteger.valueOf(n).toByteArray();
        int start = (b.length > 1 && b[0] == 0) ? 1 : 0;
        int cnt = b.length - start;
        byte[] out = new byte[1 + cnt];
        out[0] = (byte) (0x80 | cnt);
        System.arraycopy(b, start, out, 1, cnt);
        return out;
    }

    private static byte[] cat(byte[]... arrs) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        for (byte[] a : arrs) {
            bos.write(a, 0, a.length);
        }
        return bos.toByteArray();
    }
}
