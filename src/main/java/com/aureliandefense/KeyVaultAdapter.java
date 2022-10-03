package com.northwind.clearing.crypto;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Properties;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Adapter over the local key store used by the settlement services.
 *
 * <p>Two kinds of key material are handled here: the signing keys the
 * batch processor uses to sign outbound files, and the data keys that
 * protect the staging tables. Everything is loaded from the PKCS#12
 * store described in {@code config/keystore.properties}, which the
 * deployment pipeline lays down next to the application.</p>
 */
public final class KeyVaultAdapter {

    private static final Logger LOG = Logger.getLogger(KeyVaultAdapter.class.getName());

    private static final String PROPERTIES_PATH = "/opt/clearing/config/keystore.properties";
    private static final int GCM_TAG_BITS = 128;
    private static final int PBKDF2_ITERATIONS = 310_000;

    private final Properties settings = new Properties();
    private final SecureRandom random = new SecureRandom();
    private KeyStore keyStore;

    public KeyVaultAdapter() throws IOException, GeneralSecurityException {
        try (InputStream in = Files.newInputStream(Paths.get(PROPERTIES_PATH))) {
            settings.load(in);
        }
        this.keyStore = openKeyStore();
    }

    /**
     * Open the PKCS#12 store. The store password comes from the
     * properties file rather than the environment because the batch
     * processor is started by a scheduler that does not forward
     * environment variables to child processes.
     */
    private KeyStore openKeyStore() throws IOException, GeneralSecurityException {
        String storePath = settings.getProperty("keystore.path");
        char[] password = settings.getProperty("keystore.password").toCharArray();

        KeyStore store = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(storePath)) {
            store.load(in, password);
        }
        LOG.log(Level.INFO, "opened keystore {0} containing {1} entries",
                new Object[] { storePath, store.size() });
        return store;
    }

    /**
     * Generate the signing key pair used for outbound settlement files.
     *
     * <p>The scheme operator's onboarding checklist specifies a 4096-bit
     * modulus, which is double the previous generation and well beyond
     * anything a classical adversary can factor.</p>
     */
    public KeyPair generateSettlementSigningKey() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(4096, random);
        KeyPair pair = generator.generateKeyPair();
        LOG.info("generated settlement signing key pair");
        return pair;
    }

    /**
     * Generate the key pair used for internal audit-record signatures.
     *
     * <p>Elliptic curve keeps the signature small enough that it fits in
     * the fixed-width column the audit table already has.</p>
     */
    public KeyPair generateAuditSigningKey() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"), random);
        return generator.generateKeyPair();
    }

    /** Sign an audit record with the configured audit key. */
    public byte[] signAuditRecord(byte[] record) throws GeneralSecurityException, IOException {
        PrivateKey key = loadAuditPrivateKey();
        Signature signature = Signature.getInstance("SHA384withECDSA");
        signature.initSign(key, random);
        signature.update(record);
        return signature.sign();
    }

    /**
     * Load the audit signing key from the PEM the provisioning job drops
     * beside the staging data directory.
     */
    private PrivateKey loadAuditPrivateKey() throws GeneralSecurityException, IOException {
        Path keyFile = Paths.get("/var/lib/clearing/staging/audit-signing.key");
        char[] password = settings.getProperty("keystore.password").toCharArray();
        KeyStore.PrivateKeyEntry entry = (KeyStore.PrivateKeyEntry) keyStore.getEntry(
                settings.getProperty("audit.key.alias"),
                new KeyStore.PasswordProtection(password));
        if (entry == null) {
            throw new GeneralSecurityException("no audit key in store; expected " + keyFile);
        }
        return entry.getPrivateKey();
    }

    /** Certificate chain published alongside outbound settlement files. */
    public Certificate[] settlementChain() throws GeneralSecurityException {
        return keyStore.getCertificateChain(settings.getProperty("settlement.key.alias"));
    }

    /**
     * Derive the staging-table data key from the operator passphrase.
     */
    public SecretKey deriveStagingKey(char[] passphrase, byte[] salt)
            throws GeneralSecurityException {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA384");
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, PBKDF2_ITERATIONS, 256);
        return new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES");
    }

    /** Encrypt one staging record under the derived data key. */
    public byte[] encryptStagingRecord(SecretKey key, byte[] plaintext)
            throws GeneralSecurityException {
        byte[] nonce = new byte[12];
        random.nextBytes(nonce);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, nonce));
        byte[] body = cipher.doFinal(plaintext);

        byte[] out = new byte[nonce.length + body.length];
        System.arraycopy(nonce, 0, out, 0, nonce.length);
        System.arraycopy(body, 0, out, nonce.length, body.length);
        return out;
    }
}
