package com.northwind.clearing.crypto;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.util.logging.Logger;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator;
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator;
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;

/**
 * Bouncy Castle signing and agreement helpers.
 *
 * <p>Used by the receipt service, which has to interoperate with three
 * external parties that each picked a different scheme. Rather than
 * scatter provider setup across the code base, every Bouncy Castle
 * primitive the service needs is exposed here.</p>
 */
public final class BouncyCastleSigner {

    private static final Logger LOG = Logger.getLogger(BouncyCastleSigner.class.getName());

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private final SecureRandom random = new SecureRandom();

    /**
     * Generate the key pair used to sign customer receipts.
     *
     * <p>Ed25519: deterministic, small, and supported by every client SDK
     * the receipt service ships.</p>
     */
    public AsymmetricCipherKeyPair generateReceiptKey() {
        Ed25519KeyPairGenerator generator = new Ed25519KeyPairGenerator();
        generator.init(new Ed25519KeyGenerationParameters(random));
        return generator.generateKeyPair();
    }

    /** Sign one receipt payload. */
    public byte[] signReceipt(Ed25519PrivateKeyParameters privateKey, byte[] payload) {
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, privateKey);
        signer.update(payload, 0, payload.length);
        return signer.generateSignature();
    }

    /** Verify a receipt signature produced by {@link #signReceipt}. */
    public boolean verifyReceipt(Ed25519PublicKeyParameters publicKey, byte[] payload,
                                 byte[] signature) {
        Ed25519Signer verifier = new Ed25519Signer();
        verifier.init(false, publicKey);
        verifier.update(payload, 0, payload.length);
        return verifier.verifySignature(signature);
    }

    /**
     * Agree a transport key with the receipt archive service.
     *
     * <p>The archive exposes a static X25519 public key; the caller
     * generates an ephemeral pair per batch.</p>
     */
    public byte[] agreeArchiveKey(X25519PublicKeyParameters archivePublicKey) {
        X25519KeyPairGenerator generator = new X25519KeyPairGenerator();
        generator.init(new X25519KeyGenerationParameters(random));
        AsymmetricCipherKeyPair ephemeral = generator.generateKeyPair();

        X25519Agreement agreement = new X25519Agreement();
        agreement.init((X25519PrivateKeyParameters) ephemeral.getPrivate());

        byte[] shared = new byte[agreement.getAgreementSize()];
        agreement.calculateAgreement(archivePublicKey, shared, 0);
        return shared;
    }

    /**
     * Key pair for the settlement-anchoring feed, which publishes hashes
     * to a public ledger and therefore has to use the ledger's curve.
     */
    public KeyPair generateAnchoringKey() throws java.security.GeneralSecurityException {
        ECNamedCurveParameterSpec spec = ECNamedCurveTable.getParameterSpec("secp256k1");
        KeyPairGenerator generator =
                KeyPairGenerator.getInstance("ECDSA", BouncyCastleProvider.PROVIDER_NAME);
        generator.initialize(new ECGenParameterSpec(spec.getName()), random);
        LOG.info("generated anchoring key on " + spec.getName());
        return generator.generateKeyPair();
    }

    /**
     * Key pair for the 2027 receipt format.
     *
     * <p>ML-DSA-65 (FIPS 204). This is the migration target for
     * {@link #generateReceiptKey()} and needs no further work.</p>
     */
    public KeyPair generatePqcReceiptKey() throws java.security.GeneralSecurityException {
        KeyPairGenerator generator =
                KeyPairGenerator.getInstance("ML-DSA-65", BouncyCastleProvider.PROVIDER_NAME);
        generator.initialize(null, random);
        return generator.generateKeyPair();
    }
}
