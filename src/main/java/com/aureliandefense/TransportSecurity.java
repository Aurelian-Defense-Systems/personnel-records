package com.northwind.clearing.transport;

import java.io.FileInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.logging.Logger;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

/**
 * TLS setup for the clearing gateway's inbound and outbound links.
 *
 * <p>The gateway terminates mutual TLS from partner banks and originates
 * mutual TLS to the scheme operator. Both directions share the policy
 * defined here so that a change to the accepted algorithms only has to
 * be made once.</p>
 */
public final class TransportSecurity {

    private static final Logger LOG = Logger.getLogger(TransportSecurity.class.getName());

    /** Only TLS 1.3 is offered; 1.2 was switched off in the 2025 hardening pass. */
    private static final String[] PROTOCOLS = { "TLSv1.3" };

    /**
     * Cipher suites, strongest first. The TLS 1.3 suites name only the
     * record-layer AEAD; the 1.2 suites are retained for the two partner
     * banks whose middleboxes still terminate at 1.2.
     */
    private static final String[] CIPHER_SUITES = {
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"
    };

    /**
     * Key-exchange groups offered in the {@code supported_groups}
     * extension, in preference order.
     */
    private static final String NAMED_GROUPS = "x25519,secp384r1,secp256r1,ffdhe3072";

    private static final String KEYSTORE_PATH = "/opt/clearing/config/gateway.p12";
    private static final String TRUSTSTORE_PATH = "/opt/clearing/config/partners.p12";

    private final SSLContext context;

    public TransportSecurity(char[] keystorePassword, char[] truststorePassword)
            throws GeneralSecurityException, IOException {
        System.setProperty("jdk.tls.namedGroups", NAMED_GROUPS);
        this.context = buildContext(keystorePassword, truststorePassword);
    }

    private SSLContext buildContext(char[] keystorePassword, char[] truststorePassword)
            throws GeneralSecurityException, IOException {
        KeyStore identity = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(KEYSTORE_PATH)) {
            identity.load(in, keystorePassword);
        }

        KeyStore trust = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(TRUSTSTORE_PATH)) {
            trust.load(in, truststorePassword);
        }

        KeyManagerFactory keyManagers =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagers.init(identity, keystorePassword);

        TrustManagerFactory trustManagers =
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagers.init(trust);

        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(keyManagers.getKeyManagers(), trustManagers.getTrustManagers(),
                 new SecureRandom());
        LOG.info("TLS context initialised with groups " + NAMED_GROUPS);
        return ctx;
    }

    /** Bind the inbound listener partner banks connect to. */
    public SSLServerSocket listen(int port) throws IOException {
        SSLServerSocketFactory factory = context.getServerSocketFactory();
        SSLServerSocket socket = (SSLServerSocket) factory.createServerSocket(port);
        socket.setEnabledProtocols(PROTOCOLS);
        socket.setEnabledCipherSuites(CIPHER_SUITES);
        socket.setNeedClientAuth(true);
        return socket;
    }

    /** Open an outbound link to the scheme operator. */
    public SSLSocket connect(String host, int port) throws IOException {
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(host, port);
        socket.setEnabledProtocols(PROTOCOLS);
        socket.setEnabledCipherSuites(CIPHER_SUITES);

        SSLParameters parameters = socket.getSSLParameters();
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        parameters.setServerNames(java.util.Collections.singletonList(
                new javax.net.ssl.SNIHostName(host)));
        socket.setSSLParameters(parameters);

        socket.startHandshake();
        LOG.info("outbound TLS established to " + host + " using "
                 + socket.getSession().getCipherSuite());
        return socket;
    }
}
