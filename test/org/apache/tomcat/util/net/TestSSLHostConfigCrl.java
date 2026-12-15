/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.TesterServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.StoreType;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;
import org.apache.tomcat.util.net.openssl.OpenSSLConf;
import org.apache.tomcat.util.net.openssl.OpenSSLConfCmd;
import org.apache.tomcat.util.net.openssl.OpenSSLStatus;

/*
 * Tests that the certificate revocation list(s) configured for the OpenSSL
 * based TLS implementations are always applied, regardless of whether the
 * server certificate is provided as PEM files or via a keystore, and that an
 * error loading the configured CRL(s) prevents the connector from starting
 * rather than silently disabling revocation checks.
 */
@RunWith(Parameterized.class)
public class TestSSLHostConfigCrl extends TomcatBaseTest {

    private static final String OPENSSL_FFM_IMPLEMENTATION =
            "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation";

    @Parameterized.Parameters(name = "{0}-{3}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();

        for (StoreType storeType : new StoreType[] { StoreType.KEYSTORE, StoreType.PEM } ) {
            parameterSets.add(new Object[] {
                    "OpenSSL", Boolean.TRUE, "org.apache.tomcat.util.net.openssl.OpenSSLImplementation", storeType});
            parameterSets.add(new Object[] {
                    "OpenSSL-FFM", Boolean.TRUE, OPENSSL_FFM_IMPLEMENTATION, storeType});
        }

        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public boolean useOpenSSL;

    @Parameter(2)
    public String sslImplementationName;

    @Parameter(3)
    public StoreType storeType;


    /*
     * A CRL file that cannot be loaded must not result in a connector that
     * accepts client certificates without any revocation checks.
     */
    @Test
    public void testCrlFileLoadFailure() throws Exception {
        // The file exists but does not contain a (PEM encoded) CRL
        File crlFile = new File(getTemporaryDirectory(), "invalid.crl");
        Files.write(crlFile.toPath(), "This is not a CRL".getBytes(StandardCharsets.US_ASCII));
        getSSLHostConfig().setCertificateRevocationListFile(crlFile.getAbsolutePath());

        Tomcat tomcat = getTomcatInstance();
        try {
            tomcat.start();
            Assert.fail("Connector started although the configured CRL could not be loaded");
        } catch (LifecycleException expected) {
            // Expected - the CRL could not be loaded
        }

        // The CRL could not be loaded so the connector must not have started
        Assert.assertEquals(LifecycleState.FAILED, tomcat.getConnector().getState());
    }


    /*
     * Without a CRL the client certificate (issued by the trusted CA) is
     * accepted. This validates the configuration used by the test below.
     */
    @Test
    public void testClientCertWithoutCrl() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        tomcat.start();

        assumeNotBoringSSL();

        Assert.assertEquals(LifecycleState.STARTED, tomcat.getConnector().getState());
        ByteChunk res = getUrl("https://localhost:" + getPort() + "/");
        Assert.assertEquals("OK", res.toString());
    }


    /*
     * Once a CRL location is configured, revocation checking must be applied
     * to client certificates whichever way the server certificate is
     * configured. The configured location does not hold a CRL for the CA that
     * issued the client certificate so its revocation status cannot be
     * determined and the client certificate must be rejected.
     */
    @Test
    public void testClientCertCrlUnavailable() throws Exception {
        File crlDir = new File(getTemporaryDirectory(), "crl-empty");
        Assert.assertTrue(crlDir.isDirectory() || crlDir.mkdirs());
        getSSLHostConfig().setCertificateRevocationListPath(crlDir.getAbsolutePath());

        Tomcat tomcat = getTomcatInstance();
        tomcat.start();

        assumeNotBoringSSL();

        Assert.assertEquals(LifecycleState.STARTED, tomcat.getConnector().getState());
        try {
            ByteChunk res = getUrl("https://localhost:" + getPort() + "/");
            Assert.fail("Client certificate accepted without a revocation check, response [" + res + "]");
        } catch (IOException expected) {
            // Expected - the TLS handshake fails
        }
    }


    private void assumeNotBoringSSL() {
        Assume.assumeFalse("BoringSSL does not support OpenSSLConf",
                TesterSupport.isOpenSSLVariant(sslImplementationName, OpenSSLStatus.Name.BORINGSSL));
    }


    @Override
    public void setUp() throws Exception {
        super.setUp();

        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();

        connector.setPort(0);
        connector.setScheme("https");
        connector.setSecure(true);
        Assert.assertTrue(connector.setProperty("SSLEnabled", "true"));
        SSLHostConfig sslHostConfig = new SSLHostConfig();
        sslHostConfig.setProtocols(Constants.SSL_PROTO_TLSv1_2);
        // Client certificates are verified by OpenSSL using the trusted CA
        sslHostConfig.setCertificateVerification("required");
        sslHostConfig.setCaCertificateFile(getPath(TesterSupport.CA_CERT_PEM));
        if (OPENSSL_FFM_IMPLEMENTATION.equals(sslImplementationName)) {
            // The test client certificate does not provide an OCSP responder
            OpenSSLConf openSslConf = new OpenSSLConf();
            OpenSSLConfCmd noOcspCheck = new OpenSSLConfCmd();
            noOcspCheck.setName("NO_OCSP_CHECK");
            noOcspCheck.setValue("true");
            openSslConf.addCmd(noOcspCheck);
            sslHostConfig.setOpenSslConf(openSslConf);
        }
        connector.addSslHostConfig(sslHostConfig);

        SSLHostConfigCertificate sslHostConfigCertificate = new SSLHostConfigCertificate(sslHostConfig, Type.RSA);
        switch (storeType) {
        case KEYSTORE: {
            sslHostConfigCertificate.setCertificateKeystoreFile(getPath(TesterSupport.LOCALHOST_RSA_JKS));
            break;
        }
        case PEM: {
            sslHostConfigCertificate.setCertificateFile(getPath(TesterSupport.LOCALHOST_RSA_CERT_PEM));
            sslHostConfigCertificate.setCertificateKeyFile(getPath(TesterSupport.LOCALHOST_RSA_KEY_PEM));
            break;
        }
        }
        sslHostConfig.addCertificate(sslHostConfigCertificate);

        TesterSupport.configureSSLImplementation(tomcat, sslImplementationName, useOpenSSL);

        // Client presents the user1 certificate issued by the trusted CA
        TesterSupport.configureClientSsl();

        // Simple webapp
        Context ctxt = getProgrammaticRootContext();
        Tomcat.addServlet(ctxt, "TesterServlet", new TesterServlet());
        ctxt.addServletMappingDecoded("/*", "TesterServlet");
    }


    private SSLHostConfig getSSLHostConfig() {
        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();
        return connector.findSslHostConfigs()[0];
    }


    private static String getPath(String relativePath) {
        File f = new File(relativePath);
        return f.getAbsolutePath();
    }
}
