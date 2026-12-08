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
package org.apache.tomcat.websocket;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.websocket.ClientEndpointConfig;
import javax.websocket.ContainerProvider;
import javax.websocket.Session;
import javax.websocket.WebSocketContainer;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.AuthenticatorBase;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.servlets.DefaultServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.valves.ValveBase;
import org.apache.tomcat.util.buf.HexUtils;
import org.apache.tomcat.util.codec.binary.Base64;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;
import org.apache.tomcat.websocket.TesterMessageCountClient.TesterProgrammaticEndpoint;

/**
 * Tests that the WebSocket client does not keep the Authorization and Proxy-Authorization header values it generates
 * in the user properties of the client endpoint configuration once they are no longer required. Retained values
 * would otherwise be sent to a redirect target, to a different end point or to a proxy that did not ask for them.
 */
public class TestWsWebSocketContainerAuthLeak extends WebSocketBaseTest {

    private static final String USER = "Aladdin";
    private static final String PWD = "open sesame";
    private static final String ROLE = "role";

    private static final String PROXY_USER = "proxy";
    private static final String PROXY_PWD = "proxy-pass";
    private static final String PROXY_AUTHORIZATION =
            "Basic " + Base64.encodeBase64String((PROXY_USER + ":" + PROXY_PWD).getBytes(StandardCharsets.ISO_8859_1));

    private static final String CONTEXT_PROTECTED = "/protected";
    private static final String CONTEXT_TARGET = "/target";


    @Test
    public void testAuthorizationNotRetainedAfterUpgrade() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        Context ctxProtected = tomcat.addContext(CONTEXT_PROTECTED, null);
        ctxProtected.addApplicationListener(TesterEchoServer.Config.class.getName());
        Tomcat.addServlet(ctxProtected, "default", new DefaultServlet());
        ctxProtected.addServletMappingDecoded("/", "default");
        addBasicAuthentication(tomcat, ctxProtected);

        AuthorizationCaptureValve targetValve = addTargetContext(tomcat);

        tomcat.start();

        ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_USER_NAME, USER);
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PASSWORD, PWD);

        WebSocketContainer wsContainer = ContainerProvider.getWebSocketContainer();

        // Authenticated connection to the protected end point
        Session wsSession = connect(wsContainer, clientEndpointConfig, CONTEXT_PROTECTED + "/");
        Assert.assertTrue(wsSession.isOpen());
        wsSession.close();

        // The generated credentials must not be retained once the upgrade has succeeded
        Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.AUTHORIZATION_HEADER_NAME));

        // Re-using the configuration for a different end point must not send the credentials
        wsSession = connect(wsContainer, clientEndpointConfig, CONTEXT_TARGET + "/");
        Assert.assertTrue(wsSession.isOpen());
        wsSession.close();

        List<String> targetAuthorizationHeaders = targetValve.getAuthorizationHeaders();
        Assert.assertEquals(1, targetAuthorizationHeaders.size());
        Assert.assertNull(targetAuthorizationHeaders.get(0));

        // Re-using the configuration for the protected end point must still work (new authentication)
        wsSession = connect(wsContainer, clientEndpointConfig, CONTEXT_PROTECTED + "/");
        Assert.assertTrue(wsSession.isOpen());
        wsSession.close();
        Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.AUTHORIZATION_HEADER_NAME));
    }


    @Test
    public void testAuthorizationNotSentToRedirectTarget() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // Protected context that redirects authenticated requests to the target context
        Context ctxProtected = tomcat.addContext(CONTEXT_PROTECTED, null);
        RedirectServlet redirectServlet = new RedirectServlet(CONTEXT_TARGET + "/");
        Tomcat.addServlet(ctxProtected, "redirect", redirectServlet);
        ctxProtected.addServletMappingDecoded("/", "redirect");
        addBasicAuthentication(tomcat, ctxProtected);

        AuthorizationCaptureValve targetValve = addTargetContext(tomcat);

        tomcat.start();

        ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_USER_NAME, USER);
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PASSWORD, PWD);

        WebSocketContainer wsContainer = ContainerProvider.getWebSocketContainer();

        Session wsSession = connect(wsContainer, clientEndpointConfig, CONTEXT_PROTECTED + "/");
        Assert.assertTrue(wsSession.isOpen());
        wsSession.close();

        // The redirect was issued in response to an authenticated request
        List<String> redirectAuthorizationHeaders = redirectServlet.getAuthorizationHeaders();
        Assert.assertEquals(1, redirectAuthorizationHeaders.size());
        Assert.assertNotNull(redirectAuthorizationHeaders.get(0));

        // The credentials must not have been forwarded to the redirect target
        List<String> targetAuthorizationHeaders = targetValve.getAuthorizationHeaders();
        Assert.assertEquals(1, targetAuthorizationHeaders.size());
        Assert.assertNull(targetAuthorizationHeaders.get(0));
        Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.AUTHORIZATION_HEADER_NAME));
    }


    @Test
    public void testProxyAuthorizationNotRetainedAfterConnect() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        // No file system docBase required
        Context ctx = getProgrammaticRootContext();
        ctx.addApplicationListener(TesterEchoServer.Config.class.getName());
        Tomcat.addServlet(ctx, "default", new DefaultServlet());
        ctx.addServletMappingDecoded("/", "default");

        tomcat.start();

        final int tomcatPort = getPort();
        TesterAuthenticatingProxy proxy = new TesterAuthenticatingProxy();
        proxy.start();
        final InetSocketAddress proxyAddress = new InetSocketAddress(proxy.getHost(), proxy.getPort());

        final ProxySelector originalProxySelector = ProxySelector.getDefault();
        ProxySelector.setDefault(new ProxySelector() {

            @Override
            public List<Proxy> select(URI uri) {
                if (uri.getPort() == tomcatPort) {
                    return Collections.singletonList(new Proxy(Proxy.Type.HTTP, proxyAddress));
                }
                if (originalProxySelector == null) {
                    return Collections.singletonList(Proxy.NO_PROXY);
                }
                return originalProxySelector.select(uri);
            }

            @Override
            public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {
                // NO-OP
            }
        });

        try {
            ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();
            clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PROXY_USER_NAME, PROXY_USER);
            clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PROXY_PASSWORD, PROXY_PWD);

            WebSocketContainer wsContainer = ContainerProvider.getWebSocketContainer();

            Session wsSession = connect(wsContainer, clientEndpointConfig, "/");
            Assert.assertTrue(wsSession.isOpen());
            wsSession.close();

            // The proxy challenged the first CONNECT and accepted the second
            List<String> proxyAuthorizationHeaders = proxy.getProxyAuthorizationHeaders();
            Assert.assertEquals(2, proxyAuthorizationHeaders.size());
            Assert.assertNull(proxyAuthorizationHeaders.get(0));
            Assert.assertEquals(PROXY_AUTHORIZATION, proxyAuthorizationHeaders.get(1));

            // The generated proxy credentials must not be retained once the proxy CONNECT has succeeded
            Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.PROXY_AUTHORIZATION_HEADER_NAME));

            // Re-using the configuration must not send the previous proxy credentials pre-emptively
            wsSession = connect(wsContainer, clientEndpointConfig, "/");
            Assert.assertTrue(wsSession.isOpen());
            wsSession.close();

            Assert.assertEquals(4, proxyAuthorizationHeaders.size());
            Assert.assertNull(proxyAuthorizationHeaders.get(2));
            Assert.assertEquals(PROXY_AUTHORIZATION, proxyAuthorizationHeaders.get(3));
            Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.PROXY_AUTHORIZATION_HEADER_NAME));
        } finally {
            ProxySelector.setDefault(originalProxySelector);
            proxy.stop();
        }
    }


    @Test
    public void testDigestAuthorizationUsesRequestMethod() throws Exception {
        String realm = "proxy-realm";
        String nonce = "dcd98b7102dd2f0e8b11d0f600bfb0c093";
        String authenticateHeader = "Digest realm=\"" + realm + "\", nonce=\"" + nonce + "\", qop=\"auth\"";

        // Proxy authentication uses CONNECT and the authority of the server end point
        DigestAuthenticator authenticator = new DigestAuthenticator();
        String authorization = authenticator.getAuthorization("CONNECT", "localhost:8080", authenticateHeader,
                PROXY_USER, PROXY_PWD, null);
        doTestDigestResponse(authenticator, "CONNECT", "localhost:8080", PROXY_USER, PROXY_PWD, realm, nonce,
                authorization);
        // No opaque in the challenge so none in the response
        Assert.assertFalse(authorization, authorization.contains("opaque"));

        // The variant without a method uses GET
        authenticator = new DigestAuthenticator();
        authorization = authenticator.getAuthorization("/path", authenticateHeader, USER, PWD, null);
        doTestDigestResponse(authenticator, "GET", "/path", USER, PWD, realm, nonce, authorization);
    }


    private void doTestDigestResponse(Authenticator authenticator, String method, String uri, String userName,
            String password, String realm, String nonce, String authorization) throws Exception {
        Map<String, String> parameters = authenticator.parseAuthenticateHeader(authorization);

        String ha1 = md5(userName + ":" + realm + ":" + password);
        String ha2 = md5(method + ":" + uri);
        String expected = md5(ha1 + ":" + nonce + ":" + parameters.get("nc") + ":" + parameters.get("cnonce") + ":" +
                parameters.get("qop") + ":" + ha2);

        Assert.assertEquals(uri, parameters.get("uri"));
        Assert.assertEquals(expected, parameters.get("response"));
    }


    private static String md5(String value) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return HexUtils.toHexString(md.digest(value.getBytes(StandardCharsets.ISO_8859_1)));
    }


    private Session connect(WebSocketContainer wsContainer, ClientEndpointConfig clientEndpointConfig, String path)
            throws Exception {
        return wsContainer.connectToServer(TesterProgrammaticEndpoint.class, clientEndpointConfig,
                new URI("ws://localhost:" + getPort() + path));
    }


    private static ClientEndpointConfig createClientEndpointConfig() {
        ClientEndpointConfig clientEndpointConfig = ClientEndpointConfig.Builder.create().build();
        // Increase default timeout from 5s to 10s to try and reduce errors on
        // CI systems.
        clientEndpointConfig.getUserProperties().put(Constants.IO_TIMEOUT_MS_PROPERTY, "10000");
        return clientEndpointConfig;
    }


    private static void addBasicAuthentication(Tomcat tomcat, Context ctx) {
        SecurityCollection collection = new SecurityCollection();
        collection.addPatternDecoded("/*");

        tomcat.addUser(USER, PWD);
        tomcat.addRole(USER, ROLE);

        SecurityConstraint sc = new SecurityConstraint();
        sc.addAuthRole(ROLE);
        sc.addCollection(collection);
        ctx.addConstraint(sc);

        LoginConfig lc = new LoginConfig();
        lc.setAuthMethod("BASIC");
        ctx.setLoginConfig(lc);

        AuthenticatorBase basicAuthenticator = new org.apache.catalina.authenticator.BasicAuthenticator();
        ctx.getPipeline().addValve(basicAuthenticator);
    }


    private static AuthorizationCaptureValve addTargetContext(Tomcat tomcat) {
        // Unprotected context that records any Authorization header it receives
        Context ctxTarget = tomcat.addContext(CONTEXT_TARGET, null);
        ctxTarget.addApplicationListener(TesterEchoServer.Config.class.getName());
        Tomcat.addServlet(ctxTarget, "default", new DefaultServlet());
        ctxTarget.addServletMappingDecoded("/", "default");

        AuthorizationCaptureValve valve = new AuthorizationCaptureValve();
        ctxTarget.getPipeline().addValve(valve);
        return valve;
    }


    private static class AuthorizationCaptureValve extends ValveBase {

        private final List<String> authorizationHeaders = Collections.synchronizedList(new ArrayList<String>());

        AuthorizationCaptureValve() {
            super(true);
        }

        @Override
        public void invoke(Request request, Response response) throws IOException, ServletException {
            authorizationHeaders.add(request.getHeader(Constants.AUTHORIZATION_HEADER_NAME));
            getNext().invoke(request, response);
        }

        List<String> getAuthorizationHeaders() {
            return authorizationHeaders;
        }
    }


    private static class RedirectServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final String location;
        private final List<String> authorizationHeaders = Collections.synchronizedList(new ArrayList<String>());

        RedirectServlet(String location) {
            this.location = location;
        }

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            authorizationHeaders.add(req.getHeader(Constants.AUTHORIZATION_HEADER_NAME));
            resp.sendRedirect(location);
        }

        List<String> getAuthorizationHeaders() {
            return authorizationHeaders;
        }
    }


    /*
     * Minimal HTTP proxy that only supports CONNECT. It requires BASIC authentication, records the
     * Proxy-Authorization header (or null) of every CONNECT request and tunnels accepted connections.
     */
    private static class TesterAuthenticatingProxy implements Runnable {

        private final ServerSocket serverSocket;
        private final List<String> proxyAuthorizationHeaders = Collections.synchronizedList(new ArrayList<String>());
        private final List<Socket> sockets = Collections.synchronizedList(new ArrayList<Socket>());
        private volatile boolean running = true;

        TesterAuthenticatingProxy() throws IOException {
            serverSocket = new ServerSocket(0, 10, InetAddress.getByName("localhost"));
        }

        String getHost() {
            return serverSocket.getInetAddress().getHostAddress();
        }

        int getPort() {
            return serverSocket.getLocalPort();
        }

        List<String> getProxyAuthorizationHeaders() {
            return proxyAuthorizationHeaders;
        }

        void start() {
            Thread t = new Thread(this, "TesterAuthenticatingProxy");
            t.setDaemon(true);
            t.start();
        }

        void stop() {
            running = false;
            try {
                serverSocket.close();
            } catch (IOException ioe) {
                // Ignore
            }
            synchronized (sockets) {
                for (Socket socket : sockets) {
                    try {
                        socket.close();
                    } catch (IOException ioe) {
                        // Ignore
                    }
                }
            }
        }

        @Override
        public void run() {
            while (running) {
                try {
                    Socket client = serverSocket.accept();
                    sockets.add(client);
                    handleConnect(client);
                } catch (IOException ioe) {
                    // Proxy stopped or connection failed
                }
            }
        }

        private void handleConnect(Socket client) throws IOException {
            String headers = readHeaders(client.getInputStream());
            if (!headers.endsWith("\r\n\r\n")) {
                client.close();
                return;
            }

            String[] lines = headers.split("\r\n");
            String target = lines[0].split(" ")[1];
            String proxyAuthorization = null;
            for (int i = 1; i < lines.length; i++) {
                int colon = lines[i].indexOf(':');
                if (colon > 0 && Constants.PROXY_AUTHORIZATION_HEADER_NAME
                        .equalsIgnoreCase(lines[i].substring(0, colon).trim())) {
                    proxyAuthorization = lines[i].substring(colon + 1).trim();
                }
            }
            proxyAuthorizationHeaders.add(proxyAuthorization);

            OutputStream os = client.getOutputStream();
            if (!PROXY_AUTHORIZATION.equals(proxyAuthorization)) {
                os.write(("HTTP/1.1 407 Proxy Authentication Required\r\n" +
                        "Proxy-Authenticate: Basic realm=\"proxy\"\r\n" + "Content-Length: 0\r\n" +
                        "Connection: close\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1));
                os.flush();
                client.close();
                return;
            }

            int colon = target.lastIndexOf(':');
            Socket server = new Socket(target.substring(0, colon), Integer.parseInt(target.substring(colon + 1)));
            sockets.add(server);

            os.write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
            os.flush();

            pump(client, server);
            pump(server, client);
        }

        private static String readHeaders(InputStream is) throws IOException {
            StringBuilder sb = new StringBuilder();
            int b;
            while ((b = is.read()) != -1) {
                sb.append((char) b);
                if (sb.length() >= 4 && sb.lastIndexOf("\r\n\r\n") == sb.length() - 4) {
                    break;
                }
            }
            return sb.toString();
        }

        private static void pump(final Socket from, final Socket to) {
            Thread t = new Thread("TesterAuthenticatingProxy-pump") {
                @Override
                public void run() {
                    byte[] buf = new byte[8192];
                    try {
                        InputStream in = from.getInputStream();
                        OutputStream out = to.getOutputStream();
                        int read;
                        while ((read = in.read(buf)) != -1) {
                            out.write(buf, 0, read);
                            out.flush();
                        }
                        to.shutdownOutput();
                    } catch (IOException ioe) {
                        // Ignore - connection closed
                    }
                }
            };
            t.setDaemon(true);
            t.start();
        }
    }
}
