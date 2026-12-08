/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.realm;

import java.lang.reflect.Field;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Principal;
import java.util.Hashtable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import javax.naming.AuthenticationException;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attributes;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.core.IsInstanceOf.instanceOf;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.naming.NameParserImpl;
import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.util.buf.HexUtils;
import org.easymock.EasyMock;

public class TestJNDIRealm {

    private static final String ALGORITHM = "MD5";

    private static final String USER = "test-user";
    private static final String PASSWORD = "test-password";
    private static final String REALM = "test-realm";

    private static final String NONCE = "test-nonce";
    // Not digested but doesn't matter for the purposes of the test
    private static final String DIGEST_A2 = "method:request-uri";
    public static final String USER_PASSWORD_ATTR = "test-pwd";

    private static final String USER_PATTERN = "cn={0},ou=people";
    private static final String USER_DN = "cn=" + USER + ",ou=people";
    private static final String AUTHENTICATION_GSSAPI = "GSSAPI";
    private static final String AUTHENTICATION_DIGEST_MD5 = "DIGEST-MD5";
    private static final String AUTHENTICATION_SIMPLE = "simple";

    private static MessageDigest md5Helper;

    @BeforeClass
    public static void setupClass() throws Exception {
        md5Helper = MessageDigest.getInstance(ALGORITHM);
    }

    @Test
    public void testAuthenticateWithoutUserPassword() throws Exception {
        // GIVEN
        JNDIRealm realm = buildRealm(PASSWORD);

        // WHEN
        String expectedResponse =
                HexUtils.toHexString(md5Helper.digest((digestA1() + ":" + NONCE + ":" + DIGEST_A2).getBytes()));
        Principal principal =
                realm.authenticate(USER, expectedResponse, NONCE, null, null, null, REALM, DIGEST_A2, ALGORITHM);

        // THEN
        Assert.assertNull(principal);
    }

    @Test
    public void testAuthenticateWithUserPassword() throws Exception {
        // GIVEN
        JNDIRealm realm = buildRealm(PASSWORD);
        realm.setUserPassword(USER_PASSWORD_ATTR);

        // WHEN
        String expectedResponse =
                HexUtils.toHexString(md5Helper.digest((digestA1() + ":" + NONCE + ":" + DIGEST_A2).getBytes()));
        Principal principal =
                realm.authenticate(USER, expectedResponse, NONCE, null, null, null, REALM, DIGEST_A2, ALGORITHM);

        // THEN
        assertThat(principal, instanceOf(GenericPrincipal.class));
        Assert.assertEquals(PASSWORD, ((GenericPrincipal)principal).getPassword());
    }

    @Test
    public void testAuthenticateWithUserPasswordAndCredentialHandler() throws Exception {
        // GIVEN
        JNDIRealm realm = buildRealm(digestA1());
        realm.setCredentialHandler(buildCredentialHandler());
        realm.setUserPassword(USER_PASSWORD_ATTR);

        // WHEN
        String expectedResponse =
                HexUtils.toHexString(md5Helper.digest((digestA1() + ":" + NONCE + ":" + DIGEST_A2).getBytes()));
        Principal principal =
                realm.authenticate(USER, expectedResponse, NONCE, null, null, null, REALM, DIGEST_A2, ALGORITHM);

        // THEN
        assertThat(principal, instanceOf(GenericPrincipal.class));
        Assert.assertEquals(digestA1(), ((GenericPrincipal)principal).getPassword());
    }

    @Test
    public void testErrorRealm() throws Exception {
        Context context = new TesterContext();
        final JNDIRealm realm = new JNDIRealm();
        realm.setContainer(context);
        realm.setUserSearch("");
        // Connect to something that will fail
        realm.setConnectionURL("ldap://127.0.0.1:12345");
        realm.start();

        final CountDownLatch latch = new CountDownLatch(3);
        Runnable testThread = new Runnable() {
            @Override
            public void run() {
                realm.authenticate("foo", "bar");
                latch.countDown();
            }
        };
        (new Thread(testThread)).start();
        (new Thread(testThread)).start();
        (new Thread(testThread)).start();

        Assert.assertTrue(latch.await(30, TimeUnit.SECONDS));
    }


    /*
     * HttpServletRequest.login(String, String) with authentication="GSSAPI"
     * must validate the provided password with a bind as the user rather than
     * with a GSSAPI SASL bind that ignores it.
     */
    @Test
    public void testAuthenticateGssapiBindAsUserInvalidPassword() throws Exception {
        // GIVEN
        TesterGssapiDirContext dirContext = new TesterGssapiDirContext();
        JNDIRealm realm = buildGssapiRealm(dirContext);

        // WHEN
        Principal principal = realm.authenticate(USER, "wrong-password");

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertFalse(AUTHENTICATION_GSSAPI.equals(dirContext.getBindAuthentication()));
        Assert.assertNull(principal);
        assertGssapiEnvironmentRestored(dirContext);
    }


    @Test
    public void testAuthenticateGssapiBindAsUserValidPassword() throws Exception {
        // GIVEN
        TesterGssapiDirContext dirContext = new TesterGssapiDirContext();
        JNDIRealm realm = buildGssapiRealm(dirContext);

        // WHEN
        Principal principal = realm.authenticate(USER, PASSWORD);

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertFalse(AUTHENTICATION_GSSAPI.equals(dirContext.getBindAuthentication()));
        assertThat(principal, instanceOf(GenericPrincipal.class));
        Assert.assertEquals(USER, principal.getName());
        assertGssapiEnvironmentRestored(dirContext);
    }


    @Test
    public void testBindAsUserGssapiInvalidPassword() throws Exception {
        // GIVEN
        TesterGssapiDirContext dirContext = new TesterGssapiDirContext();
        JNDIRealm realm = buildGssapiRealm(dirContext);
        JNDIRealm.User user = new JNDIRealm.User(USER, USER_DN, null, null, null);

        // WHEN
        boolean validated = realm.bindAsUser(dirContext, user, "wrong-password");

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertFalse(validated);
        assertGssapiEnvironmentRestored(dirContext);
    }


    /*
     * The user provided password must always be validated with a simple bind,
     * whatever SASL mechanism (here DIGEST-MD5) is configured for the realm's
     * own connection.
     */
    @Test
    public void testBindAsUserSaslMechanismInvalidPassword() throws Exception {
        // GIVEN
        TesterGssapiDirContext dirContext = new TesterGssapiDirContext(AUTHENTICATION_DIGEST_MD5);
        JNDIRealm realm = buildGssapiRealm(dirContext, AUTHENTICATION_DIGEST_MD5);
        JNDIRealm.User user = new JNDIRealm.User(USER, USER_DN, null, null, null);

        // WHEN
        boolean validated = realm.bindAsUser(dirContext, user, "wrong-password");

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertFalse(validated);
        assertEnvironmentRestored(dirContext, AUTHENTICATION_DIGEST_MD5);
    }


    @Test
    public void testBindAsUserSaslMechanismValidPassword() throws Exception {
        // GIVEN
        TesterGssapiDirContext dirContext = new TesterGssapiDirContext(AUTHENTICATION_DIGEST_MD5);
        JNDIRealm realm = buildGssapiRealm(dirContext, AUTHENTICATION_DIGEST_MD5);
        JNDIRealm.User user = new JNDIRealm.User(USER, USER_DN, null, null, null);

        // WHEN
        boolean validated = realm.bindAsUser(dirContext, user, PASSWORD);

        // THEN
        Assert.assertTrue(dirContext.isBound());
        Assert.assertEquals(AUTHENTICATION_SIMPLE, dirContext.getBindAuthentication());
        Assert.assertTrue(validated);
        assertEnvironmentRestored(dirContext, AUTHENTICATION_DIGEST_MD5);
    }


    private JNDIRealm buildGssapiRealm(DirContext dirContext) throws LifecycleException {
        return buildGssapiRealm(dirContext, AUTHENTICATION_GSSAPI);
    }


    private JNDIRealm buildGssapiRealm(DirContext dirContext, String authentication) throws LifecycleException {
        Context context = new TesterContext();
        JNDIRealm realm = new JNDIRealm();
        realm.setContainer(context);
        realm.setAuthentication(authentication);
        realm.setUserPattern(USER_PATTERN);

        // Usually everything is created in create() but that's not the case here
        realm.singleConnection.context = dirContext;

        realm.start();

        return realm;
    }


    private void assertGssapiEnvironmentRestored(TesterGssapiDirContext dirContext) throws NamingException {
        assertEnvironmentRestored(dirContext, AUTHENTICATION_GSSAPI);
    }


    private void assertEnvironmentRestored(TesterGssapiDirContext dirContext, String authentication)
            throws NamingException {
        Hashtable<?,?> environment = dirContext.getEnvironment();
        Assert.assertEquals(authentication, environment.get(javax.naming.Context.SECURITY_AUTHENTICATION));
        Assert.assertFalse(environment.containsKey(javax.naming.Context.SECURITY_PRINCIPAL));
        Assert.assertFalse(environment.containsKey(javax.naming.Context.SECURITY_CREDENTIALS));
    }


    private JNDIRealm buildRealm(String password) throws NamingException,
            NoSuchFieldException, IllegalAccessException, LifecycleException {
        Context context = new TesterContext();
        JNDIRealm realm = new JNDIRealm();
        realm.setContainer(context);
        realm.setUserSearch("");

        // Usually everything is created in create() but that's not the case here
        Field field = JNDIRealm.class.getDeclaredField("singleConnection");
        field.setAccessible(true);
        Field field2 = JNDIRealm.JNDIConnection.class.getDeclaredField("context");
        field2.setAccessible(true);
        field2.set(field.get(realm), mockDirContext(mockSearchResults(password)));

        realm.start();

        return realm;
    }

    private MessageDigestCredentialHandler buildCredentialHandler()
            throws NoSuchAlgorithmException {
        MessageDigestCredentialHandler credentialHandler = new MessageDigestCredentialHandler();
        credentialHandler.setAlgorithm(ALGORITHM);
        return credentialHandler;
    }

    private NamingEnumeration<SearchResult> mockSearchResults(String password)
            throws NamingException {
        NamingEnumeration<SearchResult> searchResults =
                EasyMock.createNiceMock(NamingEnumeration.class);
        EasyMock.expect(Boolean.valueOf(searchResults.hasMore()))
                .andReturn(Boolean.TRUE)
                .andReturn(Boolean.FALSE)
                .andReturn(Boolean.TRUE)
                .andReturn(Boolean.FALSE);
        EasyMock.expect(searchResults.next())
                .andReturn(new SearchResult("ANY RESULT", "",
                        new BasicAttributes(USER_PASSWORD_ATTR, password)))
                .times(2);
        EasyMock.replay(searchResults);
        return searchResults;
    }

    private DirContext mockDirContext(NamingEnumeration<SearchResult> namingEnumeration)
            throws NamingException {
        DirContext dirContext = EasyMock.createNiceMock(InitialDirContext.class);
        EasyMock.expect(dirContext.search(EasyMock.anyString(), EasyMock.anyString(),
                        EasyMock.anyObject(SearchControls.class)))
                .andReturn(namingEnumeration)
                .times(2);
        EasyMock.expect(dirContext.getNameParser(""))
                .andReturn(new NameParserImpl()).times(2);
        EasyMock.expect(dirContext.getNameInNamespace())
                .andReturn("ANY NAME")
                .times(2);
        EasyMock.replay(dirContext);
        return dirContext;
    }

    private String digestA1() {
        String a1 = USER + ":" + REALM + ":" + PASSWORD;
        return HexUtils.toHexString(md5Helper.digest(a1.getBytes()));
    }


    /*
     * Simulates the bind performed by the JNDI LDAP provider. A GSSAPI SASL
     * bind uses the Kerberos credentials of the server and ignores the
     * configured principal and credentials, so it always succeeds. Any other
     * bind validates the configured principal and credentials.
     */
    private static class TesterGssapiDirContext extends InitialDirContext {

        private final Hashtable<String,Object> environment = new Hashtable<>();
        private volatile boolean bound = false;
        private volatile Object bindAuthentication = null;

        TesterGssapiDirContext() throws NamingException {
            this(AUTHENTICATION_GSSAPI);
        }

        TesterGssapiDirContext(String authentication) throws NamingException {
            super(true);
            // As configured by JNDIRealm.getDirectoryContextEnvironment()
            environment.put(javax.naming.Context.SECURITY_AUTHENTICATION, authentication);
        }

        public boolean isBound() {
            return bound;
        }

        public Object getBindAuthentication() {
            return bindAuthentication;
        }

        @Override
        public Hashtable<?,?> getEnvironment() {
            return new Hashtable<>(environment);
        }

        @Override
        public Object addToEnvironment(String propName, Object propVal) {
            return environment.put(propName, propVal);
        }

        @Override
        public Object removeFromEnvironment(String propName) {
            return environment.remove(propName);
        }

        @Override
        public Attributes getAttributes(String name, String[] attrIds) throws NamingException {
            bound = true;
            bindAuthentication = environment.get(javax.naming.Context.SECURITY_AUTHENTICATION);
            if (!AUTHENTICATION_GSSAPI.equals(bindAuthentication) &&
                    !AUTHENTICATION_DIGEST_MD5.equals(bindAuthentication)) {
                if (!USER_DN.equals(environment.get(javax.naming.Context.SECURITY_PRINCIPAL)) ||
                        !PASSWORD.equals(environment.get(javax.naming.Context.SECURITY_CREDENTIALS))) {
                    throw new AuthenticationException("[LDAP: error code 49 - Invalid Credentials]");
                }
            }
            return new BasicAttributes(true);
        }

        @Override
        public void close() {
            // NO-OP
        }
    }
}
