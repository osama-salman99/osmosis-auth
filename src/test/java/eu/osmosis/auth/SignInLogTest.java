package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/**
 * Every sign-in that is given a cookie leaves one line in the journal, so a later check can tell roughly
 * where each came from: a hint of the account and the network only, never the whole name, the whole
 * address, the password or the cookie.
 */
@SpringBootTest(properties = {
        "osmosis.auth.failed-login-delay=0ms",
        "osmosis.auth.client-ip-header=X-Test-Visitor"})
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
class SignInLogTest {

    static final String PW = "lights please";

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    UserStore store;
    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    @BeforeEach
    void accounts() {
        Accounts.removeAll(store);
        Accounts.add(store, passwords, "guestie", PW, "guest");
        Accounts.add(store, passwords, "waiter", PW, null);
    }

    private MvcResult signIn(String ip, String name, String password) throws Exception {
        return mvc.perform(post("/login").header("X-Test-Visitor", ip)
                .param("username", name).param("password", password)).andReturn();
    }

    @Test
    void theOwnersSignInIsNotedWithItsNetworkOnly(CapturedOutput out) throws Exception {
        String cookie = Accounts.ssoSet(signIn("198.51.100.77", TestLogin.USERNAME, TestLogin.PASSWORD));
        assertNotNull(cookie, "signed in");

        String log = out.getAll();
        assertTrue(log.contains("Signed in: account=te* network=198.51.x"), "one line: who, roughly, and from which network");
        assertFalse(log.contains("198.51.100.77"), "never the whole address");
        assertFalse(log.contains("account=" + TestLogin.USERNAME), "never the whole name");
        assertFalse(log.contains(TestLogin.PASSWORD), "never the password");
        assertFalse(log.contains(cookie), "never the cookie");
    }

    @Test
    void someoneElsesSignInIsNotedTheSameWay(CapturedOutput out) throws Exception {
        String cookie = Accounts.ssoSet(signIn("2001:db8:1234:5678::9", "guestie", PW));
        assertNotNull(cookie, "signed in");

        String log = out.getAll();
        assertTrue(log.contains("Signed in: account=gu* network=2001:db8:x"), "one line: who, roughly, and from which network");
        assertFalse(log.contains("1234:5678"), "never the whole address");
        assertFalse(log.contains("guestie"), "never the whole name");
        assertFalse(log.contains(PW), "never the password");
        assertFalse(log.contains(cookie), "never the cookie");
    }

    @Test
    void aWrongPasswordNamesTheAccountOnlyRoughly(CapturedOutput out) throws Exception {
        signIn("198.51.100.78", "guestie", "not the password");

        String log = out.getAll();
        assertTrue(log.contains("Failed login attempt: account=gu* "), "enough to see which account is being tried");
        assertFalse(log.contains("guestie"), "never the whole name");
    }

    @Test
    void noCookieMeansNoLine(CapturedOutput out) throws Exception {
        // A wrong password, and a right one for someone the owner has not let in yet.
        assertNull(Accounts.ssoSet(signIn("198.51.100.78", TestLogin.USERNAME, "not the password")));
        assertNull(Accounts.ssoSet(signIn("198.51.100.79", "waiter", PW)));

        assertFalse(out.getAll().contains("Signed in:"), "nobody signed in");
    }

    @Test
    void onlyTheNetworkOfAnAddressIsKept() {
        assertEquals("192.0.x", LoginController.network("192.0.2.50"));
        assertEquals("10.200.x", LoginController.network(" 10.200.3.4 "));
        assertEquals("2001:db8:x", LoginController.network("2001:db8:1234:5678::9"));
        assertEquals("0:0:x", LoginController.network("::1"));
        // IPv4 written the IPv6 way is still that IPv4 address.
        assertEquals("192.0.x", LoginController.network("::ffff:192.0.2.50"));
        // The header can hold whatever a visitor typed: nothing of it is kept, and no name is looked up.
        assertEquals("unknown", LoginController.network("example.test"));
        assertEquals("unknown", LoginController.network("192.0.2.50\nSigned in: account=ow*"));
        assertEquals("unknown", LoginController.network("1.2.3"));
        assertEquals("unknown", LoginController.network(""));
        assertEquals("unknown", LoginController.network(null));
        assertEquals("unknown", LoginController.network("9".repeat(500)));
    }

    @Test
    void onlyTheStartOfANameIsKept() {
        assertEquals("te*", LoginController.accountHint("tester"));
        assertEquals("a*", LoginController.accountHint("a"));
        assertEquals("*", LoginController.accountHint(""));
        assertEquals("*", LoginController.accountHint(null));
        assertEquals("ab*", LoginController.accountHint("a\nb"));
    }
}
