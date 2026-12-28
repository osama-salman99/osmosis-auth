package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;

/**
 * People other than the owner sign in only once the owner has given them a role, and only to a
 * service that role reaches; they get the v2 cookie, never the owner's.
 */
@SpringBootTest(properties = {
        "osmosis.auth.failed-login-delay=0ms",
        "osmosis.auth.client-ip-header=CF-Connecting-IP"})
@AutoConfigureMockMvc
class UserSignInTest {

    static final String PW = "lights please";

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    UserStore store;
    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswordsQuickBusy")
    Passwords passwords;

    @BeforeEach
    void accounts() {
        Accounts.removeAll(store);
        Accounts.add(store, passwords, "waiter", PW, null);
        Accounts.addBcrypt(store, "guestie", PW, "guest");
    }

    ResultActions signIn(String ip, String name, String password, String next, Cookie... cookies) throws Exception {
        var b = post("/login").header("CF-Connecting-IP", ip).param("username", name).param("password", password);
        if (next != null) b = b.param("next", next);
        if (cookies.length > 0) b = b.cookie(cookies);
        return mvc.perform(b);
    }

    @Test
    void theRightPasswordOfAnAccountNotLetInReadsLikeAWrongOne() throws Exception {
        MvcResult wrong = signIn("192.0.2.1", "waiter", "not " + PW, "https://notes.example.test/").andReturn();
        MvcResult r = signIn("192.0.2.1", "waiter", PW, "https://notes.example.test/")
                .andExpect(redirectedUrl("/?error=1&next=https%3A%2F%2Fnotes.example.test%2F"))
                .andReturn();
        assertEquals(wrong.getResponse().getStatus(), r.getResponse().getStatus());
        assertEquals(wrong.getResponse().getRedirectedUrl(), r.getResponse().getRedirectedUrl());
        assertEquals(wrong.getResponse().getHeaderNames(), r.getResponse().getHeaderNames());
        assertNull(Accounts.ssoSet(r));
        assertNull(store.find("waiter").orElseThrow().lastSignIn());
    }

    @Test
    void anAccountNotLetInNeverClearsTheCountOfWrongPasswords() throws Exception {
        // Anyone can make such an account: signing in to it between guesses kept an address from being paused.
        for (int i = 0; i < LoginThrottle.MAX_FAILURES - 1; i++) {
            signIn("192.0.2.77", "nobody" + i, "a guess", null).andExpect(status().is3xxRedirection());
        }
        signIn("192.0.2.77", "waiter", PW, null);
        signIn("192.0.2.77", "guestie", "a guess", null).andExpect(status().isTooManyRequests());
    }

    @Test
    void aGuestGetsTheUsersCookieForHomeControl() throws Exception {
        MvcResult r = signIn("192.0.2.2", "guestie", PW, "https://notes.example.test/lights")
                .andExpect(redirectedUrl("https://notes.example.test/lights"))
                .andReturn();
        String header = Accounts.ssoHeader(r);
        assertNotNull(header);
        for (String attr : new String[] {"Domain=.example.test", "Path=/", "Max-Age=7776000", "HttpOnly", "SameSite=Lax"}) {
            assertTrue(header.contains("; " + attr), attr); // the owner's attributes, unchanged
        }
        SsoCookie.Identity id = SsoCookie.validate(TestLogin.SSO_KEY, TestLogin.USERNAME, Accounts.ssoSet(r), Accounts.now());
        assertNotNull(id, "a valid v2 cookie");
        assertEquals("guestie", id.user());
        assertFalse(id.owner());
        UserStore.User u = store.find("guestie").orElseThrow();
        assertNotNull(u.lastSignIn());
        assertTrue(id.issuedAt() > u.sessionsValidAfter());
    }

    @Test
    void anyRoleIsEnoughForTheLandingPageAndThisOne() throws Exception {
        signIn("192.0.2.3", "guestie", PW, "https://example.test/").andExpect(redirectedUrl("https://example.test/"));
        signIn("192.0.2.3", "guestie", PW, "https://auth.example.test/").andExpect(redirectedUrl("https://auth.example.test/"));
        signIn("192.0.2.3", "guestie", PW, null).andExpect(redirectedUrl("https://example.test/"));
    }

    @Test
    void aGuestIsToldNoAccessAnywhereElseAndGetsNoCookie() throws Exception {
        String[][] cases = {
                {"https://coder.example.test/", "Coder"},
                {"https://session.example.test/", "Sessions"},
                {"https://admin.example.test/", "Admin"},
                {"https://cart.example.test/list", "Cart"}};
        for (String[] c : cases) {
            MvcResult r = signIn("192.0.2.4", "guestie", PW, c[0])
                    .andExpect(status().isForbidden())
                    .andExpect(content().string(Matchers.containsString("No access to <span>" + c[1] + "</span>")))
                    .andExpect(content().string(Matchers.containsString("Ask the owner for access.")))
                    .andExpect(content().string(Matchers.containsString("href=\"https://example.test/\"")))
                    .andExpect(content().string(Matchers.containsString("https://auth.example.test/logout?next=")))
                    .andReturn();
            assertNull(Accounts.ssoSet(r), "no cookie for " + c[0]);
        }
    }

    @Test
    void namesAreNotCaseSensitive() throws Exception {
        signIn("192.0.2.5", "  GuestIE ", PW, "https://notes.example.test/")
                .andExpect(redirectedUrl("https://notes.example.test/"));
    }

    @Test
    void theOwnersRoleStoredOnARowCountsForNothing() throws Exception {
        Accounts.give(store, "waiter", Roles.OWNER);
        MvcResult r = signIn("192.0.2.6", "waiter", PW, "https://coder.example.test/")
                .andExpect(redirectedUrl("/?error=1&next=https%3A%2F%2Fcoder.example.test%2F"))
                .andReturn();
        assertNull(Accounts.ssoSet(r));
    }

    @Test
    void theOwnersNameInAnotherCaseIsNotTheOwner() throws Exception {
        MvcResult r = signIn("192.0.2.7", TestLogin.USERNAME.toUpperCase(), TestLogin.PASSWORD, null)
                .andExpect(redirectedUrl("/?error=1&next=https%3A%2F%2Fexample.test%2F"))
                .andReturn();
        assertNull(Accounts.ssoSet(r));
    }

    @Test
    void anUnknownNameFailsJustLikeAWrongPassword() throws Exception {
        MvcResult a = signIn("192.0.2.8", "nobody-here", PW, null).andReturn();
        MvcResult b = signIn("192.0.2.9", "guestie", "wrong password", null).andReturn();
        assertEquals(b.getResponse().getStatus(), a.getResponse().getStatus());
        assertEquals(b.getResponse().getRedirectedUrl(), a.getResponse().getRedirectedUrl());
        assertNull(Accounts.ssoSet(a));
        assertNull(Accounts.ssoSet(b));
    }

    @Test
    void anOldBcryptHashIsUpgradedOnACorrectSignIn() throws Exception {
        assertTrue(Passwords.isBcrypt(store.find("guestie").orElseThrow().passwordHash()));
        signIn("192.0.2.10", "guestie", "wrong password", null);
        assertTrue(Passwords.isBcrypt(store.find("guestie").orElseThrow().passwordHash()), "a miss changes nothing");
        signIn("192.0.2.10", "guestie", PW, "https://example.test/").andExpect(status().is3xxRedirection());
        String now = store.find("guestie").orElseThrow().passwordHash();
        assertTrue(now.startsWith("$argon2id$"));
        assertTrue(passwords.matches(PW, now));
        signIn("192.0.2.10", "guestie", PW, "https://example.test/").andExpect(redirectedUrl("https://example.test/"));
    }

    @Test
    void guessingAtOneAccountHoldsOnlyThatAccount() throws Exception {
        // A device that signed in to guestie before.
        MvcResult first = signIn("192.0.2.11", "guestie", PW, "https://example.test/").andReturn();
        Cookie device = null;
        for (String h : first.getResponse().getHeaders("Set-Cookie")) {
            if (h.startsWith(KnownDevice.USER_NAME + "=")) {
                device = new Cookie(KnownDevice.USER_NAME, h.substring(KnownDevice.USER_NAME.length() + 1, h.indexOf(';')));
            }
        }
        assertNotNull(device, "a correct sign-in marks the device for that account");

        for (int i = 0; i < AccountThrottle.MAX_FAILURES; i++) {
            signIn("198.51.100." + i, "guestie", "wrong", null).andExpect(status().is3xxRedirection());
        }
        signIn("203.0.113.1", "guestie", PW, null).andExpect(status().isTooManyRequests());
        // A device mark for one account does nothing for another.
        signIn("203.0.113.5", "guestie", PW, null, new Cookie(KnownDevice.USER_NAME,
                KnownDevice.mintFor(TestLogin.SSO_KEY, "waiter", Accounts.now() + 3600)))
                .andExpect(status().isTooManyRequests());
        // The owner and everyone else still get in from a new device...
        signIn("203.0.113.3", TestLogin.USERNAME, TestLogin.PASSWORD, null).andExpect(status().is3xxRedirection());
        Accounts.addBcrypt(store, "neighbour", PW, "guest");
        signIn("203.0.113.4", "neighbour", PW, null).andExpect(redirectedUrl("https://example.test/"));
        // ...and so does guestie's own device.
        signIn("203.0.113.2", "guestie", PW, "https://example.test/", device)
                .andExpect(redirectedUrl("https://example.test/"));
    }

    @Test
    void whenBothHashSlotsAreTakenASignInIsTurnedAwayNotQueuedForever() throws Exception {
        passwords.holdAllSlots();
        try {
            MvcResult r = signIn("192.0.2.12", "guestie", PW, null)
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(content().string(Matchers.containsString("Busy for a moment")))
                    .andReturn();
            assertNull(Accounts.ssoSet(r));
        } finally {
            passwords.releaseAllSlots();
        }
        signIn("192.0.2.12", "guestie", PW, null).andExpect(status().is3xxRedirection());
    }
}
