package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Signing out ends the sign-in on the server, not only in the browser: the cookie signed out with is refused
 * afterwards by every check the other apps make (/api/me, /verify), for the owner as for anyone else.
 */
@SpringBootTest
@AutoConfigureMockMvc
class SignOutTest {

    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    UserStore store;
    @Autowired
    SignedOutCookies signedOut;
    @Autowired
    JdbcClient jdbc;

    @BeforeEach
    void accounts() {
        Accounts.removeAll(store);
        for (String n : new String[] {"guestie", "linkie", "buttonie"}) Accounts.addBcrypt(store, n, "unused here", "guest");
    }

    int me(Cookie c) throws Exception {
        return mvc.perform(get("/api/me").cookie(c)).andReturn().getResponse().getStatus();
    }

    int verify(Cookie c) throws Exception {
        return mvc.perform(get("/verify").cookie(c)
                        .header("X-Forwarded-Proto", "https")
                        .header("X-Forwarded-Host", "notes.example.test")
                        .header("X-Forwarded-Uri", "/"))
                .andReturn().getResponse().getStatus();
    }

    void signOut(Cookie c) throws Exception {
        mvc.perform(get("/logout").cookie(c)
                .header("Sec-Fetch-Site", "same-site").header("Sec-Fetch-Mode", "navigate"))
                .andExpect(cookie().maxAge(SsoCookie.NAME, 0));
    }

    @Test
    void aLinkFromAnywhereElseAsksFirstAndSignsNobodyOut() throws Exception {
        String[][] places = {{"cross-site", "navigate"}, {"none", "navigate"}, {"same-site", "no-cors"}, {null, null}};
        for (String[] p : places) {
            Cookie c = Accounts.user("linkie");
            var link = get("/logout").param("next", "https://notes.example.test/").cookie(c);
            if (p[0] != null) link.header("Sec-Fetch-Site", p[0]).header("Sec-Fetch-Mode", p[1]);
            mvc.perform(link).andExpect(status().isOk())
                    .andExpect(cookie().doesNotExist(SsoCookie.NAME))
                    .andExpect(content().string(Matchers.containsString("method=\"post\" action=\"/logout\"")))
                    .andExpect(content().string(Matchers.containsString("value=\"https://notes.example.test/\"")));
            assertTrue(me(c) == 200, "a link from " + p[0] + " signed someone out");
        }
    }

    @Test
    void theButtonSignsOutAndOnlyFromThisPage() throws Exception {
        Cookie c = Accounts.user("buttonie");
        mvc.perform(post("/logout").cookie(c).header("Sec-Fetch-Site", "cross-site").header("Origin", "https://evil.example"))
                .andExpect(status().isForbidden()).andExpect(cookie().doesNotExist(SsoCookie.NAME));
        assertTrue(me(c) == 200, "another site's form signed someone out");
        mvc.perform(post("/logout").cookie(c).header("Sec-Fetch-Site", "same-origin")
                .header("Origin", "https://auth.example.test").param("next", "https://notes.example.test/"))
                .andExpect(status().is3xxRedirection()).andExpect(cookie().maxAge(SsoCookie.NAME, 0));
        assertTrue(me(c) == 401, "the button did not sign out");
    }

    @Test
    void theOwnersCookieStopsWorkingEverywhereAfterSigningOut() throws Exception {
        Cookie c = Accounts.owner();
        assertTrue(me(c) == 200 && verify(c) == 204, "works before");
        signOut(c);
        assertTrue(me(c) == 401, "/api/me still accepts a signed-out owner cookie");
        assertTrue(verify(c) != 204, "/verify still lets a signed-out owner cookie through");
    }

    @Test
    void aGuestsCookieStopsWorkingAfterSigningOut() throws Exception {
        Cookie c = Accounts.user("guestie");
        assertTrue(me(c) == 200);
        signOut(c);
        assertTrue(me(c) == 401, "/api/me still accepts a signed-out guest cookie");
        // Another cookie of the same person (another device) is not touched.
        Cookie other = new Cookie(SsoCookie.NAME, SsoCookie.mintUser(TestLogin.SSO_KEY, "guestie",
                Accounts.now() + SsoCookie.MAX_AGE_SECONDS + 7));
        assertTrue(me(other) == 200, "signing out on one device signed out another");
    }

    /** The same cookie spelled another way (no trailing "=", spare bits of the last character changed). */
    static java.util.List<String> respelled(String cookie) {
        String abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        java.util.List<String> out = new java.util.ArrayList<>();
        String bare = cookie.replace("=", "");
        if (!bare.equals(cookie)) {
            out.add(bare);
            char last = bare.charAt(bare.length() - 1);
            String bumped = bare.substring(0, bare.length() - 1) + abc.charAt(abc.indexOf(last) + 1);
            out.add(bumped);
            out.add(bumped + cookie.substring(bare.length()));
        }
        return out;
    }

    @Test
    void aSignedOutCookieDoesNotWorkSpelledAnotherWay() throws Exception {
        // A name whose cookie ends in "=", like the owner's: only those can be respelled.
        int checked = 0;
        for (String name : new String[] {"guestie", "guestie1", "guestie12"}) {
            if (!name.equals("guestie")) Accounts.addBcrypt(store, name, "unused here", "guest");
            Cookie c = Accounts.user(name);
            java.util.List<String> others = respelled(c.getValue());
            signOut(c);
            assertTrue(me(c) == 401, "the signed-out cookie itself still works");
            for (String o : others) {
                Cookie again = new Cookie(SsoCookie.NAME, o);
                assertTrue(me(again) == 401, "a signed-out cookie works again when spelled another way");
                assertTrue(verify(again) != 204, "/verify lets a respelled signed-out cookie through");
                checked++;
            }
        }
        assertTrue(checked >= 3, "no cookie in this test ended in '=': nothing was checked");
    }

    @Test
    void signingStraightBackInGivesACookieThatWorks() throws Exception {
        Cookie old = Accounts.owner();
        signOut(old);
        String fresh = Accounts.ssoSet(mvc.perform(post("/login")
                .param("username", TestLogin.USERNAME).param("password", TestLogin.PASSWORD)).andReturn());
        assertNotNull(fresh);
        assertNotEquals(old.getValue(), fresh);
        assertTrue(me(new Cookie(SsoCookie.NAME, fresh)) == 200, "the new sign-in does not work");
    }

    @Test
    void theListSurvivesARestartAndKeepsOnlyTheHash() throws Exception {
        Cookie c = Accounts.user("guestie");
        signOut(c);
        long rows = jdbc.sql("SELECT COUNT(*) FROM signed_out_cookies WHERE cookie_hash = ?")
                .param(SignedOutCookies.hash(c.getValue())).query(Long.class).single();
        assertTrue(rows == 1, "the sign-out was not written to the database");
        long plain = jdbc.sql("SELECT COUNT(*) FROM signed_out_cookies WHERE cookie_hash = ?")
                .param(c.getValue()).query(Long.class).single();
        assertFalse(plain > 0, "the cookie itself was stored");
        // A second copy of the app (or a restart) reads it back.
        SignedOutCookies copy = new SignedOutCookies(jdbc);
        copy.refresh();
        assertTrue(copy.contains(c.getValue()), "another copy of the app does not see the sign-out");
    }

    @Test
    void junkIsNotListed() throws Exception {
        signedOut.refresh(); // the table exists
        long before = jdbc.sql("SELECT COUNT(*) FROM signed_out_cookies").query(Long.class).single();
        mvc.perform(get("/logout").cookie(new Cookie(SsoCookie.NAME, "garbage"))).andExpect(status().is3xxRedirection());
        long rows = jdbc.sql("SELECT COUNT(*) FROM signed_out_cookies").query(Long.class).single();
        assertTrue(rows == before, "a cookie that signs nobody in was listed");
    }
}
