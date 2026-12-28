package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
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
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * /api/me says who the visitor is and what they may reach, and nothing about anyone else. Only the
 * landing page at the bare domain may read it from a browser.
 */
@SpringBootTest
@AutoConfigureMockMvc
class MeTest {

    // Cheap Argon2id: these tests sign in many times and are not about the hash cost.
    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    static final String NOBODY = "{\"user\":null,\"roles\":[],\"privileges\":[]}";

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    UserStore store;

    @BeforeEach
    void accounts() {
        Accounts.removeAll(store);
        Accounts.addBcrypt(store, "guestie", "unused here", "guest");
        Accounts.addBcrypt(store, "waiter", "unused here", null);
    }

    String id(String name) {
        return store.find(name).orElseThrow().id();
    }

    String me(Cookie c, int expected) throws Exception {
        MockHttpServletRequestBuilder b = get("/api/me");
        if (c != null) b = b.cookie(c);
        return mvc.perform(b)
                .andExpect(status().is(expected))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andReturn().getResponse().getContentAsString();
    }

    @Test
    void nobodySignedIn() throws Exception {
        assertEquals(NOBODY, me(null, 401));
        assertEquals(NOBODY, me(new Cookie(SsoCookie.NAME, "garbage"), 401));
    }

    @Test
    void theOwner() throws Exception {
        assertEquals("{\"id\":\"" + AccountIds.OWNER + "\",\"user\":\"tester\",\"owner\":true,\"roles\":[\"osmosis\"],\"privileges\":[\"*\"]}",
                me(Accounts.owner(), 200));
    }

    @Test
    void aGuest() throws Exception {
        assertEquals("{\"id\":\"" + id("guestie") + "\",\"user\":\"guestie\",\"owner\":false,\"roles\":[\"guest\"],\"privileges\":[\"notes:view\"]}",
                me(Accounts.user("guestie"), 200));
    }

    @Test
    void someoneWithTwoRolesReachesWhatEitherDoes() throws Exception {
        // In the order the roles are listed, whatever order they were given in, and each privilege once.
        Accounts.give(store, "guestie", "editor", "guest");
        assertEquals("{\"id\":\"" + id("guestie") + "\",\"user\":\"guestie\",\"owner\":false,\"roles\":[\"guest\",\"editor\"],"
                + "\"privileges\":[\"notes:view\",\"notes:edit\"]}", me(Accounts.user("guestie"), 200));
    }

    @Test
    void someoneWhoseRoleWasTakenAway() throws Exception {
        assertEquals("{\"id\":\"" + id("waiter") + "\",\"user\":\"waiter\",\"owner\":false,\"roles\":[],\"privileges\":[]}",
                me(Accounts.user("waiter"), 200));
    }

    @Test
    void cookiesThatNoLongerCount() throws Exception {
        long exp = Accounts.now() + SsoCookie.MAX_AGE_SECONDS;
        // Signed the owner's way, for someone else: never accepted.
        assertEquals(NOBODY, me(new Cookie(SsoCookie.NAME, SsoCookie.mint(TestLogin.SSO_KEY, "guestie", exp)), 401));
        // Signed the users' way, claiming the owner: never accepted.
        assertEquals(NOBODY, me(new Cookie(SsoCookie.NAME, SsoCookie.mintUser(TestLogin.SSO_KEY, TestLogin.USERNAME, exp)), 401));
        // Expired.
        assertEquals(NOBODY, me(new Cookie(SsoCookie.NAME, SsoCookie.mintUser(TestLogin.SSO_KEY, "guestie", Accounts.now() - 1)), 401));
        // Valid, but for an account that does not exist.
        assertEquals(NOBODY, me(Accounts.user("ghost"), 401));
    }

    @Test
    void signedOutEverywhereOrRemoved() throws Exception {
        Cookie c = Accounts.user("guestie");
        me(c, 200);
        store.signOutEverywhere("guestie", Accounts.now());
        assertEquals(NOBODY, me(c, 401));
        Cookie w = Accounts.user("waiter");
        me(w, 200);
        store.delete("waiter");
        assertEquals(NOBODY, me(w, 401));
    }

    @Test
    void thePublicHostAnswersExactlyAsTheLocalDoor() throws Exception {
        for (Cookie c : new Cookie[] {Accounts.owner(), Accounts.user("guestie"), Accounts.user("waiter")}) {
            String door = mvc.perform(get("/api/me").cookie(c)).andReturn().getResponse().getContentAsString();
            String pub = mvc.perform(get("/api/me").cookie(c)
                            .header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", "auth.example.test"))
                    .andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsString();
            assertEquals(door, pub);
        }
    }

    @Test
    void theLandingPageMayReadIt() throws Exception {
        mvc.perform(get("/api/me").cookie(Accounts.user("guestie"))
                        .header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", "auth.example.test")
                        .header("Origin", "https://example.test"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "https://example.test"))
                .andExpect(header().string("Access-Control-Allow-Credentials", "true"))
                .andExpect(header().stringValues("Vary", Matchers.hasItem(Matchers.containsString("Origin"))))
                .andExpect(content().string(Matchers.containsString("\"guestie\"")));
        // Nobody signed in: the answer is still readable, and says so.
        mvc.perform(get("/api/me").header("Origin", "https://example.test"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("Access-Control-Allow-Origin", "https://example.test"));
        // A preflight, should a browser ever send one.
        mvc.perform(options("/api/me")
                        .header("Origin", "https://example.test")
                        .header("Access-Control-Request-Method", "GET"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "https://example.test"))
                .andExpect(header().string("Access-Control-Allow-Credentials", "true"))
                .andExpect(header().string("Access-Control-Allow-Methods", "GET"));
    }

    @Test
    void noOtherOriginMayReadIt() throws Exception {
        for (String origin : new String[] {"https://evil.example", "https://example.test.evil.example",
                "http://example.test", "https://notes.example.test", "https://evilexample.test", "null"}) {
            mvc.perform(get("/api/me").cookie(Accounts.owner()).header("Origin", origin))
                    .andExpect(header().doesNotExist("Access-Control-Allow-Origin"))
                    .andExpect(header().doesNotExist("Access-Control-Allow-Credentials"))
                    .andExpect(content().string(Matchers.not(Matchers.containsString("tester"))));
            mvc.perform(options("/api/me").header("Origin", origin).header("Access-Control-Request-Method", "GET"))
                    .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
        }
        // Only GET, even from the landing page.
        mvc.perform(options("/api/me").header("Origin", "https://example.test")
                        .header("Access-Control-Request-Method", "POST"))
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
    }

    @Test
    void noOtherRouteAnswersAnotherOrigin() throws Exception {
        String origin = "https://example.test";
        mvc.perform(get("/").header("Origin", origin))
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
        mvc.perform(get("/signup").header("Origin", origin))
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
        mvc.perform(get("/verify").cookie(Accounts.owner()).header("Origin", origin))
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
        mvc.perform(post("/login").header("Origin", origin)
                        .param("username", TestLogin.USERNAME).param("password", "wrong"))
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
        mvc.perform(options("/login").header("Origin", origin).header("Access-Control-Request-Method", "POST"))
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
        mvc.perform(get("/api/users").cookie(Accounts.owner()).header("Origin", origin)
                        .header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", "admin.example.test"))
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
    }
}
