package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * The owner's guarantees once other people have accounts, written against nothing but the cookie
 * and the HTTP routes, so the same file also runs against the code before accounts existed.
 */
@SpringBootTest(properties = {
        "osmosis.auth.failed-login-delay=0ms",
        "osmosis.auth.client-ip-header=CF-Connecting-IP"})
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class OwnerOnlyCookieTest {

    // Cheap Argon2id: these tests sign in many times and are not about the hash cost.
    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;

    static long now() {
        return Instant.now().getEpochSecond();
    }

    static Cookie v1(String user) {
        return new Cookie(SsoCookie.NAME, SsoCookie.mint(TestLogin.SSO_KEY, user, now() + 3600));
    }

    @Test
    void theOwnersCookieFormatForAnyoneElseOpensNothing() throws Exception {
        mvc.perform(get("/verify").cookie(v1(TestLogin.USERNAME))).andExpect(status().isNoContent());
        for (String someoneElse : new String[] {"alice", "TESTER", "tester ", "guest"}) {
            mvc.perform(get("/verify").cookie(v1(someoneElse))).andExpect(status().isFound());
        }
    }

    @Test
    void guessingAtSomeoneElsesNameNeverHoldsTheOwner() throws Exception {
        for (int i = 0; i < 30; i++) {
            mvc.perform(post("/login").header("CF-Connecting-IP", "198.51.100." + i)
                            .param("username", "bob").param("password", "guess " + i))
                    .andExpect(status().is3xxRedirection());
        }
        // The owner, on a device never used before, from a fresh address.
        mvc.perform(post("/login").header("CF-Connecting-IP", "203.0.113.9")
                        .param("username", TestLogin.USERNAME).param("password", TestLogin.PASSWORD))
                .andExpect(redirectedUrl("https://example.test/"));
    }

    @Test
    void theLandingPageCanAskWhoIsSignedInAndNothingElseCan() throws Exception {
        String body = mvc.perform(get("/api/me").cookie(v1(TestLogin.USERNAME))
                        .header("Origin", "https://example.test"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "https://example.test"))
                .andExpect(header().string("Access-Control-Allow-Credentials", "true"))
                .andReturn().getResponse().getContentAsString();
        assertTrue(body.contains("\"owner\":true"), body);
        mvc.perform(get("/api/me").cookie(v1(TestLogin.USERNAME)).header("Origin", "https://evil.example"))
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
        mvc.perform(get("/api/me").cookie(v1("alice")))
                .andExpect(status().isUnauthorized())
                .andExpect(content().json("{\"user\":null,\"role\":null,\"privileges\":[]}"));
    }
}
