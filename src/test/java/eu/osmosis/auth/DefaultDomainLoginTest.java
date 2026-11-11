package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.model;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * With no domain configured, the login behaves exactly as it always has for example.test — the
 * live fleet sets nothing, so this is what production does. Also the only test that starts the
 * whole application.
 */
@SpringBootTest
@AutoConfigureMockMvc
class DefaultDomainLoginTest {

    // Cheap Argon2id: these tests sign in many times and are not about the hash cost.
    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;

    @Test
    void loginSharesTheCookieAcrossExampleTest() throws Exception {
        mvc.perform(post("/login")
                        .param("username", TestLogin.USERNAME)
                        .param("password", TestLogin.PASSWORD)
                        .param("next", "https://app.example.test/"))
                .andExpect(redirectedUrl("https://app.example.test/"))
                .andExpect(cookie().domain(SsoCookie.NAME, ".example.test"))
                .andExpect(cookie().maxAge(SsoCookie.NAME, SsoCookie.MAX_AGE_SECONDS));
    }

    @Test
    void aWrongPasswordSetsNoCookie() throws Exception {
        long start = System.nanoTime();
        mvc.perform(post("/login")
                        .param("username", TestLogin.USERNAME)
                        .param("password", "wrong")
                        .param("next", "https://app.example.test/"))
                .andExpect(redirectedUrl("/?error=1&next=https%3A%2F%2Fapp.example.test%2F"))
                .andExpect(cookie().doesNotExist(SsoCookie.NAME));
        // The live setup still pauses after a wrong password (the throttle tests turn it off).
        long tookMs = (System.nanoTime() - start) / 1_000_000;
        assertTrue(tookMs >= 500, "a wrong password answered after " + tookMs + " ms, want the 500 ms pause");
    }

    @Test
    void refusesNextOffTheDomain() throws Exception {
        mvc.perform(get("/").param("next", "https://evil.com/"))
                .andExpect(model().attribute("next", "https://example.test/"));
    }

    @Test
    void logoutClearsTheSharedCookie() throws Exception {
        mvc.perform(get("/logout"))
                .andExpect(cookie().maxAge(SsoCookie.NAME, 0))
                .andExpect(cookie().domain(SsoCookie.NAME, ".example.test"));
    }
}
