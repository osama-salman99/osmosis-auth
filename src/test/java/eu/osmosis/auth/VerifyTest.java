package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * /verify, as Caddy's forward_auth calls it for notes.example.test: the original host arrives as
 * X-Forwarded-Host and the original path as X-Forwarded-Uri.
 */
@SpringBootTest
@AutoConfigureMockMvc
class VerifyTest {

    // Cheap Argon2id: these tests sign in many times and are not about the hash cost.
    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;

    private static Cookie sso(String key, long exp) {
        return new Cookie(SsoCookie.NAME, SsoCookie.mint(key, TestLogin.USERNAME, exp));
    }

    private static long inAnHour() {
        return Instant.now().getEpochSecond() + 3600;
    }

    @Test
    void aValidCookieIsLetThrough() throws Exception {
        mvc.perform(get("/verify").cookie(sso(TestLogin.SSO_KEY, inAnHour()))
                        .header("X-Forwarded-Proto", "https")
                        .header("X-Forwarded-Host", "notes.example.test")
                        .header("X-Forwarded-Uri", "/"))
                .andExpect(status().isNoContent());
    }

    @Test
    void noCookieGoesToTheLoginAndBackToThePageAsked() throws Exception {
        mvc.perform(get("/verify")
                        .header("X-Forwarded-Proto", "https")
                        .header("X-Forwarded-Host", "notes.example.test")
                        .header("X-Forwarded-Uri", "/version.json?x=1&y=2"))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("https://auth.example.test/?next="
                        + "https%3A%2F%2Fnotes.example.test%2Fversion.json%3Fx%3D1%26y%3D2"))
                .andExpect(header().string("Cache-Control", "no-store"));
    }

    @Test
    void anExpiredOrForeignCookieIsTurnedAway() throws Exception {
        mvc.perform(get("/verify").cookie(sso(TestLogin.SSO_KEY, Instant.now().getEpochSecond() - 1)))
                .andExpect(status().isFound());
        mvc.perform(get("/verify").cookie(sso("some-other-key", inAnHour())))
                .andExpect(status().isFound());
    }

    @Test
    void aHostOffTheDomainReturnsToTheHomePageInstead() throws Exception {
        mvc.perform(get("/verify")
                        .header("X-Forwarded-Proto", "https")
                        .header("X-Forwarded-Host", "evil.com")
                        .header("X-Forwarded-Uri", "/"))
                .andExpect(redirectedUrl("https://auth.example.test/?next=https%3A%2F%2Fexample.test%2F"));
    }
}
