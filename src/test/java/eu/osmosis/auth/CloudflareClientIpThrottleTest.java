package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static eu.osmosis.auth.ClientIpThrottleTest.failLogin;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * The live setup: DNS is Cloudflare-proxied and Cloudflare overwrites CF-Connecting-IP, so that
 * header names the real visitor while the hop in front of us is a rotating Cloudflare edge.
 */
// No pause after each wrong password: this test enters ten of them and only counts them.
@SpringBootTest(properties = {
        "osmosis.auth.client-ip-header=CF-Connecting-IP",
        "osmosis.auth.failed-login-delay=0ms"})
@AutoConfigureMockMvc
class CloudflareClientIpThrottleTest {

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
    void theTrustedHeaderNamesTheVisitorWhateverTheEdgeHop() throws Exception {
        for (int i = 0; i < LoginThrottle.MAX_FAILURES; i++) {
            failLogin(mvc, "198.51.100.1", "203.0.113." + i).andExpect(status().is3xxRedirection());
        }
        failLogin(mvc, "198.51.100.1", "203.0.113.99").andExpect(status().isTooManyRequests());
    }

    @Test
    void anotherAddressOfTheSameIpv6NetworkIsNoNewVisitor() throws Exception {
        for (int i = 0; i < LoginThrottle.MAX_FAILURES; i++) {
            failLogin(mvc, "2001:db8:1:2::" + (i + 1), "203.0.113.7").andExpect(status().is3xxRedirection());
        }
        failLogin(mvc, "2001:db8:1:2:9:9:9:9", "203.0.113.7").andExpect(status().isTooManyRequests());
    }

    @Test
    void aBurstSentAtOnceStopsAtTheCapToo() throws Exception {
        int tries = LoginThrottle.MAX_FAILURES * 3;
        java.util.concurrent.atomic.AtomicInteger checked = new java.util.concurrent.atomic.AtomicInteger();
        // Both slots held: every try is in before the first password is checked.
        passwords.holdAllSlots();
        try (var pool = java.util.concurrent.Executors.newFixedThreadPool(tries)) {
            for (int i = 0; i < tries; i++) {
                pool.submit(() -> {
                    int s = mvc.perform(post("/login").header("CF-Connecting-IP", "198.51.100.77")
                            .param("username", "nobody-here").param("password", "wrong"))
                            .andReturn().getResponse().getStatus();
                    if (s != 429) checked.incrementAndGet();
                    return s;
                });
            }
            Thread.sleep(1500);
            passwords.releaseAllSlots();
        }
        assertEquals(LoginThrottle.MAX_FAILURES, checked.get(), "guesses that got their password checked");
    }
}
