package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

/**
 * The throttle counts failures per visitor, so whatever names the visitor must be something they
 * cannot change at will. With no trusted header configured, a CF-Connecting-IP the visitor made up
 * must not buy them a fresh set of attempts. ({@link CloudflareClientIpThrottleTest} is the live
 * setup, where Cloudflare overwrites that header and it can be believed.)
 */
// No pause after each wrong password: this test enters ten of them and only counts them.
@SpringBootTest(properties = "osmosis.auth.failed-login-delay=0ms")
@AutoConfigureMockMvc
class ClientIpThrottleTest {

    // Cheap Argon2id: these tests sign in many times and are not about the hash cost.
    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;

    static ResultActions failLogin(MockMvc mvc, String cfConnectingIp, String forwardedFor) throws Exception {
        return mvc.perform(post("/login")
                .header("CF-Connecting-IP", cfConnectingIp)
                .header("X-Forwarded-For", forwardedFor)
                .param("username", TestLogin.USERNAME)
                .param("password", "wrong"));
    }

    @Test
    void aMadeUpHeaderDoesNotEscapeTheThrottle() throws Exception {
        for (int i = 0; i < LoginThrottle.MAX_FAILURES; i++) {
            failLogin(mvc, "198.51.100." + i, "203.0.113.7").andExpect(status().is3xxRedirection());
        }
        failLogin(mvc, "198.51.100.99", "203.0.113.7").andExpect(status().isTooManyRequests());
    }
}
