package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * Someone guessing from many addresses at once never trips the per-address throttle. The account
 * as a whole stops new devices after 30 wrong passwords an hour, while a device that has signed in
 * before still gets in, so a guesser can't lock the real user out.
 */
// The literal 30 (not AccountThrottle.MAX_FAILURES) keeps this test compiling against the code
// from before the cap, where it must fail.
@SpringBootTest(properties = {
        "osmosis.auth.client-ip-header=CF-Connecting-IP",
        "osmosis.auth.failed-login-delay=0ms"})
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class AccountThrottleTest {

    // Cheap Argon2id: these tests sign in many times and are not about the hash cost.
    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    static final int CAP = 30;

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;

    ResultActions attempt(String ip, String password, Cookie device) throws Exception {
        MockHttpServletRequestBuilder b = post("/login")
                .header("CF-Connecting-IP", ip)
                .param("username", TestLogin.USERNAME)
                .param("password", password);
        if (device != null) b = b.cookie(device);
        return mvc.perform(b);
    }

    // A real sign-in, returning the "known device" cookie it leaves behind.
    Cookie signInOnce() throws Exception {
        for (String h : attempt("192.0.2.1", TestLogin.PASSWORD, null)
                .andExpect(status().is3xxRedirection()).andReturn().getResponse().getHeaders("Set-Cookie")) {
            if (h.startsWith("osmosis_device=")) {
                return new Cookie("osmosis_device", h.substring("osmosis_device=".length(), h.indexOf(';')));
            }
        }
        throw new AssertionError("a correct login must mark the device as known");
    }

    // One wrong password from each of many addresses: the per-address throttle never sees two.
    void spreadGuesses(Cookie device) throws Exception {
        for (int i = 0; i < CAP; i++) {
            attempt("198.51.100." + i, "wrong", device).andExpect(status().is3xxRedirection());
        }
    }

    @Test
    void guessesSpreadOverManyAddressesStopNewDevices() throws Exception {
        spreadGuesses(null);
        attempt("203.0.113.5", "wrong", null).andExpect(status().isTooManyRequests());
        // Even the right password waits on a new device: a guesser can't tell which guess was right.
        attempt("203.0.113.6", TestLogin.PASSWORD, null).andExpect(status().isTooManyRequests());
    }

    @Test
    void theOwnersNameInAnotherSpellingIsPausedLikeAnyOther() throws Exception {
        // Answering "wrong" to one spelling of a name while every other name says "paused" would tell a stranger
        // that this is the owner's sign-in name.
        spreadGuesses(null);
        String other = TestLogin.USERNAME.toUpperCase(java.util.Locale.ROOT);
        mvc.perform(post("/login").header("CF-Connecting-IP", "203.0.113.8").param("username", other)
                .param("password", "wrong")).andExpect(status().isTooManyRequests());
    }

    @Test
    void aFloodOfMadeUpNamesDoesNotEndAPause() {
        AccountThrottle t = new AccountThrottle();
        for (int i = 0; i < CAP; i++) t.tryTake("u:guestie");
        for (int i = 0; i < 6000; i++) t.tryTake("u:made-up-" + i);
        assertFalse(t.tryTake("u:guestie"), "still paused");
    }

    @Test
    void aDeviceThatSignedInBeforeStillGetsIn() throws Exception {
        Cookie device = signInOnce();
        spreadGuesses(null);
        attempt("203.0.113.7", TestLogin.PASSWORD, device).andExpect(status().is3xxRedirection());
    }

    @Test
    void aForgedDeviceMarkDoesNotGetPast() throws Exception {
        Cookie real = signInOnce();
        assertNotNull(real.getValue());
        spreadGuesses(null);
        attempt("203.0.113.8", TestLogin.PASSWORD, new Cookie("osmosis_device", "bm90LXJlYWw"))
                .andExpect(status().isTooManyRequests());
    }

    @Test
    void typosOnAKnownDeviceDoNotUseUpTheBudget() throws Exception {
        Cookie device = signInOnce();
        spreadGuesses(device);
        attempt("203.0.113.9", TestLogin.PASSWORD, null).andExpect(status().is3xxRedirection());
    }
}
