package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.hamcrest.Matchers;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * However many addresses it comes from, a flood of sign-ups stops at the day's cap and at the
 * number of people already waiting. Small caps here; the service's are 30 a day and 50 waiting.
 */
@SpringBootTest(properties = {"osmosis.auth.signup.per-day=3", "osmosis.auth.signup.max-waiting=2"})
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class SignupCapsTest {

    // Cheap Argon2id: these tests sign in many times and are not about the hash cost.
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
    InviteStore invites;

    @Test
    void noMoreThanTheCapMayWait() throws Exception {
        mvc.perform(SignupTest.signup(invites, "198.51.100.1", "first")).andExpect(status().isOk());
        mvc.perform(SignupTest.signup(invites, "198.51.100.2", "second")).andExpect(status().isOk());
        mvc.perform(SignupTest.signup(invites, "198.51.100.3", "third"))
                .andExpect(status().isTooManyRequests())
                .andExpect(content().string(Matchers.containsString("Too many people are waiting")));
        assertTrue(store.find("third").isEmpty());
        // Once the owner lets one in, there is room again.
        Accounts.give(store, "first", "guest");
        mvc.perform(SignupTest.signup(invites, "198.51.100.4", "third")).andExpect(status().isOk());
    }

    @Test
    void noMoreThanTheDaysCapFromAnywhere() throws Exception {
        mvc.perform(SignupTest.signup(invites, "198.51.100.5", "one")).andExpect(status().isOk());
        mvc.perform(SignupTest.signup(invites, "198.51.100.6", "two")).andExpect(status().isOk());
        Accounts.give(store, "one", "guest");
        Accounts.give(store, "two", "guest");
        mvc.perform(SignupTest.signup(invites, "198.51.100.7", "three")).andExpect(status().isOk());
        Accounts.give(store, "three", "guest");
        mvc.perform(SignupTest.signup(invites, "198.51.100.8", "four"))
                .andExpect(status().isTooManyRequests());
        assertTrue(store.find("four").isEmpty());
    }
}
