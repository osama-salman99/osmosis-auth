package eu.osmosis.auth;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * The sign-in form fills in only the name this device signed in with before, from its own signed
 * mark. A stranger sees an empty field, never the owner's name.
 */
@SpringBootTest
@AutoConfigureMockMvc
class LoginFormNameTest {

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;

    private static final String FIELD = "id=\"u\" name=\"username\"";

    @Test
    void anEmptyPasswordIsNeverSent() throws Exception {
        // Go with the password left empty used to cost a wrong-password round, its pause and a slot
        // of the sign-in limit; the phone now asks for it first.
        mvc.perform(get("/"))
                .andExpect(content().string(org.hamcrest.Matchers.matchesPattern(
                        "(?s).*<input id=\"p\" name=\"password\"[^>]* required[ >=].*")));
    }

    @Test
    void aStrangerSeesNoName() throws Exception {
        mvc.perform(get("/"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString(FIELD)))
                .andExpect(content().string(not(containsString("value=\"" + TestLogin.USERNAME + "\""))))
                .andExpect(content().string(not(containsString("value=\"osmosis\""))));
    }

    @Test
    void theOwnersDeviceGetsTheOwnersName() throws Exception {
        Cookie mark = new Cookie(KnownDevice.NAME, KnownDevice.mint(TestLogin.SSO_KEY, Accounts.now() + 3600));
        mvc.perform(get("/").cookie(mark))
                .andExpect(content().string(containsString("value=\"" + TestLogin.USERNAME + "\"")));
    }

    @Test
    void aGuestsDeviceGetsTheGuestsName() throws Exception {
        Cookie mark = new Cookie(KnownDevice.USER_NAME,
                KnownDevice.mintFor(TestLogin.SSO_KEY, "visitor", Accounts.now() + 3600));
        mvc.perform(get("/").cookie(mark))
                .andExpect(content().string(containsString("value=\"visitor\"")));
    }

    @Test
    void aForgedOrExpiredMarkGivesNoName() throws Exception {
        Cookie forged = new Cookie(KnownDevice.USER_NAME,
                KnownDevice.mintFor("another-key", "visitor", Accounts.now() + 3600));
        mvc.perform(get("/").cookie(forged))
                .andExpect(content().string(not(containsString("value=\"visitor\""))));
        Cookie old = new Cookie(KnownDevice.USER_NAME,
                KnownDevice.mintFor(TestLogin.SSO_KEY, "visitor", Accounts.now() - 1));
        mvc.perform(get("/").cookie(old))
                .andExpect(content().string(not(containsString("value=\"visitor\""))));
    }

    @Test
    void userOfReadsOnlyGoodMarks() {
        long now = Accounts.now();
        assertEquals("a.b-c", KnownDevice.userOf("k", KnownDevice.mintFor("k", "a.b-c", now + 10), now));
        assertNull(KnownDevice.userOf("x", KnownDevice.mintFor("k", "a.b-c", now + 10), now));
        assertNull(KnownDevice.userOf("k", "%%%", now));
        assertNull(KnownDevice.userOf("k", null, now));
    }
}
