package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * A role given for a while: the owner picks how many days, and once they are over the account
 * reaches nothing anywhere, signs in to "Your access has ended", and shows as ended on the dashboard.
 */
@SpringBootTest(properties = "osmosis.auth.failed-login-delay=0ms")
@AutoConfigureMockMvc
class AccessForAWhileTest {

    static final String PW = "a long enough password";

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    UserStore store;
    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    Cookie owner;
    String token;

    @BeforeEach
    void accounts() throws Exception {
        Accounts.removeAll(store);
        Accounts.addBcrypt(store, "visitor", PW, null);
        owner = Accounts.owner();
        String html = mvc.perform(AdminDashboardTest.onAdmin(get("/")).cookie(owner)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        Matcher m = Pattern.compile("<meta name=\"csrf\" content=\"([0-9a-f]{64})\"").matcher(html);
        assertTrue(m.find());
        token = m.group(1);
    }

    MockHttpServletRequestBuilder setRole(String json) {
        return AdminDashboardTest.onAdmin(post("/api/users/visitor/role")).cookie(owner)
                .header("Origin", AdminDashboardTest.ADMIN_ORIGIN).header(AdminController.CSRF_HEADER, token)
                .contentType(MediaType.APPLICATION_JSON).content(json);
    }

    @Test
    void aWeekEndsAWeekFromNow() throws Exception {
        mvc.perform(setRole("{\"role\":\"guest\",\"days\":7}")).andExpect(status().isOk());
        UserStore.User u = store.find("visitor").orElseThrow();
        assertEquals("guest", u.role());
        long left = u.roleUntil() - Accounts.now();
        assertTrue(left > 7 * 86_400 - 60 && left <= 7 * 86_400, "about a week: " + left);
        mvc.perform(AdminDashboardTest.onAdmin(get("/api/users")).cookie(owner))
                .andExpect(jsonPath("$.users[0].roleUntil").value(u.roleUntil()));
    }

    @Test
    void noDaysIsForGoodAndTakingTheRoleAwayClearsTheEnd() throws Exception {
        mvc.perform(setRole("{\"role\":\"guest\",\"days\":1}")).andExpect(status().isOk());
        mvc.perform(setRole("{\"role\":\"guest\"}")).andExpect(status().isOk());
        assertNull(store.find("visitor").orElseThrow().roleUntil());
        mvc.perform(setRole("{\"role\":null,\"days\":3}")).andExpect(status().isOk());
        UserStore.User u = store.find("visitor").orElseThrow();
        assertNull(u.role());
        assertNull(u.roleUntil());
    }

    @Test
    void daysOutsideOneToAYearAreRefused() throws Exception {
        for (String d : new String[] {"0", "-1", "367", "\"7\"", "1.5", "[7]"}) {
            mvc.perform(setRole("{\"role\":\"guest\",\"days\":" + d + "}")).andExpect(status().isBadRequest());
        }
        assertNull(store.find("visitor").orElseThrow().role());
    }

    @Test
    void anEndedRoleReachesNothing() throws Exception {
        Cookie c = Accounts.user("visitor");
        store.setRole("visitor", "guest", Accounts.now() + 3600);
        mvc.perform(get("/api/me").cookie(c)).andExpect(jsonPath("$.role").value("guest"));
        store.setRole("visitor", "guest", Accounts.now() - 1);
        mvc.perform(get("/api/me").cookie(c))
                .andExpect(jsonPath("$.role").doesNotExist())
                .andExpect(jsonPath("$.privileges").isEmpty());
    }

    @Test
    void anEndedRoleSignsInToAccessEndedWithNoCookie() throws Exception {
        store.setRole("visitor", "guest", Accounts.now() - 1);
        MvcResult r = mvc.perform(post("/login").header("CF-Connecting-IP", "192.0.2.40")
                        .param("username", "visitor").param("password", PW)
                        .param("next", "https://home-control.example.test/"))
                .andExpect(status().isOk())
                .andExpect(content().string(Matchers.containsString("Your access has ended")))
                .andReturn();
        assertNull(Accounts.ssoSet(r));
    }

    @Test
    void anEndStillAheadSignsIn() throws Exception {
        store.setRole("visitor", "guest", Accounts.now() + 3600);
        MvcResult r = mvc.perform(post("/login").header("CF-Connecting-IP", "192.0.2.41")
                        .param("username", "visitor").param("password", PW)
                        .param("next", "https://home-control.example.test/"))
                .andExpect(status().is3xxRedirection()).andReturn();
        assertTrue(Accounts.ssoSet(r) != null);
    }

    @Test
    void anAddedColumnOnAnOldTableIsHarmless() {
        // The column arrives by ALTER ... IF NOT EXISTS; running it again (every start) changes nothing.
        store.setRole("visitor", "guest");
        assertNull(store.find("visitor").orElseThrow().roleUntil());
    }
}
