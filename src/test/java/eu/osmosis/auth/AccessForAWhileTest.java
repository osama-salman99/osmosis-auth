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
import java.util.List;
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
import org.springframework.test.web.servlet.ResultActions;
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

    MockHttpServletRequestBuilder setRoles(String json) {
        return AdminDashboardTest.onAdmin(post("/api/users/visitor/roles")).cookie(owner)
                .header("Origin", AdminDashboardTest.ADMIN_ORIGIN).header(AdminController.CSRF_HEADER, token)
                .contentType(MediaType.APPLICATION_JSON).content("{\"roles\":" + json + "}");
    }

    /** When a role the visitor holds ends, or null for good. */
    Long until(String role) {
        return store.find("visitor").orElseThrow().roles().stream()
                .filter(h -> h.role().equals(role)).findFirst().orElseThrow().until();
    }

    static UserStore.Held ends(String role, long inSeconds) {
        return new UserStore.Held(role, Accounts.now() + inSeconds);
    }

    @Test
    void aWeekEndsAWeekFromNow() throws Exception {
        mvc.perform(setRoles("[{\"role\":\"guest\",\"days\":7}]")).andExpect(status().isOk());
        long left = until("guest") - Accounts.now();
        assertTrue(left > 7 * 86_400 - 60 && left <= 7 * 86_400, "about a week: " + left);
        mvc.perform(AdminDashboardTest.onAdmin(get("/api/users")).cookie(owner))
                .andExpect(jsonPath("$.users[0].roles[0].role").value("guest"))
                .andExpect(jsonPath("$.users[0].roles[0].until").value(until("guest")));
    }

    @Test
    void eachRoleHasItsOwnEnd() throws Exception {
        mvc.perform(setRoles("[{\"role\":\"guest\",\"days\":1},{\"role\":\"editor\"}]")).andExpect(status().isOk());
        assertTrue(until("guest") > Accounts.now());
        assertNull(until("editor"));
    }

    @Test
    void aRoleKeptKeepsItsEndToTheSecond() throws Exception {
        Accounts.hold(store, "visitor", ends("guest", 5000));
        Long before = until("guest");
        mvc.perform(setRoles("[{\"role\":\"guest\",\"keep\":true},{\"role\":\"editor\",\"days\":30}]")).andExpect(status().isOk());
        assertEquals(before, until("guest"));
        assertTrue(until("editor") > Accounts.now() + 29 * 86_400L);
    }

    @Test
    void aRoleToKeepThatIsGoneRefusesTheWholeChange() throws Exception {
        Accounts.hold(store, "visitor", ends("guest", 5000));
        Long before = until("guest");
        mvc.perform(setRoles("[{\"role\":\"guest\"},{\"role\":\"editor\",\"keep\":true}]"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("changed"));
        assertEquals(List.of("guest"), Accounts.roles(store, "visitor"));
        assertEquals(before, until("guest"));
    }

    @Test
    void noDaysIsForGood() throws Exception {
        mvc.perform(setRoles("[{\"role\":\"guest\",\"days\":1}]")).andExpect(status().isOk());
        mvc.perform(setRoles("[{\"role\":\"guest\"}]")).andExpect(status().isOk());
        assertNull(until("guest"));
    }

    @Test
    void daysOutsideOneToAYearAreRefused() throws Exception {
        for (String d : new String[] {"0", "-1", "367", "4294967297", "\"7\"", "1.5", "[7]"}) {
            mvc.perform(setRoles("[{\"role\":\"guest\",\"days\":" + d + "}]")).andExpect(status().isBadRequest());
        }
        assertEquals(List.of(), Accounts.roles(store, "visitor"));
    }

    @Test
    void anEndedRoleReachesNothing() throws Exception {
        Cookie c = Accounts.user("visitor");
        Accounts.hold(store, "visitor", ends("guest", 3600));
        mvc.perform(get("/api/me").cookie(c)).andExpect(jsonPath("$.roles[0]").value("guest"));
        Accounts.hold(store, "visitor", ends("guest", -1));
        mvc.perform(get("/api/me").cookie(c))
                .andExpect(jsonPath("$.roles").isEmpty())
                .andExpect(jsonPath("$.privileges").isEmpty());
    }

    @Test
    void whenOneRoleEndsTheOthersStillCount() throws Exception {
        Accounts.hold(store, "visitor", ends("editor", -1), new UserStore.Held("guest", null));
        mvc.perform(get("/api/me").cookie(Accounts.user("visitor")))
                .andExpect(jsonPath("$.roles").value(Matchers.contains("guest")))
                .andExpect(jsonPath("$.privileges").value(Matchers.contains("notes:view")));
        assertTrue(Accounts.ssoSet(signIn("192.0.2.42").andExpect(status().is3xxRedirection()).andReturn()) != null);
    }

    ResultActions signIn(String from) throws Exception {
        return mvc.perform(post("/login").header("CF-Connecting-IP", from)
                .param("username", "visitor").param("password", PW)
                .param("next", "https://notes.example.test/"));
    }

    @Test
    void onlyEndedRolesSignInToAccessEndedWithNoCookie() throws Exception {
        Accounts.hold(store, "visitor", ends("guest", -1), ends("editor", -100));
        MvcResult r = signIn("192.0.2.40")
                .andExpect(status().isOk())
                .andExpect(content().string(Matchers.containsString("Your access has ended")))
                .andReturn();
        assertNull(Accounts.ssoSet(r));
    }

    @Test
    void anEndStillAheadSignsIn() throws Exception {
        Accounts.hold(store, "visitor", ends("guest", 3600));
        assertTrue(Accounts.ssoSet(signIn("192.0.2.41").andExpect(status().is3xxRedirection()).andReturn()) != null);
    }
}
