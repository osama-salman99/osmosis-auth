package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.hamcrest.Matchers;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/**
 * With PostgreSQL unreachable the service still starts, the owner still signs in and still reaches
 * everything, and everyone else is told to try again -- never let in, never a stack trace.
 */
@SpringBootTest(properties = "osmosis.auth.failed-login-delay=0ms")
@AutoConfigureMockMvc
class DatabaseDownTest {

    // Cheap Argon2id: these tests sign in many times and are not about the hash cost.
    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.registerDatabaseDown(r);
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    AdminController admin;

    @Test
    void theOwnerSignsInAndReachesEverything() throws Exception {
        MvcResult r = mvc.perform(post("/login").param("username", TestLogin.USERNAME)
                        .param("password", TestLogin.PASSWORD).param("next", "https://coder.example.test/"))
                .andExpect(redirectedUrl("https://coder.example.test/"))
                .andReturn();
        String cookie = Accounts.ssoSet(r);
        assertNotNull(cookie);
        assertTrue(SsoCookie.validate(TestLogin.SSO_KEY, TestLogin.USERNAME, cookie, Accounts.now()).owner());

        mvc.perform(get("/api/me").cookie(Accounts.owner()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.owner").value(true))
                .andExpect(jsonPath("$.privileges[0]").value("*"));
        mvc.perform(get("/verify").cookie(Accounts.owner())).andExpect(status().isNoContent());
        mvc.perform(AdminDashboardTest.onAdmin(get("/")).cookie(Accounts.owner()))
                .andExpect(status().isOk())
                .andExpect(content().string(Matchers.containsString("Waiting for approval")));
    }

    /** The owner's "sign out other devices" lives in a file, so a lost phone is shut out even now. */
    @Test
    void theOwnerCanStillSignOutOtherDevices() throws Exception {
        jakarta.servlet.http.Cookie lost = OwnerSignOutEverywhereTest.ownerFrom(60);
        jakarta.servlet.http.Cookie here = OwnerSignOutEverywhereTest.ownerFrom(30);
        MvcResult r = mvc.perform(post("/api/owner/sign-out-others")
                        .header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", AdminDashboardTest.ADMIN)
                        .header("Origin", AdminDashboardTest.ADMIN_ORIGIN)
                        .header(AdminController.CSRF_HEADER, admin.csrfToken(here.getValue()))
                        .cookie(here))
                .andExpect(status().isOk()).andReturn();
        mvc.perform(get("/api/me").cookie(lost)).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/me").cookie(new jakarta.servlet.http.Cookie(SsoCookie.NAME, Accounts.ssoSet(r))))
                .andExpect(status().isOk());
    }

    @Test
    void everyoneElseIsAskedToTryAgain() throws Exception {
        mvc.perform(get("/api/me").cookie(Accounts.user("guestie")))
                .andExpect(status().isServiceUnavailable())
                .andExpect(content().json("{\"error\":\"unavailable\"}"));
        mvc.perform(get("/verify").cookie(Accounts.user("guestie"))).andExpect(status().isServiceUnavailable());
        MvcResult r = mvc.perform(post("/login").param("username", "guestie").param("password", "whatever it is"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(content().string(Matchers.containsString("Accounts are down")))
                .andReturn();
        assertTrue(Accounts.ssoSet(r) == null);
        mvc.perform(SignupTest.signup("A".repeat(22), "192.0.2.1", "newcomer", "a long enough password", "a long enough password"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(content().string(Matchers.containsString("Accounts are down")));
        // An invite that can't be checked is not called used; without one there is nothing to check.
        mvc.perform(get("/signup").param("invite", "A".repeat(22)))
                .andExpect(status().isServiceUnavailable())
                .andExpect(content().string(Matchers.containsString("Accounts are down")));
        mvc.perform(get("/signup")).andExpect(status().isOk())
                .andExpect(content().string(Matchers.containsString("Invite only")));
        mvc.perform(AdminDashboardTest.onAdmin(get("/api/users")).cookie(Accounts.owner()))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("unavailable"));
        // Nobody signed in is still just nobody.
        mvc.perform(get("/api/me")).andExpect(status().isUnauthorized());
        mvc.perform(get("/verify")).andExpect(status().isFound());
    }
}
