package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import java.nio.file.Files;
import java.nio.file.Path;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * The owner's "sign out other devices" on Admin: every owner cookie handed out before stops working
 * everywhere (a lost phone's included), the device that asked stays signed in with a fresh one, and the
 * moment is kept in a file both copies of the app read.
 */
@SpringBootTest
@AutoConfigureMockMvc
class OwnerSignOutEverywhereTest {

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
    AdminController admin;
    @Autowired
    OwnerSignOut ownerSignOut;
    @Value("${osmosis.auth.owner-sign-out-file}")
    String file;

    @BeforeEach
    void accounts() throws Exception {
        Files.deleteIfExists(Path.of(file));
        ownerSignOut.reread();
        Accounts.removeAll(store);
        Accounts.addBcrypt(store, "guestie", "unused here", "guest");
    }

    /** An owner cookie handed out some seconds ago, as on a phone signed in earlier. */
    static Cookie ownerFrom(long secondsAgo) {
        return new Cookie(SsoCookie.NAME, SsoCookie.mint(TestLogin.SSO_KEY, TestLogin.USERNAME,
                Accounts.now() + SsoCookie.MAX_AGE_SECONDS - secondsAgo));
    }

    MockHttpServletRequestBuilder signOutOthers(Cookie c, String token) {
        return signOutOthers(c, token, AdminDashboardTest.ADMIN_ORIGIN);
    }

    MockHttpServletRequestBuilder signOutOthers(Cookie c, String token, String origin) {
        return post("/api/owner/sign-out-others")
                .header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", AdminDashboardTest.ADMIN)
                .header("Origin", origin).header(AdminController.CSRF_HEADER, token)
                .cookie(c);
    }

    int me(Cookie c) throws Exception {
        return mvc.perform(get("/api/me").cookie(c)).andReturn().getResponse().getStatus();
    }

    int verify(Cookie c) throws Exception {
        return mvc.perform(get("/verify").cookie(c)
                        .header("X-Forwarded-Proto", "https")
                        .header("X-Forwarded-Host", "notes.example.test")
                        .header("X-Forwarded-Uri", "/"))
                .andReturn().getResponse().getStatus();
    }

    @Test
    void everyOtherOwnerCookieStopsAndThisDeviceStaysSignedIn() throws Exception {
        Cookie lostPhone = ownerFrom(3600);
        Cookie laptop = ownerFrom(60);
        assertEquals(200, me(lostPhone));
        assertEquals(204, verify(lostPhone));

        MvcResult r = mvc.perform(signOutOthers(laptop, admin.csrfToken(laptop.getValue())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.ok").value(true)).andReturn();
        String fresh = Accounts.ssoSet(r);
        assertNotNull(fresh, "this device gets a fresh cookie");
        assertTrue(Accounts.ssoHeader(r).contains("HttpOnly"));

        assertEquals(401, me(lostPhone), "the lost phone's cookie still works");
        assertTrue(verify(lostPhone) != 204, "the lost phone's cookie still opens the other apps");
        assertEquals(401, me(laptop), "the old cookie of the device that asked still works");
        Cookie now = new Cookie(SsoCookie.NAME, fresh);
        assertEquals(200, me(now), "the device that asked was signed out too");

        // The page's token goes with the new cookie, so its next change still goes through.
        String token = com.jayway.jsonpath.JsonPath.read(r.getResponse().getContentAsString(), "$.csrf");
        assertEquals(admin.csrfToken(fresh), token);
        mvc.perform(signOutOthers(now, token)).andExpect(status().isOk());
    }

    @Test
    void signingInAgainAfterwardsWorks() throws Exception {
        Cookie c = ownerFrom(60);
        mvc.perform(signOutOthers(c, admin.csrfToken(c.getValue()))).andExpect(status().isOk());
        String fresh = Accounts.ssoSet(mvc.perform(post("/login")
                .param("username", TestLogin.USERNAME).param("password", TestLogin.PASSWORD)).andReturn());
        assertNotNull(fresh);
        assertEquals(200, me(new Cookie(SsoCookie.NAME, fresh)));
    }

    @Test
    void theMomentIsKeptInTheFileForTheOtherCopy() throws Exception {
        Cookie c = ownerFrom(60);
        long before = Accounts.now();
        mvc.perform(signOutOthers(c, admin.csrfToken(c.getValue()))).andExpect(status().isOk());
        long kept = Long.parseLong(Files.readString(Path.of(file)).trim());
        assertTrue(kept >= before - 1 && kept <= Accounts.now(), "file holds " + kept);
        assertTrue(new OwnerSignOut(file).cutoff() == kept, "another copy of the app reads another moment");
    }

    @Test
    void onlyTheOwnerFromAdminItselfMayAsk() throws Exception {
        Cookie c = ownerFrom(60);
        Cookie guest = Accounts.user("guestie");
        mvc.perform(signOutOthers(c, "nope")).andExpect(status().isForbidden());
        mvc.perform(signOutOthers(c, admin.csrfToken(c.getValue()), "https://evil.example"))
                .andExpect(status().isForbidden());
        mvc.perform(signOutOthers(guest, admin.csrfToken(guest.getValue()))).andExpect(status().isForbidden());
        mvc.perform(post("/api/owner/sign-out-others")
                        .header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", AdminDashboardTest.ADMIN)
                        .header("Origin", AdminDashboardTest.ADMIN_ORIGIN))
                .andExpect(status().isUnauthorized());
        assertEquals(200, me(c), "a refused request signed the owner out anyway");
        assertTrue(!Files.exists(Path.of(file)), "a refused request wrote the file");
    }

    @Test
    void theButtonIsOnTheAdminPageAndAsksTwice() throws Exception {
        Cookie c = ownerFrom(60);
        mvc.perform(get("/").header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", AdminDashboardTest.ADMIN)
                        .cookie(c))
                .andExpect(status().isOk())
                .andExpect(content().string(Matchers.containsString("id=\"signout-others\"")))
                .andExpect(content().string(Matchers.containsString("twoStep(others, 'Sign out others?'")));
    }
}
