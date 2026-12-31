package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * The dashboard at admin.example.test: only the owner sees it, every change needs this page's own
 * origin and token, nobody can be given the owner's role, and the owner's row cannot be touched.
 */
@SpringBootTest(properties = "osmosis.auth.failed-login-delay=0ms")
@AutoConfigureMockMvc
class AdminDashboardTest {

    static final String ADMIN = "admin.example.test";
    static final String ADMIN_ORIGIN = "https://admin.example.test";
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

    @BeforeEach
    void accounts() {
        Accounts.removeAll(store);
        Accounts.addBcrypt(store, "waiter", PW, null);
        Accounts.addBcrypt(store, "guestie", PW, "guest");
        owner = Accounts.owner();
    }

    static MockHttpServletRequestBuilder onAdmin(MockHttpServletRequestBuilder b) {
        return b.header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", ADMIN);
    }

    static MockHttpServletRequestBuilder onAuth(MockHttpServletRequestBuilder b) {
        return b.header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", "auth.example.test");
    }

    /** The token exactly as the page hands it to its own script. */
    String tokenFor(Cookie c) throws Exception {
        String html = mvc.perform(onAdmin(get("/")).cookie(c)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        Matcher m = Pattern.compile("<meta name=\"csrf\" content=\"([0-9a-f]{64})\"").matcher(html);
        assertTrue(m.find(), "the page carries its token");
        return m.group(1);
    }

    MockHttpServletRequestBuilder change(MockHttpServletRequestBuilder b, Cookie c, String token) {
        return onAdmin(b).cookie(c).header("Origin", ADMIN_ORIGIN).header(AdminController.CSRF_HEADER, token);
    }

    /** {@code roles}: the names, each given for good. */
    MockHttpServletRequestBuilder setRoles(String name, Cookie c, String token, String... roles) {
        return setRolesJson(name, c, token, Stream.of(roles).map(r -> "{\"role\":\"" + r + "\"}")
                .collect(Collectors.joining(",", "[", "]")));
    }

    MockHttpServletRequestBuilder setRolesJson(String name, Cookie c, String token, String rolesJson) {
        return change(post("/api/users/" + name + "/roles"), c, token)
                .contentType(MediaType.APPLICATION_JSON).content("{\"roles\":" + rolesJson + "}");
    }

    @Test
    void thePageHasAnInviteButtonAndSignOutAsksTwice() throws Exception {
        mvc.perform(onAdmin(get("/")).cookie(owner)).andExpect(status().isOk())
                .andExpect(content().string(Matchers.containsString("id=\"invite\"")))
                .andExpect(content().string(Matchers.containsString("twoStep(signOut, 'Sign out?'")));
    }

    @Test
    void anonymousVisitorsAreSentToTheLogin() throws Exception {
        mvc.perform(onAdmin(get("/")))
                .andExpect(status().isFound())
                .andExpect(redirectedUrl("https://auth.example.test/?next=https%3A%2F%2Fadmin.example.test%2F"));
        mvc.perform(onAdmin(get("/api/users"))).andExpect(status().isUnauthorized());
    }

    /** What a signed-out visitor gets is never kept by anyone, or a phone could open the stale redirect again. */
    @Test
    void theSignInRedirectAndRefusalsAreNeverStored() throws Exception {
        mvc.perform(onAdmin(get("/")).accept(MediaType.TEXT_HTML, MediaType.ALL))
                .andExpect(status().isFound())
                .andExpect(header().string("Cache-Control", "no-store"));
        mvc.perform(onAdmin(get("/api/users")))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("Cache-Control", "no-store"));
        mvc.perform(onAdmin(get("/api/users")).cookie(Accounts.user("guestie")))
                .andExpect(status().isForbidden())
                .andExpect(header().string("Cache-Control", "no-store"));
        mvc.perform(onAdmin(get("/")).accept(MediaType.TEXT_HTML, MediaType.ALL).cookie(Accounts.user("guestie")))
                .andExpect(status().isForbidden())
                .andExpect(header().string("Cache-Control", "no-store"));
    }

    @Test
    void anyoneButTheOwnerIsToldNoAccess() throws Exception {
        for (String who : new String[] {"guestie", "waiter"}) {
            mvc.perform(onAdmin(get("/")).cookie(Accounts.user(who)).accept(MediaType.TEXT_HTML))
                    .andExpect(status().isForbidden())
                    .andExpect(content().string(Matchers.containsString("No access to <span>Admin</span>")))
                    .andExpect(content().string(Matchers.not(Matchers.containsString("name=\"csrf\""))));
            mvc.perform(onAdmin(get("/api/users")).cookie(Accounts.user(who)))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.error").value("no access"));
        }
    }

    @Test
    void theOwnerSeesTheDashboard() throws Exception {
        mvc.perform(onAdmin(get("/")).cookie(owner))
                .andExpect(status().isOk())
                .andExpect(content().string(Matchers.containsString("Waiting for approval")))
                // Framed by the launcher only (it opens every app inside itself on the phone), by no other site.
                .andExpect(header().string("Content-Security-Policy",
                        Matchers.endsWith("; frame-ancestors 'self' https://example.test")))
                // Kept by the phone only and checked with the server each time, so coming back restores it as left.
                .andExpect(header().string("Cache-Control", "private, no-cache"));
        assertEquals(64, tokenFor(owner).length());
    }

    @Test
    void theOwnerSeesTheCodeOfWhoIsWaitingAndOfNobodyElse() throws Exception {
        store.create("asker", "$2a$04$unused", Accounts.now(), "048213");
        mvc.perform(onAdmin(get("/api/users")).cookie(owner))
                .andExpect(jsonPath("$.users[?(@.username=='asker')].code").value("048213"))
                .andExpect(jsonPath("$.users[?(@.username=='guestie')].code").isEmpty());
        Accounts.give(store, "asker", "guest");
        mvc.perform(onAdmin(get("/api/users")).cookie(owner))
                .andExpect(jsonPath("$.users[?(@.username=='asker')].code").isEmpty());
        // Let in, so nobody needs the code any more: it is not kept either.
        assertNull(store.find("asker").orElseThrow().signupCode());
        store.delete("asker");
    }

    @Autowired
    AccountThrottle throttle;

    @Test
    void theOwnerSeesWrongPasswordsTriedAtAnAccountWhileTheyCount() throws Exception {
        throttle.reset(AccountThrottle.key(false, "guestie"));
        throttle.reset(AccountThrottle.key(true, TestLogin.USERNAME));
        mvc.perform(onAdmin(get("/api/users")).cookie(owner))
                .andExpect(jsonPath("$.users[?(@.username=='guestie')].wrongTries").value(0))
                .andExpect(jsonPath("$.owner.wrongTries").value(0));
        for (int i = 0; i < 3; i++) {
            mvc.perform(post("/login").header("CF-Connecting-IP", "198.51.100." + (20 + i))
                    .param("username", "guestie").param("password", "not the password"));
        }
        mvc.perform(post("/login").header("CF-Connecting-IP", "198.51.100.30")
                .param("username", TestLogin.USERNAME).param("password", "not the password either"));
        mvc.perform(onAdmin(get("/api/users")).cookie(owner))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.users[?(@.username=='guestie')].wrongTries").value(3))
                .andExpect(jsonPath("$.users[?(@.username=='guestie')].lockedForNewDevices").value(false))
                .andExpect(jsonPath("$.users[?(@.username=='waiter')].wrongTries").value(0))
                .andExpect(jsonPath("$.owner.wrongTries").value(1));
        // At the cap new devices are locked out of the account, and the page says so.
        for (int i = 3; i < AccountThrottle.MAX_FAILURES; i++) throttle.recordFailure(AccountThrottle.key(false, "guestie"));
        mvc.perform(onAdmin(get("/api/users")).cookie(owner))
                .andExpect(jsonPath("$.users[?(@.username=='guestie')].lockedForNewDevices").value(true));
        throttle.reset(AccountThrottle.key(false, "guestie"));
        throttle.reset(AccountThrottle.key(true, TestLogin.USERNAME));
    }

    @Test
    void theListNamesEveryoneButTheOwnerAndNoHashes() throws Exception {
        MvcResult r = mvc.perform(onAdmin(get("/api/users")).cookie(owner))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.owner.username").value(TestLogin.USERNAME))
                .andExpect(jsonPath("$.users.length()").value(2))
                .andExpect(jsonPath("$.users[?(@.username=='guestie')].roles[*].role").value("guest"))
                .andExpect(jsonPath("$.roles[?(@.name=='osmosis')].assignable").value(false))
                .andExpect(jsonPath("$.roles[?(@.name=='guest')].assignable").value(true))
                .andExpect(jsonPath("$.privileges.length()").value(Privileges.all().size()))
                .andExpect(jsonPath("$.privileges[?(@.name=='notes:view')].app").value("Notes"))
                .andExpect(jsonPath("$.privileges[?(@.name=='notes:view')].roles[*]")
                        .value(Matchers.contains("osmosis", "guest", "editor")))
                .andExpect(jsonPath("$.privileges[?(@.name=='health:edit')].roles[*]").value(Matchers.contains("osmosis")))
                .andExpect(jsonPath("$.privileges[?(@.name=='health:edit')].ownerOnly").value(true))
                .andExpect(jsonPath("$.privileges[?(@.name=='health:deploy')]").isEmpty())
                .andExpect(jsonPath("$.privileges[?(@.name=='deploy:view')].roles[*]").value(Matchers.contains("osmosis")))
                .andExpect(jsonPath("$.privileges[?(@.name=='deploy:view')].ownerOnly").value(true))
                .andExpect(jsonPath("$.privileges[?(@.name=='deploy:edit')].roles[*]").value(Matchers.contains("osmosis")))
                .andExpect(jsonPath("$.privileges[?(@.name=='deploy:edit')].wholeServer").value(true))
                .andReturn();
        String body = r.getResponse().getContentAsString();
        assertFalse(body.contains("$2a$"), "no password hash leaves the service");
        assertFalse(body.contains("passwordHash"));
    }

    @Test
    void theOwnerGivesSeveralRolesAndTakesThemAway() throws Exception {
        String token = tokenFor(owner);
        mvc.perform(setRoles("waiter", owner, token, "guest")).andExpect(status().isOk());
        assertEquals(List.of("guest"), Accounts.roles(store, "waiter"));
        mvc.perform(setRoles("waiter", owner, token, "editor", "guest")).andExpect(status().isOk());
        assertEquals(List.of("editor", "guest"), Accounts.roles(store, "waiter"));
        mvc.perform(onAdmin(get("/api/users")).cookie(owner))
                .andExpect(jsonPath("$.users[?(@.username=='waiter')].roles[*].role").value(Matchers.contains("guest", "editor")))
                .andExpect(jsonPath("$.users[?(@.username=='guestie')].roles[*].role").value(Matchers.contains("guest")));
        // One left out is taken away, and the other stays.
        mvc.perform(setRoles("waiter", owner, token, "editor")).andExpect(status().isOk());
        assertEquals(List.of("editor"), Accounts.roles(store, "waiter"));
        mvc.perform(setRoles("waiter", owner, token)).andExpect(status().isOk());
        assertEquals(List.of(), Accounts.roles(store, "waiter"));
    }

    @Test
    void aPageOpenAcrossASignInPicksUpTheNewTokenFromItsRefresh() throws Exception {
        // The page was opened with one cookie; the owner then signed in again (a new cookie), so the
        // page's token no longer matches. Its next refresh hands it the token for the cookie it now sends.
        String stale = tokenFor(owner);
        Cookie again = new Cookie(SsoCookie.NAME,
                SsoCookie.mint(TestLogin.SSO_KEY, TestLogin.USERNAME, Accounts.now() + SsoCookie.MAX_AGE_SECONDS - 60));
        mvc.perform(setRoles("waiter", again, stale, "guest"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.error").value("csrf"));
        String body = mvc.perform(onAdmin(get("/api/users")).cookie(again)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        Matcher m = Pattern.compile("\"csrf\":\"([0-9a-f]{64})\"").matcher(body);
        assertTrue(m.find(), "the list carries the token for the cookie it was asked with");
        assertEquals(tokenFor(again), m.group(1));
        mvc.perform(setRoles("waiter", again, m.group(1), "guest")).andExpect(status().isOk());
        assertEquals(List.of("guest"), Accounts.roles(store, "waiter"));
    }

    @Test
    void aChangeFromAnywhereButThisPageIsRefused() throws Exception {
        String token = tokenFor(owner);
        MockHttpServletRequestBuilder[] attempts = {
                // No Origin.
                onAdmin(post("/api/users/waiter/roles")).cookie(owner).header(AdminController.CSRF_HEADER, token)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[{\"role\":\"guest\"}]}"),
                // Another site.
                onAdmin(post("/api/users/waiter/roles")).cookie(owner).header(AdminController.CSRF_HEADER, token)
                        .header("Origin", "https://evil.example")
                        .contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[{\"role\":\"guest\"}]}"),
                // A sibling of ours, even the login page.
                onAdmin(post("/api/users/waiter/roles")).cookie(owner).header(AdminController.CSRF_HEADER, token)
                        .header("Origin", "https://auth.example.test")
                        .contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[{\"role\":\"guest\"}]}"),
                onAdmin(post("/api/users/waiter/roles")).cookie(owner).header(AdminController.CSRF_HEADER, token)
                        .header("Origin", "https://admin.example.test.evil.example")
                        .contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[{\"role\":\"guest\"}]}"),
                // The right origin, no token.
                onAdmin(post("/api/users/waiter/roles")).cookie(owner).header("Origin", ADMIN_ORIGIN)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[{\"role\":\"guest\"}]}"),
                // The right origin, a wrong token.
                setRoles("waiter", owner, "0".repeat(64), "guest"),
                // A token taken from another of the owner's cookies.
                setRoles("waiter", owner, tokenFor(new Cookie(SsoCookie.NAME,
                        SsoCookie.mint(TestLogin.SSO_KEY, TestLogin.USERNAME, Accounts.now() + 60))), "guest"),
                change(post("/api/users/waiter/sign-out"), owner, "nope"),
                change(delete("/api/users/waiter"), owner, "nope"),
                onAdmin(delete("/api/users/waiter")).cookie(owner).header(AdminController.CSRF_HEADER, token),
        };
        for (MockHttpServletRequestBuilder a : attempts) {
            mvc.perform(a).andExpect(status().isForbidden()).andExpect(jsonPath("$.error").value("csrf"));
        }
        UserStore.User u = store.find("waiter").orElseThrow();
        assertEquals(List.of(), u.roles());
        assertEquals(u.createdAt(), u.sessionsValidAfter(), "not signed out");
    }

    @Test
    void nobodyCanBeGivenTheOwnersRoleOrAnInventedOne() throws Exception {
        String token = tokenFor(owner);
        mvc.perform(setRoles("waiter", owner, token, "osmosis"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("only the owner holds osmosis"));
        // One good role beside a bad one gives nothing either.
        mvc.perform(setRoles("waiter", owner, token, "guest", "osmosis")).andExpect(status().isBadRequest());
        mvc.perform(setRoles("waiter", owner, token, "guest", "superuser")).andExpect(status().isBadRequest());
        mvc.perform(setRoles("waiter", owner, token, "*")).andExpect(status().isBadRequest());
        mvc.perform(setRoles("waiter", owner, token, "guest", "guest")).andExpect(status().isBadRequest());
        assertEquals(List.of(), Accounts.roles(store, "waiter"));
    }

    @Test
    void aMalformedListOfRolesChangesNothing() throws Exception {
        String token = tokenFor(owner);
        for (String bad : new String[] {"null", "\"guest\"", "{\"role\":\"guest\"}", "[\"guest\"]", "[null]", "[{}]",
                "[{\"role\":null}]", "[{\"role\":[\"guest\"]}]", "[{\"role\":\"\"}]",
                "[{\"role\":\"guest\",\"keep\":\"yes\"}]", "[{\"role\":\"guest\",\"keep\":true,\"days\":7}]"}) {
            mvc.perform(setRolesJson("guestie", owner, token, bad)).andExpect(status().isBadRequest());
        }
        // Nothing said about roles is not "none".
        mvc.perform(change(post("/api/users/guestie/roles"), owner, token)
                .contentType(MediaType.APPLICATION_JSON).content("{}")).andExpect(status().isBadRequest());
        mvc.perform(change(post("/api/users/guestie/roles"), owner, token)).andExpect(status().isBadRequest());
        assertEquals(List.of("guest"), Accounts.roles(store, "guestie"));
    }

    @Test
    void theOwnersRowCannotBeChanged() throws Exception {
        String token = tokenFor(owner);
        for (String name : new String[] {TestLogin.USERNAME, TestLogin.USERNAME.toUpperCase()}) {
            mvc.perform(setRoles(name, owner, token, "guest")).andExpect(status().isForbidden());
            mvc.perform(setRoles(name, owner, token)).andExpect(status().isForbidden());
            mvc.perform(change(post("/api/users/" + name + "/sign-out"), owner, token)).andExpect(status().isForbidden());
            mvc.perform(change(delete("/api/users/" + name), owner, token)).andExpect(status().isForbidden());
        }
        // The owner still signs in, as the owner.
        MvcResult r = mvc.perform(post("/login").param("username", TestLogin.USERNAME).param("password", TestLogin.PASSWORD))
                .andExpect(status().is3xxRedirection()).andReturn();
        assertTrue(SsoCookie.validate(TestLogin.SSO_KEY, TestLogin.USERNAME, Accounts.ssoSet(r), Accounts.now()).owner());
    }

    @Test
    void someoneMissingIsNotFound() throws Exception {
        String token = tokenFor(owner);
        mvc.perform(setRoles("ghost", owner, token, "guest")).andExpect(status().isNotFound());
        mvc.perform(change(post("/api/users/ghost/sign-out"), owner, token)).andExpect(status().isNotFound());
        mvc.perform(change(delete("/api/users/ghost"), owner, token)).andExpect(status().isNotFound());
    }

    @Test
    void aGuestWithAGoodTokenStillCannotChangeAnything() throws Exception {
        Cookie guest = Accounts.user("guestie");
        String token = new AdminControllerToken().of(guest);
        mvc.perform(setRoles("waiter", guest, token, "guest"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.error").value("no access"));
        mvc.perform(setRoles("guestie", guest, token)).andExpect(status().isForbidden());
        mvc.perform(change(delete("/api/users/waiter"), guest, token)).andExpect(status().isForbidden());
        assertTrue(store.find("waiter").isPresent());
        assertEquals(List.of("guest"), Accounts.roles(store, "guestie"));
    }

    @Test
    void signingSomeoneOutEverywhereEndsTheirCookies() throws Exception {
        String token = tokenFor(owner);
        Cookie old = Accounts.user("guestie");
        mvc.perform(get("/api/me").cookie(old)).andExpect(status().isOk());
        mvc.perform(change(post("/api/users/guestie/sign-out"), owner, token)).andExpect(status().isOk());
        mvc.perform(get("/api/me").cookie(old)).andExpect(status().isUnauthorized());
        mvc.perform(get("/verify").cookie(old)).andExpect(status().isFound());
        // A fresh sign-in, even in the same second, works again.
        MvcResult r = mvc.perform(post("/login").param("username", "guestie").param("password", PW)
                        .param("next", "https://notes.example.test/"))
                .andExpect(redirectedUrl("https://notes.example.test/")).andReturn();
        mvc.perform(get("/api/me").cookie(new Cookie(SsoCookie.NAME, Accounts.ssoSet(r))))
                .andExpect(status().isOk()).andExpect(jsonPath("$.user").value("guestie"));
    }

    @Test
    void removingSomeoneEndsTheirCookiesAndTheirAccount() throws Exception {
        String token = tokenFor(owner);
        Cookie old = Accounts.user("guestie");
        mvc.perform(change(delete("/api/users/guestie"), owner, token)).andExpect(status().isOk());
        assertTrue(store.find("guestie").isEmpty());
        mvc.perform(get("/api/me").cookie(old)).andExpect(status().isUnauthorized());
        mvc.perform(post("/login").param("username", "guestie").param("password", PW))
                .andExpect(redirectedUrl("/?error=1&next=https%3A%2F%2Fexample.test%2F"));
    }

    @Test
    void theTwoHostsDoNotShareRoutes() throws Exception {
        // The dashboard host has none of the login's routes...
        mvc.perform(onAdmin(get("/signup"))).andExpect(status().isNotFound());
        mvc.perform(onAdmin(post("/login")).param("username", TestLogin.USERNAME).param("password", TestLogin.PASSWORD))
                .andExpect(status().isNotFound());
        mvc.perform(onAdmin(get("/api/me")).cookie(owner)).andExpect(status().isNotFound());
        mvc.perform(onAdmin(get("/verify")).cookie(owner)).andExpect(status().isNotFound());
        mvc.perform(onAdmin(get("/logout"))).andExpect(status().isNotFound());
        // ...and the login host has none of the dashboard's.
        mvc.perform(onAuth(get("/api/users")).cookie(owner)).andExpect(status().isNotFound());
        mvc.perform(get("/api/users").cookie(owner)).andExpect(status().isNotFound());
        mvc.perform(onAuth(delete("/api/users/waiter")).cookie(owner)).andExpect(status().isNotFound());
        mvc.perform(onAuth(post("/api/users/waiter/roles")).cookie(owner)).andExpect(status().isNotFound());
        assertTrue(store.find("waiter").isPresent());
        // "/" is the login page on one and the dashboard on the other.
        mvc.perform(onAuth(get("/")).cookie(owner))
                .andExpect(status().isOk())
                .andExpect(content().string(Matchers.not(Matchers.containsString("Waiting for approval"))));
    }

    @Test
    void theDashboardsIconsArePublicAndItsOwn() throws Exception {
        for (String name : new String[] {"favicon.svg", "favicon.png", "apple-touch-icon.png", "icon-192.png",
                "icon-512.png", "icon-maskable-512.png", "brand.css", "manifest.json",
                "startup-dark.png"}) {
            byte[] served = mvc.perform(onAdmin(get("/" + name)))
                    .andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsByteArray();
            assertArrayEquals(new ClassPathResource("admin/" + name).getContentAsByteArray(), served, name);
        }
        mvc.perform(onAdmin(get("/favicon.svg"))).andExpect(content().contentTypeCompatibleWith("image/svg+xml"));
        mvc.perform(onAdmin(get("/manifest.json")))
                .andExpect(content().contentTypeCompatibleWith("application/manifest+json"))
                .andExpect(content().string(Matchers.containsString("\"display\": \"standalone\"")));
        mvc.perform(onAdmin(get("/brand.css")))
                .andExpect(content().contentTypeCompatibleWith("text/css"))
                .andExpect(content().string(Matchers.containsString("--brand")));
        // Not the login page's.
        byte[] login = mvc.perform(onAuth(get("/favicon.svg"))).andReturn().getResponse().getContentAsByteArray();
        byte[] admin = mvc.perform(onAdmin(get("/favicon.svg"))).andReturn().getResponse().getContentAsByteArray();
        assertNotEquals(new String(login), new String(admin));
    }

    /** Works out the token a guest's cookie would carry, as an attacker holding it could. */
    final class AdminControllerToken {
        String of(Cookie c) throws Exception {
            // Same derivation as the page, keyed on the guest's own cookie.
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(TestLogin.SSO_KEY.getBytes(), "HmacSHA256"));
            byte[] k = mac.doFinal("osmosis-admin-csrf".getBytes());
            mac.init(new javax.crypto.spec.SecretKeySpec(k, "HmacSHA256"));
            return java.util.HexFormat.of().formatHex(mac.doFinal(c.getValue().getBytes()));
        }
    }
}
