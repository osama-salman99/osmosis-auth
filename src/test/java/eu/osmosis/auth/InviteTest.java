package eu.osmosis.auth;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Nobody asks for an account without an invite; each works once, for a week, and only the owner makes them. */
@SpringBootTest
@AutoConfigureMockMvc
class InviteTest {

    static final String PW = "a long enough password";
    static final AtomicInteger ADDRESS = new AtomicInteger();

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
        r.add("osmosis.auth.signup.per-day", () -> "1000");   // the tests here share one service
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    UserStore store;
    @Autowired
    InviteStore invites;
    @Autowired
    AdminController admin;
    @Autowired
    JdbcClient jdbc;
    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    @BeforeEach
    void accounts() {
        Accounts.removeAll(store);
    }

    /** From an address of its own, so the hourly limit stays out of it. */
    static MockHttpServletRequestBuilder signup(String invite, String name) {
        return SignupTest.signup(invite, "203.0.113." + ADDRESS.incrementAndGet(), name, PW, PW);
    }

    String invite() {
        return invites.make(Accounts.now());
    }

    boolean open(String invite) {
        return invites.open(invite, Accounts.now());
    }

    @Test
    void withoutAnInviteThereIsNoFormAndNoAccount() throws Exception {
        mvc.perform(get("/signup").param("next", "https://notes.example.test/")).andExpect(status().isOk())
                .andExpect(content().string(containsString("Invite only")))
                .andExpect(content().string(containsString("Back to sign in")))
                .andExpect(content().string(not(containsString("<form"))));
        mvc.perform(signup("", "nobody")).andExpect(status().isForbidden())
                .andExpect(content().string(containsString("Invite only")));
        assertTrue(store.all().isEmpty());
    }

    @Test
    void anInventedInviteIsRefusedAndNeverRepeatedOnThePage() throws Exception {
        for (String bad : new String[] {"A".repeat(22), "short", "A".repeat(23), "\"><script>alert(1)</script>", " "}) {
            mvc.perform(get("/signup").param("invite", bad)).andExpect(status().isGone())
                    .andExpect(content().string(containsString("This link is used or too old")))
                    .andExpect(content().string(not(containsString("<form"))))
                    .andExpect(content().string(not(containsString("alert(1)"))));
            mvc.perform(signup(bad, "nobody")).andExpect(status().isGone());
        }
        assertTrue(store.all().isEmpty());
    }

    @Test
    void anInviteWorksOnce() throws Exception {
        String invite = invite();
        mvc.perform(signup(invite, "first")).andExpect(status().isOk())
                .andExpect(content().string(containsString("Request sent")));
        mvc.perform(signup(invite, "second")).andExpect(status().isGone());
        mvc.perform(get("/signup").param("invite", invite)).andExpect(status().isGone());
        assertTrue(store.find("first").isPresent());
        assertTrue(store.find("second").isEmpty());
    }

    @Test
    void anInviteRunsOutAfterAWeek() {
        long now = Accounts.now();
        String invite = invites.make(now);
        long week = 7 * 24 * 3600;
        assertTrue(invites.open(invite, now + week - 1));
        assertFalse(invites.open(invite, now + week));
        assertEquals(Optional.empty(), invites.use(invite, now + week, () -> {
            throw new AssertionError("done with an invite that ran out");
        }));
        // Making the next one clears it away.
        invites.make(now + week);
        assertEquals(0, rows(invite));
    }

    int rows(String invite) {
        return jdbc.sql("SELECT COUNT(*) FROM signup_invites WHERE invite_hash = ?")
                .param(InviteStore.hash(invite)).query(Integer.class).single();
    }

    @Test
    void theDatabaseHoldsNoWorkingLink() {
        String invite = invite();
        assertEquals(1, rows(invite));
        assertEquals(0, jdbc.sql("SELECT COUNT(*) FROM signup_invites WHERE invite_hash = ?")
                .param(invite).query(Integer.class).single());
    }

    @Test
    void lookingAtTheLinkDoesNotUseItUp() throws Exception {
        String invite = invite();
        for (int i = 0; i < 3; i++) {
            mvc.perform(get("/signup").param("invite", invite)).andExpect(status().isOk())
                    .andExpect(content().string(containsString("name=\"invite\" value=\"" + invite + "\"")));
        }
        mvc.perform(signup(invite, "looker")).andExpect(status().isOk());
    }

    @Test
    void aRefusedFormLeavesTheInviteGood() throws Exception {
        String invite = invite();
        mvc.perform(signup(invite, "a b")).andExpect(status().isBadRequest())
                .andExpect(content().string(containsString("name=\"invite\" value=\"" + invite + "\"")));
        mvc.perform(SignupTest.signup(invite, "203.0.113.250", "typo", PW, "another password")).andExpect(status().isBadRequest());
        mvc.perform(SignupTest.signup(invite, "203.0.113.250", "typo", "short", "short")).andExpect(status().isBadRequest());
        for (int i = 0; i < 5; i++) {
            mvc.perform(SignupTest.signup(invites, "203.0.113.251", "crowd" + i)).andExpect(status().isOk());
        }
        mvc.perform(SignupTest.signup(invite, "203.0.113.251", "typo", PW, PW)).andExpect(status().isTooManyRequests());
        assertTrue(open(invite));
        mvc.perform(signup(invite, "typo")).andExpect(status().isOk());
    }

    /** An invite that survived a taken name would tell whoever holds it that the name exists. */
    @Test
    void aTakenOrReservedNameUsesTheInviteUpLikeAFreeOne() throws Exception {
        for (String name : new String[] {"someone", "someone", "admin", TestLogin.USERNAME}) {
            String invite = invite();
            mvc.perform(signup(invite, name)).andExpect(status().isOk());
            assertFalse(open(invite), name);
        }
        assertEquals(1, store.all().size());
    }

    @Test
    void tenAtOnceWithOneInviteMakeOneAccount() throws Exception {
        String invite = invite();
        List<Callable<Integer>> asks = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            String name = "racer" + i;
            asks.add(() -> mvc.perform(signup(invite, name)).andReturn().getResponse().getStatus());
        }
        int ok = 0;
        try (ExecutorService pool = Executors.newFixedThreadPool(10)) {
            for (Future<Integer> f : pool.invokeAll(asks)) if (f.get() == 200) ok++;
        }
        assertEquals(1, ok);
        assertEquals(1, store.all().size());
    }

    @Test
    void anAccountThatCouldNotBeMadeLeavesTheInviteGood() {
        String invite = invite();
        assertThrows(UserStore.Unavailable.class, () -> invites.use(invite, Accounts.now(), () -> {
            throw new UserStore.Unavailable("create");
        }));
        assertTrue(open(invite));
    }

    static MockHttpServletRequestBuilder ask(Cookie c) {
        return AdminDashboardTest.onAdmin(post("/api/invites")).cookie(c);
    }

    @Test
    void theOwnerMakesALinkThatWorks() throws Exception {
        Cookie owner = Accounts.owner();
        String token = admin.csrfToken(owner.getValue());
        List<String> made = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            String body = mvc.perform(ask(owner).header("Origin", AdminDashboardTest.ADMIN_ORIGIN)
                            .header(AdminController.CSRF_HEADER, token))
                    .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
            Matcher m = Pattern.compile("\\{\"url\":\"https://auth\\.example\\.test/signup\\?invite=([A-Za-z0-9_-]{22})\"}").matcher(body);
            assertTrue(m.matches(), body);
            made.add(m.group(1));
        }
        assertNotEquals(made.get(0), made.get(1));
        mvc.perform(signup(made.get(0), "guesty")).andExpect(status().isOk());
        assertTrue(open(made.get(1)));
    }

    @Test
    void nobodyElseMakesOne() throws Exception {
        Accounts.addBcrypt(store, "guestie", PW, "guest");
        int before = jdbc.sql("SELECT COUNT(*) FROM signup_invites").query(Integer.class).single();
        Cookie owner = Accounts.owner(), guest = Accounts.user("guestie");
        String token = admin.csrfToken(owner.getValue());
        mvc.perform(AdminDashboardTest.onAdmin(post("/api/invites")).header("Origin", AdminDashboardTest.ADMIN_ORIGIN))
                .andExpect(status().isUnauthorized());
        mvc.perform(ask(guest).header("Origin", AdminDashboardTest.ADMIN_ORIGIN)
                        .header(AdminController.CSRF_HEADER, admin.csrfToken(guest.getValue())))
                .andExpect(status().isForbidden());
        // The owner, but not from this page.
        mvc.perform(ask(owner).header(AdminController.CSRF_HEADER, token)).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("csrf"));
        mvc.perform(ask(owner).header(AdminController.CSRF_HEADER, token).header("Origin", "https://evil.example"))
                .andExpect(status().isForbidden());
        mvc.perform(ask(owner).header("Origin", AdminDashboardTest.ADMIN_ORIGIN)).andExpect(status().isForbidden());
        // Nor on the login's own host.
        mvc.perform(AdminDashboardTest.onAuth(post("/api/invites")).cookie(owner)
                        .header("Origin", AdminDashboardTest.ADMIN_ORIGIN).header(AdminController.CSRF_HEADER, token))
                .andExpect(status().isNotFound());
        assertEquals(before, jdbc.sql("SELECT COUNT(*) FROM signup_invites").query(Integer.class).single());
    }
}
