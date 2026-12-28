package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * Whoever was invited may ask for an account, here with a new invite each time (InviteTest has the rest); it waits for the owner with no role and no cookie, the owner gets
 * a push that names nobody, and only this page may send the form.
 */
@SpringBootTest
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class SignupTest {

    // Stands in for vps-health's /notify: every body it is sent.
    static final BlockingQueue<String> PUSHES = new LinkedBlockingQueue<>();
    static final HttpServer SINK;
    static {
        try {
            SINK = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        SINK.createContext("/notify", ex -> {
            PUSHES.add(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        SINK.start();
    }

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
        r.add("osmosis.auth.notify-url", () -> "http://127.0.0.1:" + SINK.getAddress().getPort() + "/notify");
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    UserStore store;
    @Autowired
    InviteStore invites;
    // A busy hash gives up after 200 ms, for the test that holds both slots.
    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswordsQuickBusy")
    Passwords passwords;

    @BeforeEach
    void clear() {
        PUSHES.clear();
    }

    static MockHttpServletRequestBuilder signup(String invite, String ip, String name, String password, String confirm) {
        return post("/signup")
                .param("invite", invite)
                .with(req -> {
                    req.setRemoteAddr(ip);
                    return req;
                })
                .header("Origin", "https://auth.example.test")
                .header("Sec-Fetch-Site", "same-origin")
                .param("username", name)
                .param("password", password)
                .param("confirm", confirm);
    }

    static MockHttpServletRequestBuilder signup(InviteStore invites, String ip, String name) {
        return signup(invites.make(Accounts.now()), ip, name, "a long enough password", "a long enough password");
    }

    MockHttpServletRequestBuilder signup(String ip, String name, String password, String confirm) {
        return signup(invites.make(Accounts.now()), ip, name, password, confirm);
    }

    MockHttpServletRequestBuilder signup(String ip, String name) {
        return signup(invites, ip, name);
    }

    @Test
    void theLoginPageLinksToTheSignUpPage() throws Exception {
        mvc.perform(get("/").param("next", "https://notes.example.test/"))
                .andExpect(status().isOk())
                .andExpect(content().string(Matchers.matchesPattern(
                        "(?s).*href=\"/signup\\?next=https(:|%3A)(//|%2F%2F)notes\\.example\\.test.*")));
        mvc.perform(get("/signup").param("invite", invites.make(Accounts.now())))
                .andExpect(status().isOk())
                .andExpect(content().string(Matchers.containsString("Ask for access")));
    }

    @Test
    void bothFormsCanShowTheirPasswordsAndNameWhereTheyLead() throws Exception {
        mvc.perform(get("/").param("next", "https://notes.example.test/"))
                .andExpect(content().string(Matchers.containsString("aria-controls=\"p\"")))
                .andExpect(content().string(Matchers.containsString("Sign in to Notes")))
                .andExpect(content().string(Matchers.containsString("data-own=\"https://notes.example.test/favicon.svg\"")))
                .andExpect(content().string(Matchers.containsString("data-busy=")));
        mvc.perform(get("/signup").param("invite", invites.make(Accounts.now())))
                .andExpect(content().string(Matchers.containsString("aria-controls=\"p\"")))
                .andExpect(content().string(Matchers.containsString("aria-controls=\"c\"")))
                .andExpect(content().string(Matchers.containsString("form.setAttribute('aria-busy'")));
    }

    @Test
    void aSignUpWaitsForTheOwnerWithNoCookie() throws Exception {
        MvcResult r = mvc.perform(signup("192.0.2.1", "Alice.B", "s3cret-enough", "s3cret-enough"))
                .andExpect(status().isOk())
                .andExpect(content().string(Matchers.containsString("Request sent")))
                // A reload asks for the sign-in page instead of sending the form (and password) again.
                .andExpect(content().string(Matchers.containsString("history.replaceState(history.state, '', ")))
                .andReturn();
        assertTrue(r.getResponse().getHeaders("Set-Cookie").isEmpty(), "no cookie of any kind");

        UserStore.User u = store.find("alice.b").orElseThrow(); // kept lower-case
        assertTrue(u.roles().isEmpty(), "no role until the owner gives one");
        assertNull(u.lastSignIn());
        assertEquals(u.createdAt(), u.sessionsValidAfter());
        // Argon2id; the full cost (m=65536,t=3,p=4) is checked by HashUpgradeTest against the real bean.
        assertTrue(u.passwordHash().startsWith("$argon2id$v=19$"));
        assertTrue(passwords.matches("s3cret-enough", u.passwordHash()));

        String push = PUSHES.poll(5, TimeUnit.SECONDS);
        assertEquals("{\"title\":\"New sign-up\",\"message\":\"Someone is waiting for access\","
                + "\"url\":\"https://admin.example.test/\"}", push);
        assertFalse(push.toLowerCase().contains("alice"), "the push never names anyone");
    }

    @Test
    void aFormFromAnywhereElseIsRefused() throws Exception {
        String pw = "a long enough password";
        String invite = invites.make(Accounts.now());   // a good one, so only where the form came from is wrong
        // No Origin and no Sec-Fetch-Site at all.
        mvc.perform(post("/signup").param("invite", invite).param("username", "mallory").param("password", pw).param("confirm", pw))
                .andExpect(status().isForbidden());
        mvc.perform(post("/signup").header("Sec-Fetch-Site", "cross-site")
                        .param("invite", invite).param("username", "mallory").param("password", pw).param("confirm", pw))
                .andExpect(status().isForbidden());
        mvc.perform(post("/signup").header("Sec-Fetch-Site", "same-site")
                        .header("Origin", "https://notes.example.test")
                        .param("invite", invite).param("username", "mallory").param("password", pw).param("confirm", pw))
                .andExpect(status().isForbidden());
        for (String origin : new String[] {"https://evil.example", "https://auth.example.test.evil.example", "null"}) {
            mvc.perform(post("/signup").header("Origin", origin)
                            .param("invite", invite).param("username", "mallory").param("password", pw).param("confirm", pw))
                    .andExpect(status().isForbidden());
        }
        assertTrue(store.find("mallory").isEmpty());
        assertTrue(invites.open(invite, Accounts.now()), "used up by a form from elsewhere");
        assertNull(PUSHES.poll(300, TimeUnit.MILLISECONDS));
    }

    @Test
    void namesAndPasswordsAreChecked() throws Exception {
        String ip = "192.0.2.2";
        for (String bad : new String[] {"ab", "-abc", ".abc", "a b c", "ab/c", "abc!", "a".repeat(33), "élan", ""}) {
            mvc.perform(signup(ip, bad)).andExpect(status().isBadRequest());
        }
        mvc.perform(signup(ip, "bob", "short", "short")).andExpect(status().isBadRequest());
        mvc.perform(signup(ip, "bob", "x".repeat(129), "x".repeat(129))).andExpect(status().isBadRequest());
        mvc.perform(signup(ip, "bob", "a long enough password", "a different one"))
                .andExpect(status().isBadRequest());
        // Reserved names and the owner's own are answered like any other, and nothing is made (each from
        // its own address: they count against the hourly limit like any other name).
        int n = 10;
        for (String reserved : new String[] {"admin", "osmosis", "root", "guest", TestLogin.USERNAME, "TESTER"}) {
            mvc.perform(signup("192.0.2." + n++, reserved)).andExpect(status().isOk());
        }
        assertTrue(store.all().isEmpty(), "nothing was stored");

        mvc.perform(signup(ip, "a.b_c-9")).andExpect(status().isOk());
        mvc.perform(signup("192.0.2.3", "A.B_C-9")).andExpect(status().isOk());
        assertEquals(1, store.all().size());
    }

    @Test
    void theOwnersNameCountsAgainstTheHourlyLimitLikeATakenName() throws Exception {
        // Answered without limit, or at once, it would give the owner's login name away to anyone trying names.
        for (int i = 0; i < 5; i++) {
            mvc.perform(signup("192.0.2.40", TestLogin.USERNAME)).andExpect(status().isOk());
        }
        mvc.perform(signup("192.0.2.40", TestLogin.USERNAME)).andExpect(status().isTooManyRequests());
        mvc.perform(signup("192.0.2.40", "someone-new")).andExpect(status().isTooManyRequests());
        assertTrue(store.all().isEmpty(), "nothing was stored");
    }

    @Test
    void theOwnersNamePaysTheFullHashLikeATakenName() throws Exception {
        // With both hash slots held, a name that is hashed waits and is turned away as busy; one
        // answered before the hash would still come back as taken, at once.
        passwords.holdAllSlots();
        try {
            mvc.perform(signup("192.0.2.41", TestLogin.USERNAME)).andExpect(status().isServiceUnavailable());
        } finally {
            passwords.releaseAllSlots();
        }
    }

    /** The page a sign-up is answered with, with the one thing that may differ taken out: the person's code. */
    private String answer(String ip, String name) throws Exception {
        MvcResult r = mvc.perform(signup(ip, name)).andReturn();
        String page = r.getResponse().getContentAsString();
        assertTrue(page.matches("(?s).*<p class=\"code\">\\d{3} \\d{3}</p>.*"), "no code on the page");
        return r.getResponse().getStatus() + " " + r.getResponse().getHeaderNames() + " "
                + page.replaceAll("<p class=\"code\">[^<]*</p>", "").replaceAll("nonce=\"[^\"]*\"", "");
    }

    @Test
    void aTakenOrReservedNameGetsTheVeryAnswerAFreeOneGets() throws Exception {
        String free = answer("192.0.2.50", "someone");
        assertEquals(free, answer("192.0.2.51", "someone"), "a taken name reads differently");
        assertEquals(free, answer("192.0.2.52", "admin"), "a reserved name reads differently");
        assertEquals(free, answer("192.0.2.53", TestLogin.USERNAME), "the owner's name reads differently");
        assertEquals(1, store.all().size());
        // The owner hears of the one that was made and of nothing else.
        assertNotNull(PUSHES.poll(5, TimeUnit.SECONDS));
        assertNull(PUSHES.poll(300, TimeUnit.MILLISECONDS));
    }

    @Test
    void theCodeShownIsTheOneTheOwnerSeesAndASquatterHasAnother() throws Exception {
        MvcResult r = mvc.perform(signup("192.0.2.54", "sam", "the real sam's password", "the real sam's password"))
                .andReturn();
        String kept = store.find("sam").orElseThrow().signupCode();
        String shown = kept.substring(0, 3) + " " + kept.substring(3);
        assertTrue(r.getResponse().getContentAsString().contains("<p class=\"code\">" + shown + "</p>"));
        // Asking again with the same password shows the same code; anyone else gets a different one.
        mvc.perform(signup("192.0.2.54", "sam", "the real sam's password", "the real sam's password"))
                .andExpect(content().string(Matchers.containsString(">" + shown + "<")));
        mvc.perform(signup("192.0.2.55", "sam", "somebody else's one", "somebody else's one"))
                .andExpect(content().string(Matchers.not(Matchers.containsString(">" + shown + "<"))));
        assertEquals(kept, store.find("sam").orElseThrow().signupCode(), "asking again changed the kept code");
    }

    @Test
    void fiveAnHourFromOneAddress() throws Exception {
        for (int i = 0; i < 5; i++) {
            mvc.perform(signup("192.0.2.4", "person" + i)).andExpect(status().isOk());
        }
        mvc.perform(signup("192.0.2.4", "person5")).andExpect(status().isTooManyRequests());
        assertTrue(store.find("person5").isEmpty());
        mvc.perform(signup("192.0.2.5", "person5")).andExpect(status().isOk());
    }

    @Test
    void theOwnerStillSignsInAsTheOwnerAfterSomeoneSignsUp() throws Exception {
        mvc.perform(signup("192.0.2.6", "carol")).andExpect(status().isOk());
        MvcResult r = mvc.perform(post("/login").param("username", TestLogin.USERNAME)
                        .param("password", TestLogin.PASSWORD))
                .andExpect(status().is3xxRedirection()).andReturn();
        String cookie = Accounts.ssoSet(r);
        assertNotNull(cookie);
        assertTrue(SsoCookie.validate(TestLogin.SSO_KEY, TestLogin.USERNAME, cookie, Accounts.now()).owner());
    }
}
