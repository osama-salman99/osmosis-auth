package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Every page says which scripts may run, and every script it holds is one of them. */
@SpringBootTest
@AutoConfigureMockMvc
class PagePolicyTest {

    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    InviteStore invites;
    @Autowired
    UserStore store;

    @BeforeEach
    void accounts() {
        Accounts.removeAll(store);
        Accounts.addBcrypt(store, "guestie", "unused here", "guest");
    }

    /** Checks one page and gives back its one-time word. */
    String check(String what, MockHttpServletRequestBuilder ask) throws Exception {
        MockHttpServletResponse r = mvc.perform(ask).andReturn().getResponse();
        String csp = r.getHeader("Content-Security-Policy"), page = r.getContentAsString();
        assertNotNull(csp, what + ": no policy");
        assertTrue(page.contains("<script"), what + ": not a page");
        Matcher m = Pattern.compile("script-src 'nonce-([A-Za-z0-9+/]{22})' https://example\\.test;").matcher(csp);
        assertTrue(m.find(), what + ": " + csp);
        assertTrue(csp.startsWith("default-src 'none'; "), what);
        assertTrue(csp.contains("; form-action 'self' https://example.test https://*.example.test;"), what);
        // The shared opening script sends how long the opening took to one of the site's apps.
        assertTrue(csp.contains("; connect-src 'self' https://example.test https://*.example.test;"), what);
        assertTrue(csp.contains("; base-uri 'none';"), what);
        // Scripts a script writes come from the bare domain; every other one carries the word.
        String written = page.replace("document.write('<script src=\"' + osmosisRoot + '/", "");
        Matcher tag = Pattern.compile("<script\\b[^>]*>").matcher(written);
        while (tag.find()) {
            assertTrue(tag.group().contains("nonce=\"" + m.group(1) + "\""), what + ": would not run: " + tag.group());
        }
        assertFalse(Pattern.compile("<[a-z][^>]*\\son[a-z]+=").matcher(page).find(), what + ": a script in an attribute never runs");
        return m.group(1);
    }

    @Test
    void everyPageHoldsOnlyScriptsThatMayRun() throws Exception {
        check("sign in", get("/").param("next", "https://notes.example.test/"));
        check("sign up", get("/signup").param("invite", invites.make(Accounts.now())));
        check("invite only", get("/signup"));
        check("sign out", get("/logout").cookie(Accounts.user("guestie")));
        check("admin", AdminDashboardTest.onAdmin(get("/")).cookie(Accounts.owner()));
        check("no access", AdminDashboardTest.onAdmin(get("/")).cookie(Accounts.user("guestie")).accept(MediaType.TEXT_HTML));
    }

    @Test
    void theWordIsNewEveryTime() throws Exception {
        assertNotEquals(check("first", get("/")), check("second", get("/")));
    }

    @Test
    void aRedirectCarriesNoWordInItsAddress() throws Exception {
        MockHttpServletResponse r = mvc.perform(get("/login")).andReturn().getResponse();
        assertEquals("/", r.getRedirectedUrl());
        assertNull(r.getHeader("Content-Security-Policy"));
    }
}
