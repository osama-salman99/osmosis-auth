package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.model;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * The login run under someone else's domain (OSMOSIS_AUTH_DOMAIN=example.org). The cookie must be
 * shared with that domain's hosts, and ?next must accept them and refuse everything else —
 * including example.test, which is somebody else's site from there.
 */
@SpringBootTest(properties = "osmosis.auth.domain=example.org")
@AutoConfigureMockMvc
class CustomDomainLoginTest {

    // Cheap Argon2id: these tests sign in many times and are not about the hash cost.
    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;

    @Test
    void keepsNextForHostsUnderTheDomain() throws Exception {
        mvc.perform(get("/").param("next", "https://app.example.org/x?y=1"))
                .andExpect(status().isOk())
                .andExpect(model().attribute("next", "https://app.example.org/x?y=1"))
                .andExpect(content().string(containsString("Sign in to App")));
    }

    @Test
    void leadsWithTheDestinationsOwnLogoFromItsHostOnly() throws Exception {
        mvc.perform(get("/").param("next", "https://app.example.org:8443/x?y=1#z"))
                .andExpect(status().isOk())
                .andExpect(model().attribute("goingToIcon", "https://app.example.org:8443/favicon.svg"));
        // A name in front of the host is refused as a destination, so the logo is the home page's.
        mvc.perform(get("/").param("next", "https://someone@app.example.org:8443/x"))
                .andExpect(status().isOk())
                .andExpect(model().attribute("next", "https://example.org/"))
                .andExpect(model().attribute("goingToIcon", "https://example.org/favicon.svg"));
        mvc.perform(get("/"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString(">Sign in</h1>")));
    }

    // The page asks for the logo in the look it is in, already decided, and never leaves that to the picture.
    @Test
    void asksForTheLogoInThePagesOwnLook() throws Exception {
        for (String[] app : new String[][] {
                {"https://notes.example.org/x", "notes"}, {"https://orders.example.org/", "orders-app"},
                {"https://admin.example.org/", "admin"}, {"https://example.org/", "osmosis-index"}}) {
            String copy = "https://health.example.org/icons/" + app[1] + ".svg?look=";
            mvc.perform(get("/").param("next", app[0])).andExpect(status().isOk())
                    .andExpect(content().string(containsString("srcset=\"" + copy + "dark\"")))
                    .andExpect(content().string(containsString("src=\"" + copy + "light\"")))
                    .andExpect(content().string(containsString("href=\"" + copy + "dark\"")))
                    .andExpect(content().string(containsString("href=\"" + copy + "light\"")));
        }
        // Health keeps no copy of these: the app's own file, as before.
        for (String own : new String[] {"https://coder.example.org", "https://a.b.example.org"}) {
            mvc.perform(get("/").param("next", own + "/")).andExpect(status().isOk())
                    .andExpect(content().string(containsString("src=\"" + own + "/favicon.svg\"")))
                    .andExpect(content().string(org.hamcrest.Matchers.not(containsString("look="))));
        }
    }

    @Test
    void refusesNextAnywhereElse() throws Exception {
        mvc.perform(get("/").param("next", "https://example.test/"))
                .andExpect(model().attribute("next", "https://example.org/"));
        mvc.perform(get("/").param("next", "https://example.org.evil.com/"))
                .andExpect(model().attribute("next", "https://example.org/"));
        mvc.perform(get("/"))
                .andExpect(model().attribute("next", "https://example.org/"));
    }

    @Test
    void loginSharesTheCookieWithEveryHostUnderTheDomain() throws Exception {
        mvc.perform(post("/login")
                        .param("username", TestLogin.USERNAME)
                        .param("password", TestLogin.PASSWORD)
                        .param("next", "https://app.example.org/x"))
                .andExpect(redirectedUrl("https://app.example.org/x"))
                .andExpect(cookie().domain(SsoCookie.NAME, ".example.org"))
                .andExpect(cookie().maxAge(SsoCookie.NAME, SsoCookie.MAX_AGE_SECONDS))
                .andExpect(cookie().httpOnly(SsoCookie.NAME, true));
    }

    @Test
    void logoutClearsTheCookieOnTheSameDomain() throws Exception {
        mvc.perform(get("/logout"))
                .andExpect(redirectedUrl("/?next=https%3A%2F%2Fexample.org%2F"))
                .andExpect(cookie().maxAge(SsoCookie.NAME, 0))
                .andExpect(cookie().domain(SsoCookie.NAME, ".example.org"));
    }
}
