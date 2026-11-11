package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.model;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Everything on one machine: the login on one port, the services on others. There is no
 * certificate, so plain http has to work — but only for that exact host — and the cookie must be
 * host-only, because browsers refuse Domain=localhost.
 */
@SpringBootTest(properties = {
        "osmosis.auth.domain=localhost",
        "osmosis.auth.home-url=http://localhost:8080/"})
@AutoConfigureMockMvc
class LocalhostLoginTest {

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
    void keepsNextForAnyPortOnThisHost() throws Exception {
        mvc.perform(get("/").param("next", "http://localhost:8130/"))
                .andExpect(model().attribute("next", "http://localhost:8130/"));
    }

    @Test
    void goesHomeWhenNextIsMissingOrForeign() throws Exception {
        mvc.perform(get("/"))
                .andExpect(model().attribute("next", "http://localhost:8080/"));
        mvc.perform(get("/").param("next", "http://evil.com/"))
                .andExpect(model().attribute("next", "http://localhost:8080/"));
    }

    @Test
    void loginSetsAHostOnlyCookie() throws Exception {
        mvc.perform(post("/login")
                        .param("username", TestLogin.USERNAME)
                        .param("password", TestLogin.PASSWORD)
                        .param("next", "http://localhost:8130/"))
                .andExpect(redirectedUrl("http://localhost:8130/"))
                .andExpect(cookie().exists(SsoCookie.NAME))
                .andExpect(cookie().domain(SsoCookie.NAME, (String) null));
    }
}
