package eu.osmosis.auth;

import org.springframework.test.context.bean.override.convention.TestBean;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Caddy's check in front of Coder lets in only those holding coder:*, which today is the owner. */
@SpringBootTest
@AutoConfigureMockMvc
class VerifyPrivilegeTest {

    // Cheap Argon2id: these tests sign in many times and are not about the hash cost.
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

    @BeforeEach
    void accounts() {
        Accounts.removeAll(store);
        Accounts.addBcrypt(store, "guestie", "unused here", "guest");
        Accounts.addBcrypt(store, "waiter", "unused here", null);
    }

    static MockHttpServletRequestBuilder coder(Cookie c) {
        MockHttpServletRequestBuilder b = get("/verify")
                .header("X-Forwarded-Proto", "https")
                .header("X-Forwarded-Host", "coder.example.test")
                .header("X-Forwarded-Uri", "/workspaces");
        return c == null ? b : b.cookie(c);
    }

    @Test
    void theOwnerIsLetIn() throws Exception {
        mvc.perform(coder(Accounts.owner())).andExpect(status().isNoContent());
    }

    @Test
    void nobodySignedInIsSentToTheLogin() throws Exception {
        mvc.perform(coder(null).accept(MediaType.TEXT_HTML))
                .andExpect(redirectedUrl("https://auth.example.test/?next=https%3A%2F%2Fcoder.example.test%2Fworkspaces"));
    }

    @Test
    void aGuestIsToldNoAccess() throws Exception {
        mvc.perform(coder(Accounts.user("guestie")).accept(MediaType.TEXT_HTML))
                .andExpect(status().isForbidden())
                .andExpect(content().string(Matchers.containsString("No access to <span>Coder</span>")))
                .andExpect(content().string(Matchers.containsString(
                        "https://auth.example.test/logout?next=https%3A%2F%2Fcoder.example.test%2Fworkspaces")))
                // Not a dead end: the apps this person can open are one tap away.
                .andExpect(content().string(Matchers.containsString("href=\"https://example.test/\"")));
        mvc.perform(coder(Accounts.user("guestie")).accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isForbidden())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.error").value("no access"));
        mvc.perform(coder(Accounts.user("waiter")).accept(MediaType.TEXT_HTML))
                .andExpect(status().isForbidden());
    }

    @Test
    void cookiesThatNoLongerCountAreTreatedAsNobody() throws Exception {
        Cookie c = Accounts.user("guestie");
        store.signOutEverywhere("guestie", Accounts.now());
        mvc.perform(coder(c)).andExpect(status().isFound());
        // The owner's cookie format, for someone else.
        mvc.perform(coder(new Cookie(SsoCookie.NAME,
                        SsoCookie.mint(TestLogin.SSO_KEY, "guestie", Accounts.now() + 3600))))
                .andExpect(status().isFound());
        // The users' cookie format, claiming to be the owner.
        mvc.perform(coder(new Cookie(SsoCookie.NAME,
                        SsoCookie.mintUser(TestLogin.SSO_KEY, TestLogin.USERNAME, Accounts.now() + 3600))))
                .andExpect(status().isFound());
    }
}
