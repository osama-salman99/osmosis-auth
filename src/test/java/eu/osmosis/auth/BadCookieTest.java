package eu.osmosis.auth;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;

/**
 * A cookie with a broken percent sign ("%zz") is just a cookie that signs nobody in. It must get
 * the same answer as a missing one, never a 500: the login check in front of every app (and
 * Coder) asks /verify, so an error there reads as an outage rather than a sign-in page.
 */
@SpringBootTest
@AutoConfigureMockMvc
class BadCookieTest {

    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;

    static final Cookie[] BROKEN = {
            new Cookie(SsoCookie.NAME, "%zz"),
            new Cookie(KnownDevice.NAME, "%zz"),
            new Cookie(KnownDevice.USER_NAME, "%"),
    };

    @Test
    void meSaysNobody() throws Exception {
        mvc.perform(get("/api/me").cookie(BROKEN)).andExpect(status().isUnauthorized());
    }

    @Test
    void verifySendsToSignIn() throws Exception {
        mvc.perform(get("/verify").cookie(BROKEN)
                        .header("X-Forwarded-Proto", "https")
                        .header("X-Forwarded-Host", "cart.example.test")
                        .header("X-Forwarded-Uri", "/"))
                .andExpect(status().isFound());
    }

    @Test
    void adminRefuses() throws Exception {
        mvc.perform(AdminDashboardTest.onAdmin(get("/api/users")).cookie(BROKEN)).andExpect(status().isUnauthorized());
        mvc.perform(AdminDashboardTest.onAdmin(get("/")).cookie(BROKEN)).andExpect(status().isFound());
    }

    @Test
    void loginFormStillAnswers() throws Exception {
        mvc.perform(post("/login").cookie(BROKEN).param("username", "nobody").param("password", "wrong")
                        .header("Sec-Fetch-Site", "same-origin"))
                .andExpect(status().is(org.hamcrest.Matchers.lessThan(500)));
    }
}
