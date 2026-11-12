package eu.osmosis.auth;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * Only the login page may send the sign-in form. A sign-in forged from another site could put the
 * visitor's browser into someone else's account, or guess passwords from the visitor's address, so it
 * is refused before any password is checked. A request with neither
 * header is not a browser and is still answered.
 */
@SpringBootTest
@AutoConfigureMockMvc
class LoginCrossSiteTest {

    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;

    private static MockHttpServletRequestBuilder signIn() {
        return post("/login")
                .param("username", TestLogin.USERNAME)
                .param("password", TestLogin.PASSWORD)
                .param("next", "https://app.example.test/");
    }

    @Test
    void aSignInFromAnotherSiteIsRefused() throws Exception {
        mvc.perform(signIn().header("Sec-Fetch-Site", "cross-site").header("Origin", "https://evil.example"))
                .andExpect(status().isForbidden())
                .andExpect(cookie().doesNotExist(SsoCookie.NAME));
    }

    @Test
    void aSignInFromASiblingSiteIsRefused() throws Exception {
        mvc.perform(signIn().header("Sec-Fetch-Site", "same-site").header("Origin", "https://app.example.test"))
                .andExpect(status().isForbidden())
                .andExpect(cookie().doesNotExist(SsoCookie.NAME));
    }

    @Test
    void aForeignOriginWithoutFetchSiteIsRefused() throws Exception {
        mvc.perform(signIn().header("Origin", "https://evil.example"))
                .andExpect(status().isForbidden())
                .andExpect(cookie().doesNotExist(SsoCookie.NAME));
    }

    @Test
    void aNullOriginIsRefused() throws Exception {
        mvc.perform(signIn().header("Origin", "null"))
                .andExpect(status().isForbidden())
                .andExpect(cookie().doesNotExist(SsoCookie.NAME));
    }

    @Test
    void theLoginPageItselfStillSignsIn() throws Exception {
        mvc.perform(signIn().header("Sec-Fetch-Site", "same-origin").header("Origin", "https://auth.example.test"))
                .andExpect(redirectedUrl("https://app.example.test/"))
                .andExpect(cookie().exists(SsoCookie.NAME));
    }

    @Test
    void aClientThatIsNoBrowserStillSignsIn() throws Exception {
        mvc.perform(signIn())
                .andExpect(redirectedUrl("https://app.example.test/"))
                .andExpect(cookie().exists(SsoCookie.NAME));
    }
}
