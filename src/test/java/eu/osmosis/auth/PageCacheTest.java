package eu.osmosis.auth;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * The sign-in pages' and the dashboard's stylesheet is kept by the phone (never by Cloudflare) only when asked
 * for with the release in its address; without it, and the dashboard's manifest, it is never stored, so a
 * release is seen at once. Signed out, the sign-in pages and their stylesheet still load.
 */
@SpringBootTest
@AutoConfigureMockMvc
class PageCacheTest {

    static final String KEEP = "private, max-age=31536000, immutable";

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;

    @Test
    void theSignInPagesStylesheetIsKeptOnlyWithTheReleaseInItsAddress() throws Exception {
        for (String page : new String[] {"/", "/signup"}) {
            mvc.perform(AdminDashboardTest.onAuth(get(page))).andExpect(status().isOk())
                    .andExpect(content().string(containsString("/brand.css?v=")));
        }
        mvc.perform(AdminDashboardTest.onAuth(get("/brand.css?v=v9"))).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", KEEP));
        for (String file : new String[] {"/brand.css", "/brand.css?v="}) {
            mvc.perform(AdminDashboardTest.onAuth(get(file))).andExpect(status().isOk())
                    .andExpect(header().string("Cache-Control", containsString("no-store")));
        }
    }

    @Test
    void theDashboardsStylesheetAndManifestAreNeverPublic() throws Exception {
        mvc.perform(AdminDashboardTest.onAdmin(get("/")).cookie(Accounts.owner())).andExpect(status().isOk())
                .andExpect(content().string(containsString("/brand.css?v=")));
        mvc.perform(AdminDashboardTest.onAdmin(get("/brand.css?v=v9"))).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", KEEP));
        for (String file : new String[] {"/brand.css", "/manifest.json", "/manifest.json?v=v9"}) {
            mvc.perform(AdminDashboardTest.onAdmin(get(file))).andExpect(status().isOk())
                    .andExpect(header().string("Cache-Control", containsString("no-store")));
        }
        // The icons are left as they were.
        mvc.perform(AdminDashboardTest.onAdmin(get("/favicon.svg"))).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", containsString("public")));
    }
}
