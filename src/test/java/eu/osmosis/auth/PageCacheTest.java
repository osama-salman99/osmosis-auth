package eu.osmosis.auth;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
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
    @Autowired
    InviteStore invites;

    @Test
    void theSignInPagesStylesheetIsKeptOnlyWithTheReleaseInItsAddress() throws Exception {
        for (String page : new String[] {"/", "/signup", "/signup?invite=" + invites.make(Accounts.now())}) {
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
        // The other icons are left as they were.
        mvc.perform(AdminDashboardTest.onAdmin(get("/apple-touch-icon.png"))).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", containsString("public")));
    }

    /** The sign-in and sign-up pages, and a refused sign-in, are never kept: each carries a one-time form. */
    @Test
    void theSignInPagesAreNeverKept() throws Exception {
        for (String page : new String[] {"/", "/signup", "/signup?invite=" + invites.make(Accounts.now())}) {
            mvc.perform(AdminDashboardTest.onAuth(get(page))).andExpect(status().isOk())
                    .andExpect(header().string("Cache-Control", "no-store"));
        }
        mvc.perform(AdminDashboardTest.onAuth(get("/login"))).andExpect(status().isSeeOther())
                .andExpect(header().string("Cache-Control", "no-store"));
        mvc.perform(AdminDashboardTest.onAuth(post("/login")).param("username", "tester").param("password", "wrong")
                        .header("Origin", "https://auth.example.test"))
                .andExpect(header().string("Cache-Control", "no-store"));
        // Answers that choose their own keep it.
        mvc.perform(AdminDashboardTest.onAdmin(get("/")).cookie(Accounts.owner())).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "private, no-cache"));
        mvc.perform(AdminDashboardTest.onAuth(get("/brand.css?v=v9"))).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", KEEP));
    }

    /**
     * The logo: kept for a year with the release in its address, which every page uses. The launcher shows Admin's
     * logo as its tile from the bare address, which is used from the phone's copy at once and checked in the background,
     * never stored by Cloudflare.
     */
    @Test
    void theLogoIsKeptWithTheReleaseAndRefreshedInTheBackgroundWithout() throws Exception {
        mvc.perform(AdminDashboardTest.onAdmin(get("/")).cookie(Accounts.owner())).andExpect(status().isOk())
                .andExpect(content().string(containsString("/favicon.svg?v=")))
                .andExpect(content().string(org.hamcrest.Matchers.not(containsString("\"/favicon.svg\""))));
        for (String page : new String[] {"/", "/signup", "/signup?invite=" + invites.make(Accounts.now())}) {
            mvc.perform(AdminDashboardTest.onAuth(get(page))).andExpect(status().isOk())
                    .andExpect(content().string(containsString("/favicon.svg?v=")));
        }
        String refresh = "private, max-age=0, stale-while-revalidate=2592000";
        mvc.perform(AdminDashboardTest.onAdmin(get("/favicon.svg?v=v9"))).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", KEEP));
        mvc.perform(AdminDashboardTest.onAuth(get("/favicon.svg?v=v9"))).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", KEEP));
        mvc.perform(AdminDashboardTest.onAdmin(get("/favicon.svg"))).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", refresh));
        mvc.perform(AdminDashboardTest.onAuth(get("/favicon.svg"))).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", refresh));
    }

    /** Admin's logo is drawn in the page itself, which paints it right for its look; a picture picked for itself. */
    @Test
    void adminsLogoIsPartOfThePage() throws Exception {
        mvc.perform(AdminDashboardTest.onAdmin(get("/")).cookie(Accounts.owner())).andExpect(status().isOk())
                .andExpect(content().string(containsString("<svg class=\"logo\" aria-hidden=\"true\"")))
                .andExpect(content().string(containsString("@media (prefers-color-scheme:dark){.i{color:")))
                .andExpect(content().string(org.hamcrest.Matchers.not(containsString("<img src=\"/favicon.svg"))));
    }
}
