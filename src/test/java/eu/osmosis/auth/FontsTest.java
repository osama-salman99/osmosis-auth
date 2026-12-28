package eu.osmosis.auth;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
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

/** The sign-in pages load their font from here, never from Google, and the font file caches for a year. */
@SpringBootTest
@AutoConfigureMockMvc
class FontsTest {

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    InviteStore invites;

    @Test
    void thePagesAskNoOneElseForFonts() throws Exception {
        for (String path : new String[] {"/", "/signup", "/signup?invite=" + invites.make(Accounts.now())}) {
            mvc.perform(get(path)).andExpect(status().isOk())
                    .andExpect(content().string(not(containsString("fonts.googleapis.com"))))
                    .andExpect(content().string(containsString("/fonts/manrope-v23-latin.woff2")));
        }
    }

    @Test
    void theFontCachesForAYearAndLoadsOnOtherHosts() throws Exception {
        mvc.perform(get("/fonts/manrope-v23-latin.woff2").header("Origin", "https://coder.example.test"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", containsString("immutable")))
                .andExpect(header().string("Access-Control-Allow-Origin", "*"));
    }
}
