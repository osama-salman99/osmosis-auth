package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;

/** Rights by name: for the apps on this machine only, and never a way to find out which names exist. */
@SpringBootTest
@AutoConfigureMockMvc
class RightsTest {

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

    private String rights(String user) throws Exception {
        return mvc.perform(get("/internal/rights").param("user", user).header("Host", "127.0.0.1"))
                .andExpect(status().isOk()).andExpect(header().string("Cache-Control", "no-store"))
                .andReturn().getResponse().getContentAsString();
    }

    @Test
    void theOwnerReachesEverythingAndAGuestTheirRole() throws Exception {
        assertEquals("{\"user\":\"tester\",\"owner\":true,\"privileges\":[\"*\"],\"since\":0}", rights("tester"));
        long since = store.find("guestie").orElseThrow().createdAt();
        assertEquals("{\"user\":\"guestie\",\"owner\":false,\"privileges\":[\"notes:view\"],\"since\":" + since + "}", rights("guestie"));
    }

    @Test
    void signingOutEverywhereMovesTheMomentAndLosingTheRoleEmptiesIt() throws Exception {
        long now = Accounts.now();
        store.signOutEverywhere("guestie", now);
        Accounts.give(store, "guestie");
        assertEquals("{\"user\":\"guestie\",\"owner\":false,\"privileges\":[],\"since\":" + now + "}", rights("guestie"));
    }

    @Test
    void aNameWithoutAnAccountLooksLikeOneWithoutRights() throws Exception {
        assertEquals("{\"user\":\"nobody\",\"owner\":false,\"privileges\":[],\"since\":0}", rights("nobody"));
    }

    @Test
    void theSitesVisitorsReachDoNotHaveIt() throws Exception {
        for (String host : new String[] {"auth.example.test", "admin.example.test", "example.test"}) {
            mvc.perform(get("/internal/rights").param("user", "guestie")
                            .header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", host))
                    .andExpect(status().isNotFound());
        }
    }
}
