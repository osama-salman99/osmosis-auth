package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Locale;
import java.util.UUID;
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
        return ask("user", user);
    }

    private String id(String name) {
        return store.find(name).orElseThrow().id();
    }

    private String ask(String by, String value) throws Exception {
        return mvc.perform(get("/internal/rights").param(by, value).header("Host", "127.0.0.1"))
                .andExpect(status().isOk()).andExpect(header().string("Cache-Control", "no-store"))
                .andReturn().getResponse().getContentAsString();
    }

    @Test
    void theOwnerReachesEverythingAndAGuestTheirRole() throws Exception {
        assertEquals("{\"id\":\"" + AccountIds.OWNER + "\",\"user\":\"tester\",\"owner\":true,\"privileges\":[\"*\"],\"since\":0}", rights("tester"));
        long since = store.find("guestie").orElseThrow().createdAt();
        assertEquals("{\"id\":\"" + id("guestie") + "\",\"user\":\"guestie\",\"owner\":false,"
                + "\"privileges\":[\"notes:view\"],\"since\":" + since + "}", rights("guestie"));
    }

    @Test
    void signingOutEverywhereMovesTheMomentAndLosingTheRoleEmptiesIt() throws Exception {
        long now = Accounts.now();
        store.signOutEverywhere("guestie", now);
        assertEquals("{\"id\":\"" + id("guestie") + "\",\"user\":\"guestie\",\"owner\":false,"
                + "\"privileges\":[\"notes:view\"],\"since\":" + now + "}", rights("guestie"));
        Accounts.give(store, "guestie");
        assertEquals("{\"id\":null,\"user\":\"guestie\",\"owner\":false,\"privileges\":[],\"since\":0}", rights("guestie"));
    }

    @Test
    void askedByIdTheAnswerIsTheSame() throws Exception {
        assertEquals(rights("tester"), ask("id", AccountIds.OWNER));
        assertEquals(rights("guestie"), ask("id", id("guestie")));
    }

    @Test
    void aNameOrAnIdWithoutAnAccountLooksLikeOneWithoutRights() throws Exception {
        for (String name : new String[] {"nobody", "waiter", "Guestie", "not a name", AccountIds.OWNER, id("guestie")}) {
            assertEquals("{\"id\":null,\"user\":\"" + name + "\",\"owner\":false,\"privileges\":[],\"since\":0}", rights(name));
        }
        for (String id : new String[] {UUID.randomUUID().toString(), id("waiter"), id("guestie").toUpperCase(Locale.ROOT),
                "1-1-1-1-1", "guestie", "tester", ""}) {
            assertEquals("{\"id\":\"" + id + "\",\"user\":null,\"owner\":false,\"privileges\":[],\"since\":0}", ask("id", id));
        }
    }

    @Test
    void aNewAccountUnderAnOldNameIsSomeoneElse() throws Exception {
        String before = id("guestie");
        store.delete("guestie");
        Accounts.addBcrypt(store, "guestie", "unused here", "guest");
        assertNotEquals(before, id("guestie"));
        assertEquals("{\"id\":\"" + before + "\",\"user\":null,\"owner\":false,\"privileges\":[],\"since\":0}", ask("id", before));
    }

    @Test
    void askedByBothIsRefused() throws Exception {
        mvc.perform(get("/internal/rights").param("user", "guestie").param("id", AccountIds.OWNER).header("Host", "127.0.0.1"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void theSitesVisitorsReachDoNotHaveIt() throws Exception {
        for (String host : new String[] {"auth.example.test", "admin.example.test", "example.test"}) {
            for (String[] asked : new String[][] {{"user", "guestie"}, {"id", id("guestie")}, {"id", AccountIds.OWNER}}) {
                mvc.perform(get("/internal/rights").param(asked[0], asked[1])
                                .header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", host))
                        .andExpect(status().isNotFound());
            }
        }
    }
}
