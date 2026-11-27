package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * Admin's own notifications: only the owner, from this page with its token, can sign a phone up; only a real
 * push service's address is kept; the worker that draws them is public and never stored.
 */
@SpringBootTest
@AutoConfigureMockMvc
class AdminPushTest {

    static final String ADMIN = "admin.example.test";
    static final String ADMIN_ORIGIN = "https://admin.example.test";
    // A random phone key (P-256, uncompressed) and auth secret, as a browser hands them over.
    static final String P256DH = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4";
    static final String AUTH = "BTBZMqHH6r4Tts7J_aSIgg";

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;
    @Autowired
    PushStore phones;
    @Autowired
    JdbcClient jdbc;
    // The real key, but no message ever leaves the test for a real push service.
    @MockitoSpyBean
    WebPush push;

    Cookie owner;

    @BeforeEach
    void clean() {
        phones.phones();   // makes the tables
        jdbc.sql("DELETE FROM push_phones").update();
        owner = Accounts.owner();
        doReturn(true).when(push).sendTo(any(), any(), any(), any(), any());
    }

    static MockHttpServletRequestBuilder onAdmin(MockHttpServletRequestBuilder b) {
        return b.header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", ADMIN);
    }

    String token() throws Exception {
        String html = mvc.perform(onAdmin(get("/")).cookie(owner)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        Matcher m = Pattern.compile("<meta name=\"csrf\" content=\"([0-9a-f]{64})\"").matcher(html);
        assertTrue(m.find());
        return m.group(1);
    }

    MockHttpServletRequestBuilder subscribe(String endpoint, Cookie c, String token) {
        return subscribe(endpoint, c, token, ADMIN_ORIGIN);
    }

    MockHttpServletRequestBuilder subscribe(String endpoint, Cookie c, String token, String origin) {
        return onAdmin(put("/api/push/subscription")).cookie(c).header("Origin", origin)
                .header(AdminController.CSRF_HEADER, token).contentType(MediaType.APPLICATION_JSON)
                .content("{\"endpoint\":\"" + endpoint + "\",\"keys\":{\"p256dh\":\"" + P256DH + "\",\"auth\":\"" + AUTH + "\"}}");
    }

    @Test
    void theKeyIsTheOwnersOnlyAndStaysTheSame() throws Exception {
        mvc.perform(onAdmin(get("/api/push/key"))).andExpect(status().isUnauthorized());
        mvc.perform(onAdmin(get("/api/push/key")).cookie(Accounts.user("someone"))).andExpect(status().isForbidden());
        String first = mvc.perform(onAdmin(get("/api/push/key")).cookie(owner)).andExpect(status().isOk())
                .andExpect(jsonPath("$.key").value(Matchers.matchesPattern("[A-Za-z0-9_-]{87}")))
                .andReturn().getResponse().getContentAsString();
        String again = mvc.perform(onAdmin(get("/api/push/key")).cookie(owner)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertEquals(first, again);
        // Only on the admin host.
        mvc.perform(get("/api/push/key").header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", "auth.example.test")
                .cookie(owner)).andExpect(status().isNotFound());
    }

    @Test
    void onlyTheOwnerFromThisPageSignsAPhoneUp() throws Exception {
        String token = token();
        String apple = "https://web.push.apple.com/QGuQyavXutnMAbC";
        mvc.perform(subscribe(apple, owner, "0".repeat(64))).andExpect(status().isForbidden());
        mvc.perform(subscribe(apple, owner, token, "https://evil.example")).andExpect(status().isForbidden());
        mvc.perform(subscribe(apple, Accounts.user("someone"), token)).andExpect(status().isForbidden());
        assertTrue(phones.phones().isEmpty());

        mvc.perform(subscribe(apple, owner, token)).andExpect(status().isOk())
                .andExpect(jsonPath("$.subscribed").value(true)).andExpect(jsonPath("$.sent").value(true));
        assertEquals(1, phones.phones().size());
        // The same phone again (every open): still one, and no second welcome.
        mvc.perform(subscribe(apple, owner, token)).andExpect(status().isOk()).andExpect(jsonPath("$.sent").value(false));
        assertEquals(1, phones.phones().size());
        verify(push, times(1)).sendTo(any(), any(), any(), any(), any());
    }

    @Test
    void onlyARealPushServiceIsKept() throws Exception {
        String token = token();
        for (String bad : new String[] {"http://web.push.apple.com/x", "https://127.0.0.1:8210/api", "https://evil.example/web.push.apple.com"}) {
            mvc.perform(subscribe(bad, owner, token)).andExpect(status().isBadRequest());
        }
        assertTrue(phones.phones().isEmpty());
    }

    @Test
    void theWorkerIsPublicAndNeverStored() throws Exception {
        mvc.perform(onAdmin(get("/sw.js"))).andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith("text/javascript"))
                .andExpect(header().string("Cache-Control", Matchers.containsString("no-store")))
                .andExpect(content().string(Matchers.containsString("showNotification")));
    }

    @Test
    void thePageAsksOnlyInTheHomeScreenApp() throws Exception {
        String html = mvc.perform(onAdmin(get("/")).cookie(owner)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertTrue(html.contains("id=\"pushask\" hidden"));
        assertTrue(html.contains("window.self !== window.top"));
    }
}
