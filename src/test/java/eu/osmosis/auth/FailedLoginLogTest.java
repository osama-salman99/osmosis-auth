package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;

/**
 * A failed sign-in is logged so a brute-force can be noticed, but what was typed as the name never
 * is: people type their password into the name field, and the journal would keep it.
 */
@SpringBootTest(properties = "osmosis.auth.failed-login-delay=0ms")
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
class FailedLoginLogTest {

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @Autowired
    MockMvc mvc;
    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    @Test
    void theTypedNameIsNeverLogged(CapturedOutput out) throws Exception {
        mvc.perform(post("/login").with(r -> { r.setRemoteAddr("192.0.2.50"); return r; })
                .param("username", "MySecretPassw0rd!").param("password", "x"));
        mvc.perform(post("/login").with(r -> { r.setRemoteAddr("192.0.2.51"); return r; })
                .param("username", "typed-a-secret").param("password", "x"));
        mvc.perform(post("/login").with(r -> { r.setRemoteAddr("192.0.2.52"); return r; })
                .param("username", TestLogin.USERNAME).param("password", "not the password"));

        String log = out.getAll();
        assertTrue(log.contains("Failed login attempt: account=unknown"), "an unknown name is still logged as a failure");
        assertTrue(log.contains("Failed login attempt: account=owner"), "a miss on the owner's account is marked");
        assertFalse(log.contains("MySecretPassw0rd"), "a password typed as the name is not logged");
        assertFalse(log.contains("typed-a-secret"), "a name with no account is not logged");
    }
}
