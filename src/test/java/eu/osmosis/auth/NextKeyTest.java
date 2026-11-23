package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

/**
 * On the sign-in and sign-up forms the keyboard's key reads Next until the last field, which reads Go, and Next
 * goes to the next empty field instead of sending a half-filled form that the browser refuses with a bubble.
 */
class NextKeyTest {

    @Test
    void nextGoesToTheNextEmptyFieldAndTheLastFieldSaysGo() throws Exception {
        String login = Files.readString(Path.of("src/main/resources/templates/login.html"));
        String signup = Files.readString(Path.of("src/main/resources/templates/signup.html"));
        assertTrue(login.contains("e.target.getAttribute('enterkeyhint') !== 'next'") && login.contains("next.focus();"),
                "Next should move to the next empty field");
        assertTrue(signup.matches("(?s).*id=\"u\"[^>]*enterkeyhint=\"next\".*"), "the sign-up name's key should read Next");
        assertTrue(signup.matches("(?s).*id=\"p\"[^>]*enterkeyhint=\"next\".*"), "the sign-up password's key should read Next");
        assertTrue(signup.matches("(?s).*id=\"c\"[^>]*enterkeyhint=\"go\".*"), "the last sign-up field's key should read Go");
    }
}
