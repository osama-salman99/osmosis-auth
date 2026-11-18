package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

/**
 * The admin page's script looks its elements up once, when it runs: every element it fetches by id
 * must come before it in the page, or the lookup finds nothing and the first use throws (the "done"
 * line once sat after the script, and approving someone then never redrew the list).
 */
class AdminPageOrderTest {

    @Test
    void everyElementTheScriptLooksUpComesBeforeIt() throws Exception {
        String html = new String(new ClassPathResource("templates/admin.html").getInputStream().readAllBytes(),
                StandardCharsets.UTF_8);
        int script = html.indexOf("'use strict';");
        assertTrue(script > 0);
        Matcher m = Pattern.compile("getElementById\\('([a-z-]+)'\\)").matcher(html.substring(script));
        int found = 0;
        while (m.find()) {
            String id = m.group(1);
            int at = html.indexOf("id=\"" + id + "\"");
            if (at < 0 && html.contains("'p-' +")) continue;   // the tab panels, looked up by a built name
            assertTrue(at >= 0 && at < script, "#" + id + " must be in the page before the script");
            found++;
        }
        assertTrue(found > 5, "looked at the script's lookups");
    }
}
