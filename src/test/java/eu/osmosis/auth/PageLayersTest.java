package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

/**
 * Nothing flashes as it moves. For as long as a transform or a fade runs, the browser gives the part a drawing of its own, and
 * whatever lies over it another; on a tablet a drawing made anew is missing for a frame or two. So a part either has its own
 * drawing for good (will-change), or moves by one of the numbers registered in the style sheet, which only paint.
 */
class PageLayersTest {

    private static final List<String> PAGES = List.of("templates/admin.html", "templates/login.html", "templates/signup.html", "templates/notice.html", "templates/error.html");

    /** What may move by transform or opacity: nothing here needs to. */
    private static final Set<String> OWN = Set.of();

    /** Endless or large ones: the light behind the sign-in, and the pictures an iPhone moves as a tab changes. */
    private static final Set<String> FREE = Set.of("drift", "tx-out", "tx-in");

    private static final String LIFTED = "(?:transform|opacity|filter|scale|translate|rotate)";
    private static final Pattern RULE = Pattern.compile("([^{};]+)\\{([^{}]*)\\}");
    private static final Pattern EASED = Pattern.compile("(?:^|[\\s;])transition\\s*:[^;]*(?<![-\\w])(?:all|" + LIFTED + ")(?![-\\w])");

    @Test
    void whatEasesDoesSoByANumber() {
        Set<String> wrong = new TreeSet<>();
        for (String page : PAGES) {
            for (Matcher m = RULE.matcher(read(page)); m.find();) {
                if (EASED.matcher(m.group(2)).find() && !OWN.contains(m.group(1).trim())) {
                    wrong.add(page + ": " + m.group(1).trim());
                }
            }
        }
        assertEquals(Set.of(), wrong, "move these by the registered numbers");
    }

    @Test
    void anAnimationMovesByANumber() {
        Set<String> wrong = new TreeSet<>();
        for (String page : PAGES) {
            Matcher m = Pattern.compile("@keyframes\\s+([-\\w]+)\\s*\\{((?:[^{}]*\\{[^{}]*\\})*)").matcher(read(page));
            while (m.find()) {
                if (!FREE.contains(m.group(1)) && Pattern.compile("[\\s{;]" + LIFTED + "\\s*:").matcher(m.group(2)).find()) {
                    wrong.add(page + ": " + m.group(1));
                }
            }
        }
        assertEquals(Set.of(), wrong);
    }

    @Test
    void aScriptMovesThingsByPaintMoveOnly() {
        for (String page : PAGES) {
            int calls = read(page).split("\\.animate\\(", -1).length - 1;
            assertTrue(calls <= 1, page + " calls animate " + calls + " times; paintMove is the one place that may");
        }
    }

    @Test
    void theNumbersAreRegisteredElseTheyWouldJump() {
        for (String page : PAGES) {
            String text = read(page);
            for (Matcher m = Pattern.compile("var\\((--(?:push|size|show|turn|slide-x|slide-y))\\)").matcher(text); m.find();) {
                assertTrue(Pattern.compile("@property " + m.group(1) + " \\{ syntax: '<\\w+>'; inherits: false; initial-value: [^;]+; \\}")
                        .matcher((text.contains("glass-style}") ? read("templates/login.html") : text)).find(), page + " uses " + m.group(1) + ", which is not registered");
            }
        }
    }

    private static String read(String page) {
        try (var in = new ClassPathResource(page).getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).replaceAll("(?s)/\\*.*?\\*/", "");
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}
