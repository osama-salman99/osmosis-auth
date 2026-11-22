package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

/**
 * The pages' stylesheet asked for with the release in its address is kept for a year only when it is actually sent.
 * A redirect (the sign-in), a refusal or an error kept that long would stand in for the styles until the next
 * release, so those answers are never stored.
 */
class KeptOnlyWhenSentTest {

    private static MockHttpServletResponse answer(FilterChain chain) throws Exception {
        return answer("/brand.css", "v9", chain);
    }

    private static MockHttpServletResponse answer(String path, String release, FilterChain chain) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
        if (release != null) request.setParameter("v", release);
        MockHttpServletResponse response = new MockHttpServletResponse();
        new CachePolicyConfig.CachePolicyFilter().doFilter(request, response, chain);
        return response;
    }

    @Test
    void theFileItselfIsKept() throws Exception {
        assertEquals(CachePolicyConfig.KEEP, answer((req, res) -> ((HttpServletResponse) res).setStatus(200))
                .getHeader("Cache-Control"));
    }

    @Test
    void aRedirectARefusalOrAnErrorIsNeverKept() throws Exception {
        FilterChain[] answers = {
                (req, res) -> ((HttpServletResponse) res).sendRedirect("https://auth.example.test/"),
                (req, res) -> ((HttpServletResponse) res).setStatus(302),
                (req, res) -> ((HttpServletResponse) res).sendError(403),
                (req, res) -> ((HttpServletResponse) res).sendError(500, "broken"),
        };
        for (FilterChain chain : answers) {
            for (String[] asked : new String[][] {{"/brand.css", "v9"}, {"/favicon.svg", "v9"}, {"/favicon.svg", null}}) {
                String cache = answer(asked[0], asked[1], chain).getHeader("Cache-Control");
                assertTrue(cache.contains("no-store"), asked[0] + " " + cache);
                assertFalse(cache.contains("max-age=31536000"), cache);
                assertFalse(cache.contains("stale-while-revalidate"), cache);
            }
        }
    }
}
