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
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/brand.css");
        request.setParameter("v", "v9");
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
            String cache = answer(chain).getHeader("Cache-Control");
            assertTrue(cache.contains("no-store"), cache);
            assertFalse(cache.contains("max-age=31536000"), cache);
        }
    }
}
