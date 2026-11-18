package eu.osmosis.auth;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UriUtils;

/**
 * Drops any cookie whose value has a broken percent sign ("%zz") before a controller sees it.
 * Spring percent-decodes every {@code @CookieValue} and throws on such a value, which turned a
 * junk cookie into a 500 on /verify, /api/me and the admin pages instead of the sign-in answer a
 * missing cookie gets. A broken value can never be a cookie this service minted.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
class BrokenCookieFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Cookie[] cookies = request.getCookies();
        if (cookies == null || Arrays.stream(cookies).allMatch(BrokenCookieFilter::decodes)) {
            chain.doFilter(request, response);
            return;
        }
        Cookie[] kept = Arrays.stream(cookies).filter(BrokenCookieFilter::decodes).toArray(Cookie[]::new);
        chain.doFilter(new HttpServletRequestWrapper(request) {
            @Override
            public Cookie[] getCookies() {
                return kept.length == 0 ? null : kept.clone();
            }
        }, response);
    }

    static boolean decodes(Cookie c) {
        try {
            UriUtils.decode(c.getValue(), StandardCharsets.UTF_8);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
