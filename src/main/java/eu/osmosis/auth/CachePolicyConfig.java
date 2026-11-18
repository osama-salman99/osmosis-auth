package eu.osmosis.auth;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import java.io.IOException;
import java.util.Locale;
import java.util.Set;
import org.springframework.boot.servlet.filter.OrderedFilter;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * How long a phone, and Cloudflare, may keep the pages' stylesheet and the admin dashboard's manifest.
 *
 * <p>The sign-in pages and the admin dashboard ask for {@code brand.css} with the release in its address
 * ({@code /brand.css?v=v120}), and only that address may be kept, for a year: a new release changes the address,
 * so a phone can never show yesterday's colours on today's page, and opening a page no longer fetches it again.
 * It is kept {@code private}, by the phone only, never by Cloudflare. Without the release in the address (an
 * older page) it, and the dashboard's {@code manifest.json}, are not stored at all: anything storable with a
 * static file extension otherwise picks up Cloudflare's four-hour cache, at the edge and on the phone, which is
 * how a release could go unseen for hours.
 *
 * <p>The pages themselves, the icons and everything else keep the headers their own handlers give them.
 *
 * <p>The filter runs before the controllers and holds its header against later writes, so the admin host's
 * icon handler and the static file handler cannot talk it out of it.
 */
@Configuration
class CachePolicyConfig {

    /** The pages' own stylesheet, which they ask for with the release in the address. */
    private static final Set<String> VERSIONED = Set.of("/brand.css");

    /** Files that change with a release but are asked for at a fixed address: never stored. */
    private static final Set<String> UNSTORED = Set.of("/brand.css", "/manifest.json");

    /** Kept by the phone for a year, as the address changes with every release. */
    static final String KEEP = "private, max-age=31536000, immutable";

    /** Not kept anywhere: the same header the rest of the fleet's apps send for their files. */
    static final String NO_STORE = "no-cache, no-store, max-age=0, must-revalidate";

    /** Headers that decide storability, and which nothing downstream may change on these paths. */
    private static final Set<String> PINNED = Set.of("cache-control", "pragma", "expires");

    @Bean
    FilterRegistrationBean<CachePolicyFilter> cachePolicyFilter() {
        FilterRegistrationBean<CachePolicyFilter> reg =
                new FilterRegistrationBean<>(new CachePolicyFilter());
        reg.setOrder(OrderedFilter.REQUEST_WRAPPER_FILTER_MAX_ORDER - 110);
        reg.addUrlPatterns("/*");
        return reg;
    }

    static class CachePolicyFilter extends OncePerRequestFilter {
        @Override
        protected void doFilterInternal(
                HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            boolean read = "GET".equals(request.getMethod())
                    || "HEAD".equals(request.getMethod());
            String path = request.getRequestURI();
            String release = request.getParameter("v");
            boolean versioned = read && VERSIONED.contains(path) && release != null && !release.isBlank();
            if (!read || !(versioned || UNSTORED.contains(path))) {
                chain.doFilter(request, response);
                return;
            }
            response.setHeader(HttpHeaders.CACHE_CONTROL, versioned ? KEEP : NO_STORE);
            chain.doFilter(request, new PinnedCacheHeaders(response, versioned));
        }
    }

    /**
     * A response that has already decided how it may be cached and will not be talked out of it — except that
     * a kept file only stays kept when it is actually sent: a redirect, a refusal or an error for
     * {@code /brand.css?v=v81} goes back to {@code no-store}, or the phone would keep that answer for a year
     * and the page would never get its styles again until the next release.
     */
    private static class PinnedCacheHeaders extends HttpServletResponseWrapper {
        private final boolean kept;

        PinnedCacheHeaders(HttpServletResponse response, boolean kept) {
            super(response);
            this.kept = kept;
        }

        private void unlessSent(int status) {
            if (kept && status != SC_OK && status != SC_NOT_MODIFIED) {
                ((HttpServletResponse) getResponse()).setHeader(HttpHeaders.CACHE_CONTROL, NO_STORE);
            }
        }

        @Override
        public void setStatus(int sc) {
            unlessSent(sc);
            super.setStatus(sc);
        }

        @Override
        public void sendError(int sc) throws IOException {
            unlessSent(sc);
            super.sendError(sc);
        }

        @Override
        public void sendError(int sc, String msg) throws IOException {
            unlessSent(sc);
            super.sendError(sc, msg);
        }

        @Override
        public void sendRedirect(String location) throws IOException {
            unlessSent(SC_FOUND);
            super.sendRedirect(location);
        }

        @Override
        public void sendRedirect(String location, int sc, boolean clearBuffer) throws IOException {
            unlessSent(sc);
            super.sendRedirect(location, sc, clearBuffer);
        }

        private static boolean pinned(String name) {
            return name != null && PINNED.contains(name.toLowerCase(Locale.ROOT));
        }

        @Override
        public void setHeader(String name, String value) {
            if (!pinned(name)) {
                super.setHeader(name, value);
            }
        }

        @Override
        public void addHeader(String name, String value) {
            if (!pinned(name)) {
                super.addHeader(name, value);
            }
        }

        @Override
        public void setDateHeader(String name, long date) {
            if (!pinned(name)) {
                super.setDateHeader(name, date);
            }
        }

        @Override
        public void addDateHeader(String name, long date) {
            if (!pinned(name)) {
                super.addDateHeader(name, date);
            }
        }
    }
}
