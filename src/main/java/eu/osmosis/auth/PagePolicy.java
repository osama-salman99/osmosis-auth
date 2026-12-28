package eu.osmosis.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;
import java.security.SecureRandom;
import java.util.Base64;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * What the pages of this service may load and run, told to the browser with every page (Content-Security-Policy).
 * A script runs only when it carries the one-time word made for that very answer ({@code nonce}) or comes from
 * the bare domain, where the shared scripts live. So if someone ever got their own text into a page here, where
 * passwords are typed and roles are given, the browser would show it and not run it, and no form could send
 * what was typed to another site.
 *
 * <p>Styles may stand in the page itself: the pages are drawn with them, and a style runs nothing.
 */
@Configuration
class PagePolicy implements WebMvcConfigurer {

    static final String HEADER = "Content-Security-Policy";

    private final SecureRandom random = new SecureRandom();
    private final String before;
    private final String after;

    PagePolicy(Site site) {
        String root = "https://" + site.domain();
        // Every site under the domain; a local setup has one host on many ports, and no certificate.
        String ours = SsoCookie.isHostOnly(site.domain())
                ? "http://" + site.domain() + ":* https://" + site.domain() + ":*"
                : root + " https://*." + site.domain();
        // The no-access page is also shown on other hosts and takes its look and font from the login's.
        URI login = URI.create(site.loginUrl());
        String look = login.getScheme() + "://" + login.getRawAuthority();
        this.before = "default-src 'none'; script-src 'nonce-";
        this.after = "' " + root
                + "; style-src 'self' 'unsafe-inline' " + look
                + "; font-src 'self' " + look
                + "; img-src 'self' data: " + ours
                // The shared opening script tells one of the site's apps how long each opening took.
                + "; connect-src 'self' " + ours
                + "; manifest-src 'self'; worker-src 'self'"
                // A sign-in is sent on to the app it was for, and Chrome checks that address too.
                + "; form-action 'self' " + ours
                + "; base-uri 'none'"
                // Only the launcher (the bare domain) may show these pages inside itself: on the phone it opens
                // every app in a frame, as iOS would otherwise show the link in its in-app browser.
                + "; frame-ancestors 'self' " + root;
    }

    String policy(String nonce) {
        return before + nonce + after;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new HandlerInterceptor() {
            @Override
            public void postHandle(HttpServletRequest request, HttpServletResponse response, Object handler,
                                   ModelAndView page) {
                // Not a redirect: what is added to its model would end up in the address.
                if (page == null || page.getViewName() == null || page.getViewName().startsWith("redirect:")) return;
                byte[] b = new byte[16];
                random.nextBytes(b);
                String nonce = Base64.getEncoder().withoutPadding().encodeToString(b);
                page.addObject("nonce", nonce);
                response.setHeader(HEADER, policy(nonce));
            }
        });
    }
}
