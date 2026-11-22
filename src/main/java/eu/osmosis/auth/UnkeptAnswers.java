package eu.osmosis.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Every answer from this service's own handlers that says nothing about keeping is never kept: the sign-in and
 * sign-up pages, their redirects, the no-access page and the error pages. Before, they sent no header at all, so a
 * phone was free to keep a sign-in page (with its one-time form) or a refusal and show it again later.
 *
 * <p>Handlers that choose their own policy (the admin dashboard, the icons) keep theirs; the static files are not
 * handled here at all. The header is set just before a page is drawn, while it can still be set.
 */
@Configuration
class UnkeptAnswers implements WebMvcConfigurer {

    static final String NO_STORE = "no-store";

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new HandlerInterceptor() {
            @Override
            public void postHandle(HttpServletRequest request, HttpServletResponse response, Object handler,
                                   ModelAndView view) {
                if (handler instanceof HandlerMethod && !response.isCommitted()
                        && !response.containsHeader(HttpHeaders.CACHE_CONTROL)) {
                    response.setHeader(HttpHeaders.CACHE_CONTROL, NO_STORE);
                }
            }
        });
    }
}
