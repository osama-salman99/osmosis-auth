package eu.osmosis.auth;

import jakarta.servlet.http.HttpServletRequest;
import java.util.HashMap;
import java.util.Map;
import org.springframework.boot.webmvc.autoconfigure.error.ErrorViewResolver;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.web.servlet.ModelAndView;

/**
 * A browser that lands on an address neither site has (an old bookmark, a mistyped link) gets a page
 * in this service's own look with one way back: to the sign-in page, or on the admin host to Admin.
 * It used to get Spring's bare "Whitelabel Error Page" and no way on. Anything that is not a browser
 * page still gets the plain JSON answer.
 */
@Configuration(proxyBeanMethods = false)
class ErrorPages {

    @Bean
    ErrorViewResolver brandedErrorPage(Site site) {
        return (HttpServletRequest request, HttpStatus status, Map<String, Object> model) -> {
            Map<String, Object> m = new HashMap<>(model);
            boolean admin = site.isAdminHost(request.getServerName());
            m.put("assets", site.loginUrl());
            m.put("missing", status == HttpStatus.NOT_FOUND || status == HttpStatus.METHOD_NOT_ALLOWED);
            m.put("broken", status.is5xxServerError());
            m.put("backUrl", admin ? site.adminUrl() : site.loginUrl());
            m.put("backLabel", admin ? "Open Admin" : "Go to sign in");
            return new ModelAndView("error", m, status);
        };
    }
}
