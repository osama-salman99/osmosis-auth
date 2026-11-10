package eu.osmosis.auth;

import jakarta.servlet.http.HttpServletRequest;
import java.lang.reflect.Method;
import org.springframework.boot.webmvc.autoconfigure.WebMvcRegistrations;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.mvc.condition.RequestCondition;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * One service, two sites, told apart by the host the request was for (Caddy's X-Forwarded-Host,
 * which the forwarded-header filter makes the request's server name). A controller marked
 * {@link AdminHost} answers only on the admin host; this service's other controllers only on the
 * rest. Anything else ({@code /version}, the error page) answers on both, and so do the static
 * files the admin dashboard does not replace with its own.
 */
@Configuration(proxyBeanMethods = false)
public class HostRouting {

    @Bean
    WebMvcRegistrations hostRoutedMappings(Site site) {
        return new WebMvcRegistrations() {
            @Override
            public RequestMappingHandlerMapping getRequestMappingHandlerMapping() {
                return new RequestMappingHandlerMapping() {
                    // Per method, not per type: Spring drops a type's condition when the class
                    // carries no @RequestMapping of its own, which none of these do.
                    @Override
                    protected RequestCondition<?> getCustomMethodCondition(Method method) {
                        Class<?> type = method.getDeclaringClass();
                        if (!type.getPackageName().equals(HostRouting.class.getPackageName())) return null;
                        return new OnHost(site, type.isAnnotationPresent(AdminHost.class));
                    }
                };
            }
        };
    }

    /** Matches the admin host, or every host but it. */
    static final class OnHost implements RequestCondition<OnHost> {
        private final Site site;
        private final boolean admin;

        OnHost(Site site, boolean admin) {
            this.site = site;
            this.admin = admin;
        }

        @Override
        public OnHost combine(OnHost other) {
            return other;
        }

        @Override
        public OnHost getMatchingCondition(HttpServletRequest request) {
            return site.isAdminHost(request.getServerName()) == admin ? this : null;
        }

        @Override
        public int compareTo(OnHost other, HttpServletRequest request) {
            return 0;
        }

        @Override
        public String toString() {
            return admin ? "[admin host]" : "[not the admin host]";
        }
    }
}
