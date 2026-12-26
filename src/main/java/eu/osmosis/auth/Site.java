package eu.osmosis.auth;

import java.net.URI;
import java.util.Locale;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * The addresses this service answers for, worked out once from the settings: the domain every
 * service lives under, this login page, the admin dashboard, and where a sign-in with nowhere else
 * to go lands.
 */
@Component
public class Site {

    private final String domain;
    private final String homeUrl;
    private final String loginUrl;
    private final String adminUrl;
    private final String authHost;
    private final String adminHost;
    private final String adminOrigin;

    public Site(
            // The domain every service lives under (OSMOSIS_AUTH_DOMAIN): the cookie is shared by
            // all of its hosts, and only they are allowed as ?next.
            @Value("${osmosis.auth.domain:}") String domain,
            // Where a login with nowhere else to go lands (OSMOSIS_AUTH_HOME_URL); https://<domain>/
            // when unset.
            @Value("${osmosis.auth.home-url:}") String homeUrl,
            // This login page's own address (OSMOSIS_AUTH_LOGIN_URL); https://auth.<domain>/ when unset.
            @Value("${osmosis.auth.login-url:}") String loginUrl,
            // The admin dashboard's address (OSMOSIS_AUTH_ADMIN_URL); https://admin.<domain>/ when unset.
            // Requests for its host get the dashboard and nothing of the login page.
            @Value("${osmosis.auth.admin-url:}") String adminUrl) {
        this.domain = SsoCookie.siteDomain(domain);
        this.homeUrl = homeUrl == null ? "" : homeUrl.trim();
        this.loginUrl = withSlash(blank(loginUrl) ? "https://auth." + this.domain + "/" : loginUrl.trim());
        this.adminUrl = withSlash(blank(adminUrl) ? "https://admin." + this.domain + "/" : adminUrl.trim());
        this.authHost = host(this.loginUrl);
        this.adminHost = host(this.adminUrl);
        URI a = URI.create(this.adminUrl);
        this.adminOrigin = a.getScheme() + "://" + a.getRawAuthority();
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }

    private static String withSlash(String url) {
        return url.endsWith("/") ? url : url + "/";
    }

    private static String host(String url) {
        String h = URI.create(url).getHost();
        return h == null ? "" : h.toLowerCase(Locale.ROOT);
    }

    public String domain() { return domain; }
    public String homeUrl() { return homeUrl; }
    public String loginUrl() { return loginUrl; }
    public String adminUrl() { return adminUrl; }
    public String authHost() { return authHost; }
    public String adminHost() { return adminHost; }
    /** The admin dashboard's origin ({@code https://admin.example.org}): the only one its API accepts. */
    public String adminOrigin() { return adminOrigin; }

    /** True when a request (by its forwarded host) is for the admin dashboard. */
    public boolean isAdminHost(String serverName) {
        return serverName != null && serverName.toLowerCase(Locale.ROOT).equals(adminHost);
    }

    /** safeNext for this service's own domain and home. */
    public String checkedNext(String next) {
        return LoginController.safeNext(next, domain, homeUrl);
    }

    /** The sign-out link a no-access page offers: back here once signed out, as someone else. */
    public String logoutUrl(String backTo) {
        return loginUrl + "logout?next=" + java.net.URLEncoder.encode(checkedNext(backTo),
                java.nio.charset.StandardCharsets.UTF_8);
    }

    /**
     * The privilege a sign-in bound for {@code dest} needs, or null when any role is enough (the
     * bare domain, this login page). The prefix is the first label of the host under the domain;
     * the admin dashboard needs {@code admin:*}.
     */
    public String requiredFor(String dest) {
        String h;
        try {
            h = URI.create(dest).getHost();
        } catch (IllegalArgumentException e) {
            return null;
        }
        if (h == null) return null;
        h = h.toLowerCase(Locale.ROOT);
        if (h.equals(adminHost)) return "admin:*";
        if (h.equals(domain) || h.equals(authHost)) return null;
        String sub = "." + domain;
        if (!h.endsWith(sub)) return null; // safeNext never lets one through
        String under = h.substring(0, h.length() - sub.length());
        int dot = under.indexOf('.');
        return (dot < 0 ? under : under.substring(0, dot)) + ":*";
    }

    // Health files each app's icon under the app's service name; these are the hosts whose first part is another word.
    private static final Map<String, String> SERVICE_OF = Map.of(
            "home", "home-app", "orders", "orders-app", "media", "media-app", "transport", "transport-service",
            "session", "session-controller", "health", "vps-health", "auth", "osmosis-auth");

    /**
     * Where Health keeps its copy of the icon of the app at {@code dest}, or null when it keeps none of that app's own
     * (another site, a workspace such as Coder). Asked for with {@code ?look=dark} or {@code ?look=light} the copy has
     * its colour already decided, so it always matches the page around it.
     */
    public String iconCopy(String dest) {
        String h;
        try {
            h = host(dest);
        } catch (IllegalArgumentException e) {
            return null;
        }
        String app;
        if (h.equals(adminHost)) app = "admin";
        else if (h.equals(domain)) app = "osmosis-index";
        else if (h.endsWith("." + domain)) app = h.substring(0, h.length() - domain.length() - 1);
        else return null;
        if (!app.matches("[a-z0-9-]+") || app.equals("coder")) return null;
        return "https://health." + domain + "/icons/" + SERVICE_OF.getOrDefault(app, app) + ".svg";
    }

    /**
     * The name a person knows a service by, from its privilege prefix: the app name the privileges
     * list gives it, else the prefix with a capital ({@code notes} reads Notes).
     */
    public static String appName(String required) {
        if (required == null) return "osmosis";
        String p = required.endsWith(":*") ? required.substring(0, required.length() - 2) : required;
        int colon = p.indexOf(':');
        if (colon >= 0) p = p.substring(0, colon);
        if (p.isEmpty()) return "osmosis";
        String named = Privileges.appOf(p);
        return named.isEmpty() ? Character.toUpperCase(p.charAt(0)) + p.substring(1) : named;
    }
}
