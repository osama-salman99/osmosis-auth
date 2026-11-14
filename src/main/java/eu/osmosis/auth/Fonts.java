package eu.osmosis.auth;

import java.time.Duration;

import org.springframework.context.annotation.Configuration;
import org.springframework.http.CacheControl;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * The sign-in pages' font, served from here instead of Google: a visitor's address stays on the VPS
 * and the first paint waits for nothing outside. The file name carries its version, so it is cached
 * for a year; any host may load it, because the notice pages are also shown on other hosts.
 */
@Configuration
class Fonts implements WebMvcConfigurer {

    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        registry.addResourceHandler("/fonts/**")
                .addResourceLocations("classpath:/static/fonts/")
                .setCacheControl(CacheControl.maxAge(Duration.ofDays(365)).cachePublic().immutable());
    }

    @Override
    public void addCorsMappings(CorsRegistry registry) {
        registry.addMapping("/fonts/**").allowedOrigins("*").allowedMethods("GET", "HEAD");
    }
}
