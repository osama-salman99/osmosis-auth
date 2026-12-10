package eu.osmosis.auth;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * The single sign-on login for every app under one domain. It is the only service that checks the password; every
 * other admin surface only validates the shared osmosis_sso cookie this mints.
 */
@SpringBootApplication
public class OsmosisAuthApplication {
    public static void main(String[] args) {
        SpringApplication.run(OsmosisAuthApplication.class, args);
    }
}
