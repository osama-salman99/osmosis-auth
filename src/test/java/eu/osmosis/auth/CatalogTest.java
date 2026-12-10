package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/** The roles and privileges live in the database: a new one gets the starter set, a used one keeps its own. */
class CatalogTest {

    @AfterEach
    void starter() {
        Catalog.useStarter();
    }

    private static JdbcClient freshDatabase() {
        return JdbcClient.create(new DriverManagerDataSource(TestLogin.h2Url(), "sa", ""));
    }

    @Test
    void aNewDatabaseStartsWithTheStarterSet() {
        JdbcClient jdbc = freshDatabase();
        new Catalog(jdbc);
        assertEquals(List.of("notes:view"), Roles.privileges("guest"));
        assertEquals(Catalog.STARTER_PRIVILEGES.size(), Privileges.all().size());
        assertEquals("Sessions", Site.appName("session:*"));
        assertEquals(List.of("*"), Roles.privileges(Roles.OWNER), "the owner's role is never a row");
    }

    @Test
    void rolesAndPrivilegesComeFromTheTables() {
        JdbcClient jdbc = freshDatabase();
        Catalog catalog = new Catalog(jdbc);
        jdbc.sql("DELETE FROM roles").update();
        jdbc.sql("INSERT INTO privileges (name, app, does, position) VALUES ('garden:water', 'Garden', 'Water the plants', 9)").update();
        jdbc.sql("INSERT INTO roles (name, privileges, position) VALUES ('family', 'notes:view, garden:water', 0)").update();
        assertTrue(catalog.reload());
        assertEquals(List.of("osmosis", "family"), List.copyOf(Roles.all().keySet()), "the starter guest stays gone");
        assertEquals(List.of("notes:view", "garden:water"), Roles.privileges("family"));
        assertFalse(Roles.exists("guest"));
        assertEquals("Garden", Site.appName("garden:*"));
        assertTrue(Privileges.known("garden:water"));
    }

    @Test
    void anOwnerRowNeverChangesWhatTheOwnerReaches() {
        JdbcClient jdbc = freshDatabase();
        Catalog catalog = new Catalog(jdbc);
        jdbc.sql("INSERT INTO roles (name, privileges, position) VALUES ('osmosis', 'notes:view', 5)").update();
        assertTrue(catalog.reload());
        assertEquals(List.of("*"), Roles.privileges(Roles.OWNER));
    }
}
