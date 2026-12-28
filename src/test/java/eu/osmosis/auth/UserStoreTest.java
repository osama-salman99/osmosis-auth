package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;

/** The roles an account holds, in a table of their own: moved there once from the one role each account used to have. */
class UserStoreTest {

    final DriverManagerDataSource db = new DriverManagerDataSource(TestLogin.h2Url(), "sa", "");
    final JdbcClient jdbc = JdbcClient.create(db);

    UserStore store() {
        return new UserStore(jdbc, new TransactionTemplate(new DataSourceTransactionManager(db)));
    }

    void olderAccount(String name, String role, Long until) {
        jdbc.sql("INSERT INTO users (username, password_hash, role, created_at, sessions_valid_after, role_until) "
                + "VALUES (?, 'x', ?, 1, 1, ?)").params(name, role, until).update();
    }

    @Test
    void theOneRoleOfOlderAccountsIsMovedOnce() {
        jdbc.sql(UserStore.SCHEMA).update();
        jdbc.sql(UserStore.ROLE_UNTIL).update();
        olderAccount("always", "guest", null);
        olderAccount("awhile", "editor", 5_000_000_000L);
        olderAccount("waiting", null, null);
        UserStore store = store();
        assertEquals(List.of(new UserStore.Held("guest", null)), store.find("always").orElseThrow().roles());
        assertEquals(List.of(new UserStore.Held("editor", 5_000_000_000L)), store.find("awhile").orElseThrow().roles());
        assertEquals(List.of(), store.find("waiting").orElseThrow().roles());
        assertEquals(1, store.countWaiting());

        // Taken away, it stays away: neither the next start nor an older version finds it in the old place.
        Accounts.give(store, "always");
        assertEquals(List.of(), store().find("always").orElseThrow().roles());
        assertNull(jdbc.sql("SELECT role FROM users WHERE username = 'always'").query(String.class).optional().orElse(null));
        assertEquals(List.of("editor"), Accounts.roles(store(), "awhile"));
    }

    @Test
    void someoneWithSeveralRolesIsOneAccount() {
        UserStore store = store();
        for (String n : new String[] {"first", "second", "third"}) store.create(n, "x", 1);
        Accounts.give(store, "second", "guest", "editor");
        assertEquals(List.of("first", "second", "third"), store.all().stream().map(UserStore.User::username).toList());
        assertEquals(List.of("editor", "guest"), Accounts.roles(store, "second"));
        assertEquals(2, store.countWaiting());
    }

    @Test
    void rolesGoWithTheAccount() {
        UserStore store = store();
        store.create("someone", "x", 1);
        Accounts.give(store, "someone", "guest", "editor");
        assertTrue(store.delete("someone"));
        store.create("someone", "x", 2);
        assertEquals(List.of(), store.find("someone").orElseThrow().roles(), "a new account under an old name starts with nothing");
    }

    @Test
    void aRefusedChangeLeavesEverythingAsItWas() {
        UserStore store = store();
        store.create("someone", "x", 1);
        Accounts.give(store, "someone", "guest");
        assertEquals(UserStore.Change.REFUSED, store.changeRoles("someone", held -> null));
        assertEquals(List.of("guest"), Accounts.roles(store, "someone"));
        assertEquals(UserStore.Change.NO_SUCH_USER, store.changeRoles("nobody", held -> held));
    }
}
