package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;

/** The roles an account holds, in a table of their own. */
class UserStoreTest {

    final DriverManagerDataSource db = new DriverManagerDataSource(TestLogin.h2Url(), "sa", "");
    final JdbcClient jdbc = JdbcClient.create(db);

    UserStore store() {
        return new UserStore(jdbc, new TransactionTemplate(new DataSourceTransactionManager(db)));
    }

    @Test
    void rolesAreStillThereAfterARestart() {
        UserStore store = store();
        store.create("someone", "x", 1);
        Accounts.hold(store, "someone", new UserStore.Held("editor", 5_000_000_000L));
        assertEquals(List.of(new UserStore.Held("editor", 5_000_000_000L)), store().find("someone").orElseThrow().roles());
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
