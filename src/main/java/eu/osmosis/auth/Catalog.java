package eu.osmosis.auth;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * The privileges the apps ask for and the roles that hand them out, kept in two tables of the user
 * database so they describe the apps this server actually runs. The dashboard can hand a role out but
 * never change what one reaches: the tables are edited by hand (SQL), and read again every minute.
 *
 * <p>A new database starts with a small made-up set ({@link #STARTER_PRIVILEGES}, {@link #STARTER_ROLES}):
 * the server's own apps and an example. The owner's role is not a row: it always reaches everything.
 */
@Component
public class Catalog {

    private static final Logger log = LoggerFactory.getLogger(Catalog.class);

    static final String PRIVILEGES_SCHEMA = """
            CREATE TABLE IF NOT EXISTS privileges (
                name text PRIMARY KEY,
                app text NOT NULL,
                does text NOT NULL,
                whole_server boolean NOT NULL DEFAULT false,
                owner_only boolean NOT NULL DEFAULT false,
                position integer NOT NULL DEFAULT 0
            )""";

    static final String ROLES_SCHEMA = """
            CREATE TABLE IF NOT EXISTS roles (
                name text PRIMARY KEY,
                privileges text NOT NULL,
                position integer NOT NULL DEFAULT 0
            )""";

    /** What a new database starts with: the server's own apps, and a made-up notes app as an example. */
    static final List<Privileges.Privilege> STARTER_PRIVILEGES = List.of(
            new Privileges.Privilege("notes:view", "Notes", "See notes", false, false),
            new Privileges.Privilege("notes:edit", "Notes", "Change notes", false, false),
            new Privileges.Privilege("health:view", "Health", "See the dashboard", false, false),
            new Privileges.Privilege("health:edit", "Health", "Mark warnings seen, phone alerts", false, true),
            new Privileges.Privilege("deploy:view", "Deploy", "See releases and deploys", false, true),
            new Privileges.Privilege("deploy:edit", "Deploy", "Deploy, roll back and remove apps", true, false),
            new Privileges.Privilege("session:view", "Sessions", "See Claude sessions", false, false),
            new Privileges.Privilege("session:control", "Sessions", "Start and stop Claude sessions", true, false),
            new Privileges.Privilege("coder:use", "Coder", "Open the workspace", true, false),
            new Privileges.Privilege("admin:users", "Admin", "Approve and manage accounts", false, true));

    /** Made-up example roles, in the order they are listed: guests may read the notes, editors change them too. */
    static final Map<String, List<String>> STARTER_ROLES = new LinkedHashMap<>();
    static {
        STARTER_ROLES.put("guest", List.of("notes:view"));
        STARTER_ROLES.put("editor", List.of("notes:view", "notes:edit"));
    }

    private final JdbcClient jdbc;

    public Catalog(JdbcClient jdbc) {
        this.jdbc = jdbc;
        if (!reload()) log.info("Roles not read yet; only the owner gets in until the database answers");
        Thread t = new Thread(this::keepReading, "catalog-reader");
        t.setDaemon(true);
        t.start();
    }

    private void keepReading() {
        while (true) {
            try {
                Thread.sleep(Roles.loaded() ? 60_000 : 15_000);
            } catch (InterruptedException e) {
                return;
            }
            reload();
        }
    }

    /** Makes the tables (and the starter rows on a new database), then reads them. False while the database is down. */
    boolean reload() {
        try {
            jdbc.sql(PRIVILEGES_SCHEMA).update();
            jdbc.sql(ROLES_SCHEMA).update();
            Integer rows = jdbc.sql("SELECT (SELECT count(*) FROM privileges) + (SELECT count(*) FROM roles)")
                    .query(Integer.class).single();
            if (rows != null && rows == 0) seedStarter();
            List<Privileges.Privilege> privileges = jdbc.sql(
                            "SELECT name, app, does, whole_server, owner_only FROM privileges ORDER BY position, name")
                    .query((rs, i) -> new Privileges.Privilege(rs.getString(1), rs.getString(2), rs.getString(3),
                            rs.getBoolean(4), rs.getBoolean(5)))
                    .list();
            Map<String, List<String>> roles = new LinkedHashMap<>();
            jdbc.sql("SELECT name, privileges FROM roles ORDER BY position, name")
                    .query((rs, i) -> Map.entry(rs.getString(1), split(rs.getString(2))))
                    .list()
                    .forEach(e -> roles.put(e.getKey(), e.getValue()));
            use(privileges, roles);
            return true;
        } catch (DataAccessException | IllegalStateException e) {
            log.warn("Roles not readable ({}); keeping the last ones", e.getClass().getSimpleName());
            return false;
        }
    }

    private void seedStarter() {
        int i = 0;
        for (Privileges.Privilege p : STARTER_PRIVILEGES) {
            jdbc.sql("INSERT INTO privileges (name, app, does, whole_server, owner_only, position) VALUES (?, ?, ?, ?, ?, ?)")
                    .params(p.name(), p.app(), p.does(), p.wholeServer(), p.ownerOnly(), i++).update();
        }
        i = 0;
        for (Map.Entry<String, List<String>> r : STARTER_ROLES.entrySet()) {
            jdbc.sql("INSERT INTO roles (name, privileges, position) VALUES (?, ?, ?)")
                    .params(r.getKey(), String.join(",", r.getValue()), i++).update();
        }
        log.info("A new database: made the starter roles and privileges");
    }

    private static List<String> split(String list) {
        if (list == null || list.isBlank()) return List.of();
        return Arrays.stream(list.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
    }

    /** Puts these lists in force (the owner's role is added in front by {@link Roles}). */
    static void use(List<Privileges.Privilege> privileges, Map<String, List<String>> roles) {
        Privileges.use(new ArrayList<>(privileges));
        Roles.use(roles);
    }

    /** Puts the starter lists in force, for tests that run without a database. */
    static void useStarter() {
        use(STARTER_PRIVILEGES, STARTER_ROLES);
    }
}
