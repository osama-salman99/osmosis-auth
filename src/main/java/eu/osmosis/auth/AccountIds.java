package eu.osmosis.auth;

import java.util.regex.Pattern;

/**
 * The id an account keeps for good. A sign-in name can be taken again once its account is removed; an id never comes
 * back, so what an app keeps for a person belongs under the id. Ids are random UUIDs the database makes
 * ({@link UserStore}), in lower case; at 36 characters none can be mistaken for a name.
 */
final class AccountIds {

    /** The owner's, who is in no table. A random UUID always has a 4 where this has a 0, so nobody else can get it. */
    static final String OWNER = "00000000-0000-0000-0000-000000000001";

    private static final Pattern VALID = Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");

    private AccountIds() {}

    static boolean wellFormed(String id) {
        return id != null && VALID.matcher(id).matches();
    }
}
