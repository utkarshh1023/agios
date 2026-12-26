package com.aegisone.platform;

/** Pieces of SQL that several modules share. */
public final class Sql {
    private Sql() {}
    /** A person as {id, full_name}, or null. */
    public static String person(String column) { return "(SELECT jsonb_build_object('id', p.id, 'full_name', p.full_name) FROM users p WHERE p.id = " + column + ")"; }
    public static final String RANK = "array_position(ARRAY['critical','high','medium','low','informational'], cast(%s AS text))";
    public static String rank(String column) { return RANK.formatted(column); }
}
