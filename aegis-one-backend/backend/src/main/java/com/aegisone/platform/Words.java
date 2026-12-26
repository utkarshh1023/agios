package com.aegisone.platform;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

/** Small texts for people. */
public final class Words {
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("d MMM yyyy", Locale.ENGLISH), TIME = DateTimeFormatter.ofPattern("d MMM yyyy, HH:mm 'UTC'", Locale.ENGLISH).withZone(ZoneOffset.UTC);
    private Words() {}
    public static String plural(int n, String one) { return plural(n, one, one + "s"); }
    public static String plural(int n, String one, String many) { return n + " " + (n == 1 ? one : many); }
    /** "false_positive" to "False positive" */
    public static String human(String v) { var t = v.replace('_', ' '); return t.isEmpty() ? t : Character.toUpperCase(t.charAt(0)) + t.substring(1); }
    public static String incident(int number) { return "INC-" + number; }
    public static String time(Object instant) { return instant == null ? "" : TIME.format((Instant) instant); }
    public static String day(Object date) { return date == null ? "" : DAY.format(LocalDate.parse(String.valueOf(date).substring(0, 10))); }
    public static String name(Object person, String nobody) { return person instanceof java.util.Map<?, ?> m ? (String) m.get("full_name") : nobody; }
}
