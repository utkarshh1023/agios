package com.aegisone.platform;

import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import tools.jackson.databind.json.JsonMapper;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** SQL with named parameters. Rows come back as ordered maps whose keys are the API's own field names. */
@Component
public class Db {
    /** One result row. */
    public static class Row extends LinkedHashMap<String, Object> {
        public String text(String key) { var v = get(key); return v == null ? null : v.toString(); }
        public int number(String key) { return get(key) instanceof Number n ? n.intValue() : 0; }
        public boolean is(String key) { return Boolean.TRUE.equals(get(key)); }
        public java.util.UUID id(String key) { return (java.util.UUID) get(key); }
        public Row with(String key, Object value) { put(key, value); return this; }
        public Row without(String... keys) { for (var k : keys) remove(k); return this; }
    }

    private final NamedParameterJdbcTemplate jdbc;
    private final JsonMapper json;

    Db(NamedParameterJdbcTemplate jdbc, JsonMapper json) { this.jdbc = jdbc; this.json = json; }

    private final RowMapper<Row> mapper = (rs, n) -> {
        var row = new Row();
        var meta = rs.getMetaData();
        for (int i = 1; i <= meta.getColumnCount(); i++) row.put(meta.getColumnLabel(i), value(rs, i, meta.getColumnTypeName(i)));
        return row;
    };

    private Object value(ResultSet rs, int i, String type) throws SQLException {
        var text = rs.getString(i);
        if (text == null) return null;
        return switch (type) {
            case "jsonb", "json" -> json.readValue(text, Object.class);
            case "timestamptz" -> rs.getObject(i, OffsetDateTime.class).toInstant();
            case "date" -> rs.getDate(i).toLocalDate();
            case "int2", "int4" -> rs.getInt(i);
            case "int8", "bigserial" -> rs.getLong(i);
            case "numeric", "float8" -> rs.getDouble(i);
            case "bool" -> rs.getBoolean(i);
            case "uuid" -> rs.getObject(i);
            default -> type.startsWith("_") ? Arrays.asList((Object[]) rs.getArray(i).getArray()) : text;
        };
    }

    private MapSqlParameterSource params(Object... pairs) {
        // Outside a transaction no tenant is set and every answer would be empty. That is a bug, so say so.
        if (!TransactionSynchronizationManager.isActualTransactionActive()) throw new IllegalStateException("database access outside a transaction");
        var map = new MapSqlParameterSource();
        for (int i = 0; i < pairs.length; i += 2) {
            var v = pairs[i + 1];
            map.addValue((String) pairs[i], switch (v) {
                case null -> null;
                case java.time.Instant t -> t.atOffset(java.time.ZoneOffset.UTC);
                case java.util.UUID u -> u;
                case Enum<?> e -> e.name();
                case Map<?, ?> m -> json.writeValueAsString(m);
                default -> v;
            });
        }
        return map;
    }

    public List<Row> list(String sql, Object... pairs) { return jdbc.query(sql, params(pairs), mapper); }
    public Optional<Row> find(String sql, Object... pairs) { return list(sql, pairs).stream().findFirst(); }
    public Row one(String sql, Object... pairs) { return list(sql, pairs).getFirst(); }
    public int change(String sql, Object... pairs) { return jdbc.update(sql, params(pairs)); }
    public <T> T value(Class<T> type, String sql, Object... pairs) { return jdbc.queryForObject(sql, params(pairs), type); }
    public <T> List<T> values(Class<T> type, String sql, Object... pairs) { return jdbc.queryForList(sql, params(pairs), type); }
    public String json(Object value) { return json.writeValueAsString(value); }
    public JsonMapper mapper() { return json; }

    /** A page of a list. The cursor is the number of rows already seen; lists here are short enough for that. */
    public Map<String, Object> page(String sql, String order, Integer limit, String cursor, Object... pairs) {
        int size = Math.clamp(limit == null ? 50 : limit, 1, 200), from;
        try {
            from = cursor == null || cursor.isEmpty() ? 0 : Math.max(0, Integer.parseInt(cursor));
        } catch (NumberFormatException e) {
            throw ApiException.invalid("The cursor is not valid.");
        }
        var rows = list("SELECT * FROM (" + sql + ") listed ORDER BY " + order + " LIMIT " + (size + 1) + " OFFSET " + from, pairs);
        int total = from == 0 && rows.size() <= size ? rows.size() : value(Integer.class, "SELECT count(*) FROM (" + sql + " LIMIT 10001) counted", pairs);
        var result = new LinkedHashMap<String, Object>();
        result.put("items", rows.size() > size ? rows.subList(0, size) : rows);
        result.put("next_cursor", rows.size() > size ? String.valueOf(from + size) : null);
        result.put("total", total);
        return result;
    }

    /** Search text for ILIKE, with its own wildcards made harmless. */
    public static String like(String q) { return q == null || q.isBlank() ? "%" : "%" + q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"; }
    /** "a,b" as a list for "= ANY". Empty means no filter. */
    public static String[] set(String q) { return q == null || q.isBlank() ? new String[0] : q.split(","); }
}
