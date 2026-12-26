package com.aegisone.platform;

import jakarta.annotation.PreDestroy;
import org.springframework.stereotype.Component;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedDeque;

/**
 * The dozen Redis commands Core uses, over the plain RESP2 protocol. A full client library would bring
 * its own thread pools and event loop for no gain here.
 */
@Component
public class Redis {
    public static class Unavailable extends RuntimeException { Unavailable(Throwable cause) { super("Redis is unavailable", cause); } }
    public static class Refused extends RuntimeException { Refused(String message) { super(message); } }

    private final URI uri;
    private final ConcurrentLinkedDeque<Connection> idle = new ConcurrentLinkedDeque<>();

    Redis(Settings settings) { uri = URI.create(settings.redisUrl()); }

    private class Connection implements AutoCloseable {
        final Socket socket = new Socket();
        final BufferedInputStream in;

        Connection() throws IOException {
            socket.connect(new InetSocketAddress(uri.getHost(), uri.getPort() < 0 ? 6379 : uri.getPort()), 2000);
            socket.setSoTimeout(5000);
            socket.setTcpNoDelay(true);
            in = new BufferedInputStream(socket.getInputStream());
            if (uri.getRawUserInfo() != null) {
                var parts = uri.getRawUserInfo().split(":", 2);
                var password = URLDecoder.decode(parts[parts.length - 1], StandardCharsets.UTF_8);
                if (parts.length == 1 || parts[0].isEmpty()) send("AUTH", password); else send("AUTH", URLDecoder.decode(parts[0], StandardCharsets.UTF_8), password);
            }
        }

        Object send(String... args) throws IOException {
            var out = new java.io.ByteArrayOutputStream();
            out.write(("*" + args.length + "\r\n").getBytes(StandardCharsets.US_ASCII));
            for (var a : args) {
                var data = a.getBytes(StandardCharsets.UTF_8);
                out.write(("$" + data.length + "\r\n").getBytes(StandardCharsets.US_ASCII));
                out.write(data);
                out.write('\r');
                out.write('\n');
            }
            out.writeTo(socket.getOutputStream());
            return read();
        }

        private String line() throws IOException {
            var line = new StringBuilder();
            for (int c; (c = in.read()) != '\r'; ) {
                if (c < 0) throw new IOException("connection closed");
                line.append((char) c);
            }
            in.read();
            return line.toString();
        }

        private Object read() throws IOException {
            var line = line();
            var rest = line.substring(1);
            switch (line.charAt(0)) {
                case '+': return rest;
                case '-': throw new Refused(rest);
                case ':': return Long.parseLong(rest);
                case '$': {
                    int size = Integer.parseInt(rest);
                    if (size < 0) return null;
                    var data = in.readNBytes(size + 2);
                    if (data.length < size + 2) throw new IOException("connection closed");
                    return new String(data, 0, size, StandardCharsets.UTF_8);
                }
                case '*': {
                    int size = Integer.parseInt(rest);
                    if (size < 0) return null;
                    var list = new ArrayList<Object>(size);
                    for (int i = 0; i < size; i++) list.add(read());
                    return list;
                }
                default: throw new IOException("unexpected reply");
            }
        }

        @Override public void close() { try { socket.close(); } catch (IOException ignored) { /* already gone */ } }
    }

    public Object call(String... args) {
        for (int attempt = 0; ; attempt++) {
            var connection = idle.pollFirst();
            boolean reused = connection != null;
            try {
                if (connection == null) connection = new Connection();
                var reply = connection.send(args);
                idle.addFirst(connection);
                return reply;
            } catch (Refused e) {
                idle.addFirst(connection); // Redis answered; the connection is fine
                throw e;
            } catch (IOException e) {
                if (connection != null) connection.close();
                if (!reused || attempt > 20) throw new Unavailable(e); // an idle connection may have been cut: try another
            }
        }
    }

    public void add(String stream, Map<String, String> fields) {
        var args = new ArrayList<>(List.of("XADD", stream, "MAXLEN", "~", "1000000", "*"));
        fields.forEach((k, v) -> { args.add(k); args.add(v); });
        call(args.toArray(String[]::new));
    }

    public record Message(String id, Map<String, String> fields) {}

    public void group(String stream, String group) {
        try { call("XGROUP", "CREATE", stream, group, "0", "MKSTREAM"); } catch (Refused e) { if (!e.getMessage().contains("BUSYGROUP")) throw e; }
    }

    /** New messages, and those another instance took more than a minute ago without finishing. */
    @SuppressWarnings("unchecked")
    public List<Message> take(String stream, String group, int count) {
        var result = new ArrayList<Message>();
        var claimed = (List<Object>) call("XAUTOCLAIM", stream, group, "core", "60000", "0", "COUNT", String.valueOf(count));
        collect((List<Object>) claimed.get(1), result);
        var fresh = (List<Object>) call("XREADGROUP", "GROUP", group, "core", "COUNT", String.valueOf(count), "STREAMS", stream, ">");
        if (fresh != null) for (var s : fresh) collect((List<Object>) ((List<Object>) s).get(1), result);
        return result;
    }

    @SuppressWarnings("unchecked")
    private static void collect(List<Object> entries, List<Message> into) {
        for (var e : entries) {
            if (!(e instanceof List<?> pair) || !(pair.get(1) instanceof List<?> flat)) continue;
            var fields = new LinkedHashMap<String, String>();
            for (int i = 0; i + 1 < flat.size(); i += 2) fields.put((String) flat.get(i), (String) flat.get(i + 1));
            into.add(new Message((String) pair.get(0), fields));
        }
    }

    public void done(String stream, String group, String id) { call("XACK", stream, group, id); call("XDEL", stream, id); }

    /** Counts a use of "key" in the current minute and says whether it is still within the limit. */
    public boolean within(String key, int limit) {
        var name = "aegis:limit:" + key + ":" + System.currentTimeMillis() / 60_000;
        long n = (Long) call("INCR", name);
        if (n == 1) call("EXPIRE", name, "120");
        return n <= limit;
    }

    @PreDestroy
    void close() { idle.forEach(Connection::close); }
}
