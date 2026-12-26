package com.aegisone;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;

/** Stands in for outside services, with the answers their documentation describes. */
final class Stubs {
    record Call(String method, String path, String body, Map<String, List<String>> headers) {}
    record Reply(int status, String body) {}

    static final int PORT = Stack.port();
    static final List<Call> CALLS = new CopyOnWriteArrayList<>();
    /** Path prefix to answer. The longest matching prefix wins. */
    static final Map<String, Function<Call, Reply>> ANSWERS = new ConcurrentHashMap<>();

    static {
        try {
            var server = HttpServer.create(new InetSocketAddress("localhost", PORT), 0);
            server.createContext("/", x -> {
                var call = new Call(x.getRequestMethod(), x.getRequestURI().toString(), new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8), Map.copyOf(x.getRequestHeaders()));
                CALLS.add(call);
                var answer = ANSWERS.entrySet().stream().filter(e -> call.path().startsWith(e.getKey())).max(java.util.Comparator.comparingInt(e -> e.getKey().length())).map(e -> e.getValue().apply(call)).orElse(new Reply(404, "{}"));
                var data = answer.body().getBytes(StandardCharsets.UTF_8);
                x.getResponseHeaders().add("Content-Type", "application/json");
                x.sendResponseHeaders(answer.status(), data.length);
                x.getResponseBody().write(data);
                x.close();
            });
            server.start();
        } catch (IOException e) { throw new IllegalStateException(e); }
    }

    /** TXT records by domain, answered over real DNS. */
    static final Map<String, String> TXT = new ConcurrentHashMap<>();
    static final int DNS_PORT;

    static {
        try {
            var socket = new java.net.DatagramSocket(0, java.net.InetAddress.getByName("localhost"));
            DNS_PORT = socket.getLocalPort();
            Thread.startVirtualThread(() -> {
                while (true) {
                    try {
                        var p = new java.net.DatagramPacket(new byte[512], 512);
                        socket.receive(p);
                        var q = java.util.Arrays.copyOf(p.getData(), p.getLength());
                        var name = new StringBuilder();
                        int i = 12;
                        for (; q[i] != 0; i += q[i] + 1) name.append(name.isEmpty() ? "" : ".").append(new String(q, i + 1, q[i]));
                        var value = TXT.get(name.toString());
                        var out = new java.io.ByteArrayOutputStream();
                        out.write(new byte[]{q[0], q[1], (byte) 0x81, (byte) (value == null ? 0x83 : 0x80), 0, 1, 0, (byte) (value == null ? 0 : 1), 0, 0, 0, 0});
                        out.write(q, 12, i + 5 - 12);
                        if (value != null) {
                            out.write(new byte[]{(byte) 0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 1, 0, (byte) (value.length() + 1), (byte) value.length()});
                            out.write(value.getBytes());
                        }
                        socket.send(new java.net.DatagramPacket(out.toByteArray(), out.size(), p.getSocketAddress()));
                    } catch (IOException | RuntimeException ignored) { /* next question */ }
                }
            });
        } catch (IOException e) { throw new IllegalStateException(e); }
    }

    static void on(String path, String body) { ANSWERS.put(path, c -> new Reply(200, body)); }
    private Stubs() {}
}
