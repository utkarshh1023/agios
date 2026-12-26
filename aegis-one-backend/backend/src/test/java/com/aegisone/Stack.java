package com.aegisone;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Pattern;

/** What Core needs around it, started once for all tests: PostgreSQL with the real migrations, Redis, and a mail server that keeps the mail. */
final class Stack {
    record Mail(String to, String text) {}

    static final List<Mail> MAILS = new CopyOnWriteArrayList<>();
    static final int REDIS = port(), SMTP = port(), PG = port();
    static final String JDBC;

    static {
        try {
            var run = new ProcessBuilder(Path.of("../database/tests/run.sh").toAbsolutePath().toString()).redirectErrorStream(true);
            run.environment().put("KEEP", "1");
            run.environment().put("TEST_LISTEN", "localhost");
            run.environment().put("TEST_PGPORT", String.valueOf(PG));
            var p = run.start();
            var out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            if (p.waitFor() != 0) throw new IllegalStateException(out);
            var dir = Pattern.compile("PGHOST=(\\S+)").matcher(out);
            dir.find();
            JDBC = "jdbc:postgresql://localhost:" + PG + "/aegis_test?stringtype=unspecified";
            var redis = new ProcessBuilder("redis-server", "--port", String.valueOf(REDIS), "--save", "", "--bind", "127.0.0.1").redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
            var data = dir.group(1);
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                redis.destroy();
                try {
                    var stop = List.of("/usr/lib/postgresql/16/bin/pg_ctl", "-D", data + "/data", "-m", "immediate", "stop");
                    new ProcessBuilder(System.getProperty("user.name").equals("root") ? java.util.stream.Stream.concat(java.util.stream.Stream.of("runuser", "-u", "postgres", "--"), stop.stream()).toList() : stop).start().waitFor();
                } catch (IOException | InterruptedException ignored) { /* the machine cleans up /tmp */ }
            }));
            Thread.startVirtualThread(Stack::smtp);
        } catch (IOException | InterruptedException e) { throw new IllegalStateException(e); }
    }

    static int port() { try (var s = new ServerSocket(0)) { return s.getLocalPort(); } catch (IOException e) { throw new IllegalStateException(e); } }

    private static void smtp() {
        try (var server = new ServerSocket(SMTP)) {
            while (true) { var s = server.accept(); Thread.startVirtualThread(() -> talk(s)); }
        } catch (IOException e) { throw new IllegalStateException(e); }
    }

    private static void talk(Socket s) {
        try (s; var in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8)); var out = s.getOutputStream()) {
            out.write("220 test\r\n".getBytes());
            String to = null;
            for (String line; (line = in.readLine()) != null; ) {
                var reply = "250 ok";
                if (line.startsWith("RCPT TO:")) to = line.replaceAll(".*<(.*)>.*", "$1");
                if (line.equals("QUIT")) reply = "221 bye";
                if (line.equals("DATA")) {
                    out.write("354 go\r\n".getBytes());
                    var text = new StringBuilder();
                    while (!(line = in.readLine()).equals(".")) text.append(line).append('\n');
                    MAILS.add(new Mail(to, text.toString()));
                }
                out.write((reply + "\r\n").getBytes());
            }
        } catch (IOException ignored) { /* the client left */ }
    }

    /** SQL as the superuser, for preparing and for tampering. */
    static void sql(String... statements) {
        try (var c = DriverManager.getConnection(JDBC, "postgres", ""); var st = c.createStatement()) { for (var s : statements) st.execute(s); } catch (java.sql.SQLException e) { throw new IllegalStateException(e); }
    }

    static String query(String sql) {
        try (var c = DriverManager.getConnection(JDBC, "postgres", ""); var rs = c.createStatement().executeQuery(sql)) { return rs.next() ? rs.getString(1) : null; } catch (java.sql.SQLException e) { throw new IllegalStateException(e); }
    }
}
