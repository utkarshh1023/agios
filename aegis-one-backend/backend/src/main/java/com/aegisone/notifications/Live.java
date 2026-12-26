package com.aegisone.notifications;

import com.aegisone.platform.Caller;
import com.aegisone.platform.Callers;
import com.aegisone.platform.Crypto;
import com.aegisone.platform.Redis;
import com.aegisone.platform.Settings;
import com.aegisone.platform.Tenant;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.CloseStatus;
import org.springframework.web.socket.TextMessage;
import org.springframework.web.socket.WebSocketSession;
import org.springframework.web.socket.config.annotation.EnableWebSocket;
import org.springframework.web.socket.config.annotation.WebSocketConfigurer;
import org.springframework.web.socket.config.annotation.WebSocketHandlerRegistry;
import org.springframework.web.socket.handler.ConcurrentWebSocketSessionDecorator;
import org.springframework.web.socket.handler.TextWebSocketHandler;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Live updates. The socket only says "something changed"; the console then loads through the normal API,
 * with its permission checks. So the socket itself carries no data that could reach the wrong person.
 */
@Component
public class Live extends TextWebSocketHandler {
    private record Client(WebSocketSession socket, UUID organization, UUID user, UUID session) {}

    private final Map<String, Client> clients = new ConcurrentHashMap<>();
    private final Redis redis;
    private final Callers callers;

    Live(Redis redis, Callers callers) { this.redis = redis; this.callers = callers; }

    /** Browsers cannot send a token with a socket, so it is traded for a ticket that works once, within 30 seconds. */
    String ticket() {
        var c = Caller.current();
        var ticket = Crypto.token();
        redis.call("SET", "aegis:ticket:" + ticket, c.organizationId() + " " + c.userId() + " " + c.sessionId(), "EX", "30");
        return ticket;
    }

    @Override
    public void afterConnectionEstablished(WebSocketSession socket) throws IOException {
        var ticket = UriComponentsBuilder.fromUri(socket.getUri()).build().getQueryParams().getFirst("ticket");
        var value = ticket == null ? null : (String) redis.call("GETDEL", "aegis:ticket:" + ticket);
        if (value == null) { socket.close(new CloseStatus(4401, "no valid ticket")); return; }
        var ids = value.split(" ");
        clients.put(socket.getId(), new Client(new ConcurrentWebSocketSessionDecorator(socket, 5000, 65536), UUID.fromString(ids[0]), UUID.fromString(ids[1]), UUID.fromString(ids[2])));
    }

    @Override public void afterConnectionClosed(WebSocketSession socket, CloseStatus status) { clients.remove(socket.getId()); }

    void push(UUID organization) { clients.values().stream().filter(c -> c.organization().equals(organization)).forEach(c -> send(c, "{\"type\":\"changed\"}")); }

    private void send(Client c, String text) {
        try { c.socket().sendMessage(new TextMessage(text)); } catch (IOException | RuntimeException e) { clients.remove(c.socket().getId()); }
    }

    /** Keeps connections open, and closes those whose person was signed out or removed. */
    @Scheduled(fixedDelay = 25_000)
    void check() {
        for (var c : clients.values()) {
            if (Tenant.as(c.organization(), c.user(), () -> callers.load(c.user(), c.organization(), c.session(), null)) == null) {
                try { c.socket().close(new CloseStatus(4401, "signed out")); } catch (IOException ignored) { clients.remove(c.socket().getId()); }
            } else send(c, "{\"type\":\"ping\"}");
        }
    }

    @Configuration
    @EnableWebSocket
    static class Config implements WebSocketConfigurer {
        private final Live live;
        private final Settings settings;
        Config(Live live, Settings settings) { this.live = live; this.settings = settings; }
        @Override public void registerWebSocketHandlers(WebSocketHandlerRegistry registry) { registry.addHandler(live, "/api/v1/live").setAllowedOrigins(settings.publicUrl()); }
    }
}
