package com.aegisone.notifications;

import com.aegisone.platform.Db.Row;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
class NotificationController {
    private final Notifier notifier;
    private final Live live;

    NotificationController(Notifier notifier, Live live) { this.notifier = notifier; this.live = live; }

    @GetMapping("/notifications")
    List<Row> list() { return notifier.mine(); }

    @PostMapping("/notifications/read")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void read() { notifier.read(); }

    @PostMapping("/live/ticket")
    Map<String, String> ticket() { return Map.of("ticket", live.ticket()); }
}
