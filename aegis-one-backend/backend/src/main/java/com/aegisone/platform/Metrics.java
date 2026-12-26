package com.aegisone.platform;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerMapping;

import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.util.Map;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.concurrent.atomic.LongAdder;

/** Numbers for Prometheus in its text format. No customer data, no addresses, and only for whoever has the internal token. */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
class Metrics extends OncePerRequestFilter {
    private static final double[] BUCKETS = {.05, .1, .25, .5, 1, 2.5, 5, 10};
    private final Map<String, LongAdder> counters = new ConcurrentSkipListMap<>();

    @Override protected boolean shouldNotFilterAsyncDispatch() { return true; }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws ServletException, IOException {
        long start = System.nanoTime();
        try { chain.doFilter(request, response); } finally {
            // The pattern, never the real path: that one holds ids, and there would be one series for each.
            var route = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
            var labels = "method=\"" + (request.getMethod().matches("[A-Z]{3,7}") ? request.getMethod() : "OTHER") + "\",route=\"" + (route == null ? "none" : route) + "\"";
            count("aegis_http_requests_total{" + labels + ",status=\"" + response.getStatus() + "\"}");
            double seconds = (System.nanoTime() - start) / 1e9;
            for (var b : BUCKETS) if (seconds <= b) count("aegis_http_seconds_bucket{le=\"" + b + "\"}");
            count("aegis_http_seconds_bucket{le=\"+Inf\"}");
        }
    }

    private void count(String series) { counters.computeIfAbsent(series, k -> new LongAdder()).increment(); }

    @RestController
    static class Page {
        private final Metrics metrics;
        private final Settings settings;
        private final Redis redis;

        Page(Metrics metrics, Settings settings, Redis redis) { this.metrics = metrics; this.settings = settings; this.redis = redis; }

        @GetMapping(value = "/internal/metrics", produces = MediaType.TEXT_PLAIN_VALUE)
        String metrics(@RequestHeader(name = "Authorization", required = false) String token) {
            if (!Crypto.same("Bearer " + settings.internalToken(), token)) throw ApiException.unauthorized("Not for you.");
            var out = new StringBuilder();
            metrics.counters.forEach((k, v) -> out.append(k).append(' ').append(v.sum()).append('\n'));
            long waiting = 0;
            for (int i = 0; i < settings.shards(); i++) waiting += (Long) redis.call("XLEN", "aegis:ingest:" + i);
            out.append("aegis_queue_waiting{queue=\"ingest\"} ").append(waiting).append('\n');
            for (var q : new String[]{"dead", "scan:jobs", "scan:results", "cloud:jobs", "cloud:results"}) out.append("aegis_queue_waiting{queue=\"").append(q).append("\"} ").append(redis.call("XLEN", "aegis:" + q)).append('\n');
            var heap = ManagementFactory.getMemoryMXBean().getHeapMemoryUsage();
            out.append("aegis_heap_used_bytes ").append(heap.getUsed()).append("\naegis_heap_max_bytes ").append(heap.getMax()).append('\n');
            out.append("aegis_threads ").append(ManagementFactory.getThreadMXBean().getThreadCount()).append("\naegis_uptime_seconds ").append(ManagementFactory.getRuntimeMXBean().getUptime() / 1000).append('\n');
            return out.toString();
        }
    }
}
