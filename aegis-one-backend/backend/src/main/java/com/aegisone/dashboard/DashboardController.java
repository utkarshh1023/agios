package com.aegisone.dashboard;

import com.aegisone.platform.ApiException;
import com.aegisone.platform.Db.Row;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/dashboard")
class DashboardController {
    private final DashboardService service;

    DashboardController(DashboardService service) { this.service = service; }

    @GetMapping("/overview")
    @PreAuthorize("hasAuthority('dashboard:read')")
    Map<String, Object> overview() { return service.overview(); }

    @GetMapping("/security-score")
    @PreAuthorize("hasAuthority('dashboard:read')")
    Map<String, Object> score() { return service.score(); }

    @PutMapping("/security-score/weights")
    @PreAuthorize("hasAuthority('score:configure')")
    Map<String, Object> weights(@RequestBody Map<String, Integer> weights) { return service.setWeights(weights); }

    @GetMapping("/threat-trends")
    @PreAuthorize("hasAuthority('dashboard:read')")
    List<Row> trends(@RequestParam(defaultValue = "30") int days) {
        if (!List.of(1, 7, 30).contains(days)) throw ApiException.invalid("Choose 1, 7 or 30 days.");
        return service.trends(days);
    }
}
