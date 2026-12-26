package com.aegisone.attackgraph;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Set;

@RestController
@RequestMapping("/api/v1")
@PreAuthorize("hasAuthority('graph:read')")
class GraphController {
    private final GraphService service;

    GraphController(GraphService service) { this.service = service; }

    @GetMapping("/attack-graph")
    GraphService.Graph graph() { return service.graph(); }

    /** "without" plays through a fix: these connections are left out. */
    @GetMapping("/attack-paths")
    AttackPaths.Report paths(@RequestParam(required = false) Set<String> without) { return service.paths(without == null ? Set.of() : without); }
}
