package com.aegisone.search;

import com.aegisone.platform.Db.Row;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
class SearchController {
    private final SearchService service;

    SearchController(SearchService service) { this.service = service; }

    @GetMapping("/api/v1/search")
    List<Row> search(@RequestParam(defaultValue = "") String q) { return service.search(q); }
}
