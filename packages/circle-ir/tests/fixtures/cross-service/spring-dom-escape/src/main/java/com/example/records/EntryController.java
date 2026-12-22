package com.example.records;

import java.util.List;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/records")
public class EntryController {

    private final EntryRepository repo;

    public EntryController(EntryRepository repo) {
        this.repo = repo;
    }

    @GetMapping
    public List<Entry> all() {
        return repo.findAll();
    }

    @PostMapping
    public Entry create(@RequestParam String label, @RequestParam("file") MultipartFile file) {
        Entry entry = new Entry();
        entry.setLabel(label);
        entry.setPicture("/media/" + file.getOriginalFilename());
        entry.setOrigin("import");
        return repo.save(entry);
    }
}
