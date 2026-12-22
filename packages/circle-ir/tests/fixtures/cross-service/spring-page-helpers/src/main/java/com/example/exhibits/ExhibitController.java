package com.example.exhibits;

import java.util.List;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/exhibits")
public class ExhibitController {

    private final ExhibitRepository repo;

    public ExhibitController(ExhibitRepository repo) {
        this.repo = repo;
    }

    @GetMapping
    public List<Exhibit> list() {
        return repo.findAll();
    }

    @PostMapping
    public Exhibit add(@RequestParam String caption,
                       @RequestParam String maker,
                       @RequestParam("image") MultipartFile image) {
        Exhibit e = new Exhibit();
        e.setCaption(caption);
        e.setMaker(maker);
        e.setImagePath(image.getOriginalFilename());
        return repo.save(e);
    }
}
