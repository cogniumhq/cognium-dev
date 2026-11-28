package com.example.gallery;

import java.util.List;
import java.util.Map;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/items")
public class ItemController {

    private final ItemRepository repository;

    public ItemController(ItemRepository repository) {
        this.repository = repository;
    }

    @GetMapping
    public List<Item> all() {
        return repository.findAll();
    }

    @GetMapping("/{id}")
    public Item one(@PathVariable Long id) {
        return repository.findById(id).orElseThrow();
    }

    @PostMapping
    public Item create(@RequestParam String title,
                       @RequestParam String caption,
                       @RequestParam String website,
                       @RequestParam("file") MultipartFile file) {
        Item item = new Item();
        item.setTitle(title);
        item.setCaption(caption);
        item.setWebsite(website);
        item.setImageUrl("/uploads/" + file.getOriginalFilename());
        item.setOwner("gallery");
        return repository.save(item);
    }

    @GetMapping("/info")
    public Map<String, String> info() {
        return Map.of("version", "1.4.0", "motd", "<b>Welcome</b>");
    }
}
