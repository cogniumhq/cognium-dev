package com.example.shop;

import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

@Component
public class DataLoader implements CommandLineRunner {

    private final AnnouncementRepository announcements;

    public DataLoader(AnnouncementRepository announcements) {
        this.announcements = announcements;
    }

    @Override
    public void run(String... args) {
        Announcement a = new Announcement();
        a.setBody("<strong>Free shipping</strong> this week");
        announcements.save(a);
    }
}
