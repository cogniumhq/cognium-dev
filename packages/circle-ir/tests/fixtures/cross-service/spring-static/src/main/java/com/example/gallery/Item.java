package com.example.gallery;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;

@Entity
public class Item {

    @Id
    @GeneratedValue
    private Long id;

    private String title;

    private String caption;

    private String imageUrl;

    private String website;

    private String owner;

    public Long getId() { return id; }

    public String getTitle() { return title; }

    public void setTitle(String title) { this.title = title; }

    public String getCaption() { return caption; }

    public void setCaption(String caption) { this.caption = caption; }

    public String getImageUrl() { return imageUrl; }

    public void setImageUrl(String imageUrl) { this.imageUrl = imageUrl; }

    public String getWebsite() { return website; }

    public void setWebsite(String website) { this.website = website; }

    public String getOwner() { return owner; }

    public void setOwner(String owner) { this.owner = owner; }
}
