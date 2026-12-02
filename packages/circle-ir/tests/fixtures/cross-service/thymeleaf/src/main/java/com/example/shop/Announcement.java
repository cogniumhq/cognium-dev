package com.example.shop;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;

@Entity
public class Announcement {

    @Id
    @GeneratedValue
    private Long id;

    private String body;

    public Long getId() { return id; }

    public String getBody() { return body; }

    public void setBody(String body) { this.body = body; }
}
