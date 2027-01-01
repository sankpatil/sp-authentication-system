package com.sp.secureauth.controller;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/admin")
public class AdminAccessController {

    @GetMapping("/access-check")
    public String checkAdminAccess() {
        return "Admin access granted";
    }
}
