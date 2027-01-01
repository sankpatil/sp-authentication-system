package com.sp.secureauth.dto.response;

import com.sp.secureauth.enums.UserRole;

import java.time.LocalDateTime;

public record UserProfileResponse(
        Long id,
        String fullName,
        String email,
        UserRole role,
        boolean enabled,
        LocalDateTime createdAt
) {
}
