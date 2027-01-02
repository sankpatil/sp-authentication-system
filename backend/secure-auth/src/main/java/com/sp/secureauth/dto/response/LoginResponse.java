package com.sp.secureauth.dto.response;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class LoginResponse {

    private String message;
    private String email;
    private String fullName;
    private String role;
    private String accessToken;

    private String refreshToken;
}
