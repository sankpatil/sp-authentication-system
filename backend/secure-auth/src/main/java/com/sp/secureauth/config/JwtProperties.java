package com.sp.secureauth.config;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Positive;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Getter
@Setter
@Validated
@ConfigurationProperties(prefix = "jwt")
public class JwtProperties {

    @NotBlank(message = "jwt.secret must be configured")
    private String secret;

    @Positive(message = "jwt.access-token-expiration must be positive")
    private long accessTokenExpiration;

    @Positive(message = "jwt.refresh-token-expiration must be positive")
    private long refreshTokenExpiration;
}
