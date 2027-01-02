package com.sp.secureauth.security;

import com.sp.secureauth.dto.response.LoginResponse;
import com.sp.secureauth.service.AuthCodeService;
import com.sp.secureauth.service.AuthService;
import org.springframework.beans.factory.ObjectProvider;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;

@Component
@RequiredArgsConstructor
@Slf4j
public class OAuth2SuccessHandler implements AuthenticationSuccessHandler {

    private final ObjectProvider<AuthService> authService;
    private final AuthCodeService authCodeService;

    @Value("${app.frontend-url}")
    private String frontendUrl;

    @Override
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) throws IOException {

        try {
            String email = resolveEmail(authentication);

            LoginResponse loginResponse =
                    authService.getObject().oauth2Login(email);

            String code = authCodeService.createAuthCode(loginResponse);

            String redirectUrl = frontendUrl
                    + "/auth/callback?code=" + code;

            log.info("OAuth2 login successful for {}", email);

            response.sendRedirect(redirectUrl);

        } catch (Exception e) {
            log.error("OAuth2 login failed", e);

            response.sendRedirect(
                    frontendUrl + "/auth/callback?error=login_failed"
            );
        }
    }

    private String resolveEmail(Authentication authentication) {

        if (authentication.getPrincipal() instanceof OidcUser oidcUser) {
            return oidcUser.getEmail();
        }

        if (authentication instanceof OAuth2AuthenticationToken token
                && token.getPrincipal() instanceof OidcUser oidcUser) {
            return oidcUser.getEmail();
        }

        throw new IllegalStateException("OAuth2 principal is not an OIDC user");
    }
}
