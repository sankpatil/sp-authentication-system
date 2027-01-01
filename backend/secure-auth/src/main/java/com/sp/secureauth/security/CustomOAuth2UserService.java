package com.sp.secureauth.security;

import com.sp.secureauth.entity.User;
import com.sp.secureauth.enums.UserRole;
import com.sp.secureauth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Service;

import java.util.UUID;

@Service
@RequiredArgsConstructor
@Slf4j
public class CustomOAuth2UserService extends OidcUserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public OidcUser loadUser(OidcUserRequest userRequest)
            throws OAuth2AuthenticationException {

        OidcUser oidcUser = super.loadUser(userRequest);

        String email = oidcUser.getAttribute("email");
        String fullName = oidcUser.getAttribute("name");

        if (email == null || email.isBlank()) {
            throw new OAuth2AuthenticationException(
                    new OAuth2Error("email_not_found"),
                    "Google account email not available"
            );
        }

        if (userRepository.existsByEmail(email)) {
            log.info("OAuth2 existing user: {}", email);
        } else {
            User user = new User();

            user.setFullName(
                    fullName != null && !fullName.isBlank()
                            ? fullName
                            : email
            );

            user.setEmail(email);

            // Generate an unusable random password
            user.setPassword(
                    passwordEncoder.encode(UUID.randomUUID().toString())
            );

            user.setRole(UserRole.USER);
            user.setEnabled(true);

            userRepository.save(user);

            log.info("New Google user saved: {}", email);
        }

        return oidcUser;
    }
}
