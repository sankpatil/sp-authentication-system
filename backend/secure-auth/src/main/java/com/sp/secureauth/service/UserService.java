package com.sp.secureauth.service;

import com.sp.secureauth.dto.request.ChangePasswordRequest;
import com.sp.secureauth.dto.request.UpdateProfileRequest;
import com.sp.secureauth.dto.response.UserProfileResponse;
import com.sp.secureauth.entity.RefreshToken;
import com.sp.secureauth.entity.User;
import com.sp.secureauth.repository.RefreshTokenRepository;
import com.sp.secureauth.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
@RequiredArgsConstructor
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final RefreshTokenRepository refreshTokenRepository;

    @Transactional(readOnly = true)
    public UserProfileResponse getCurrentUserProfile(String email) {

        User user = userRepository.findByEmail(email)
                .orElseThrow(() ->
                        new UsernameNotFoundException("User not found"));

        return new UserProfileResponse(
                user.getId(),
                user.getFullName(),
                user.getEmail(),
                user.getRole(),
                user.isEnabled(),
                user.getCreatedAt()
        );
    }

    @Transactional
    public UserProfileResponse updateCurrentUserProfile(
            String email,
            UpdateProfileRequest request
    ) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() ->
                        new UsernameNotFoundException("User not found"));

        user.setFullName(request.fullName().trim());

        User updatedUser = userRepository.save(user);

        return new UserProfileResponse(
                updatedUser.getId(),
                updatedUser.getFullName(),
                updatedUser.getEmail(),
                updatedUser.getRole(),
                updatedUser.isEnabled(),
                updatedUser.getCreatedAt()
        );
    }

    @Transactional
    public void changePassword(
            String email,
            ChangePasswordRequest request
    ) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() ->
                        new UsernameNotFoundException("User not found"));

        if (!passwordEncoder.matches(
                request.currentPassword(),
                user.getPassword())) {
            throw new BadCredentialsException("Current password is incorrect");
        }

        if (passwordEncoder.matches(
                request.newPassword(),
                user.getPassword())) {
            throw new IllegalArgumentException(
                    "New password must be different from current password");
        }

        user.setPassword(
                passwordEncoder.encode(request.newPassword())
        );

        user.setTokenVersion(
                (user.getTokenVersion() == null ? 0 : user.getTokenVersion()) + 1
        );

        userRepository.save(user);

        List<RefreshToken> activeRefreshTokens =
                refreshTokenRepository.findAllByUserIdAndRevokedFalse(user.getId());

        for (RefreshToken refreshToken : activeRefreshTokens) {
            refreshToken.setRevoked(true);
        }

        refreshTokenRepository.saveAll(activeRefreshTokens);
    }
}
