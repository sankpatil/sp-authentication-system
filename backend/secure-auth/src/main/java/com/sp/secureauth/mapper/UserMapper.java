package com.sp.secureauth.mapper;

import com.sp.secureauth.dto.response.AuthResponse;
import com.sp.secureauth.dto.response.LoginResponse;
import com.sp.secureauth.dto.request.RegisterRequest;
import com.sp.secureauth.entity.User;
import org.mapstruct.Mapper;
import org.mapstruct.Mapping;

@Mapper(componentModel = "spring")
public interface UserMapper {

    @Mapping(target = "id", ignore = true)
    @Mapping(target = "role", ignore = true)
    @Mapping(target = "enabled", ignore = true)
    @Mapping(target = "tokenVersion", ignore = true)
    @Mapping(target = "createdAt", ignore = true)
    User toEntity(RegisterRequest request);

    @Mapping(target = "message", constant = "Registration successful")
    AuthResponse toAuthResponse(User user);

    @Mapping(target = "message", constant = "Login successful")
    @Mapping(target = "accessToken", ignore = true)
    @Mapping(target = "refreshToken", ignore = true)
    LoginResponse toLoginResponse(User user);

}
