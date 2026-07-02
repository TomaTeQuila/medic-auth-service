package com.medic.auth.infrastructure.rest.dto;

public record RegisterRequest(
        String email,
        String password,
        String fullName,
        String phone,
        Boolean debugAutoVerify
) {}
