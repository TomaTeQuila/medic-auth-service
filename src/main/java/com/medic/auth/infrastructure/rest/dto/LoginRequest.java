package com.medic.auth.infrastructure.rest.dto;

public record LoginRequest(
        String email,
        String password
) {}
