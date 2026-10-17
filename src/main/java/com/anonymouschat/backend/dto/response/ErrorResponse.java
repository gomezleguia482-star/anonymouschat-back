package com.anonymouschat.backend.dto.response;

public record ErrorResponse(
        String status,
        String errorCode,
        String message,
        Integer attemptsLeft
) {}
