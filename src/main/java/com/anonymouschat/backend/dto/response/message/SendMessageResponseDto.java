package com.anonymouschat.backend.dto.response.message;

public record SendMessageResponseDto(
        boolean success,
        Long queuedMessageId
) {}