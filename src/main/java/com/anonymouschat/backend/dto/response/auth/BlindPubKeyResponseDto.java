package com.anonymouschat.backend.dto.response.auth;

public record BlindPubKeyResponseDto(
        String modulusN,        // base64
        String publicExponentE, // base64
        long keyEpoch
) {}