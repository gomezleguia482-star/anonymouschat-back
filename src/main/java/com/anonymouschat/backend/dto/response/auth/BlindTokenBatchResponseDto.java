package com.anonymouschat.backend.dto.response.auth;

import java.util.List;

public record BlindTokenBatchResponseDto(
        List<String> signatures,  // firmas ciegas, MISMO ORDEN que blindedList del request
        long keyEpoch
) {}