package com.anonymouschat.backend.dto.request.auth;

import java.util.List;

public record BlindTokenBatchRequestDto(
        List<String> blindedList,
        long keyEpoch
) {}