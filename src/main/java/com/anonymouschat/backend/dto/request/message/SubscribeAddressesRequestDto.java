package com.anonymouschat.backend.dto.request.message;

import java.util.List;

public record SubscribeAddressesRequestDto(
        List<String> addresses
) {}