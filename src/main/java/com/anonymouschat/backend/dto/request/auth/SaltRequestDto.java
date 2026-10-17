package com.anonymouschat.backend.dto.request.auth;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;


/**
 * POST /auth/salt/request
 *
 * The front already generated locally: id (9 digits) + pepper (256 bits,
 * never leaves the device). Only the id is sent here, so the server can
 * generate and associate a unique server_salt.
 */
public record SaltRequestDto(

        @NotBlank
        @Pattern(
                regexp = "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
                message = "Id must be a valid UUID"
        )
        String id
) {}
