package com.anonymouschat.backend.dto.response.auth;

/**
 * Response of POST /auth/register
 *
 * Registration immediately logs the user in (implicit login). The
 * access token is short-lived and kept by the client in memory/volatile
 * storage; the refresh token lives in Redis server-side and is handed
 * to the client to be stored alongside it (NOT in EncryptedSharedPreferences
 * next to the pepper -- session data must stay separate from identity data).
 */
public record RegisterResponseDto(
        String id,
        String accessToken
) {}