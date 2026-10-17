package com.anonymouschat.backend.dto.request.message;

/**
 * recipientId (accountId) -> recipientAddress (mySessionId del
 * destinatario, o hash de OPK para el primer mensaje de una
 * conversación nueva). El server nunca sabe qué cuenta hay detrás de
 * esta dirección.
 */
public record SendMessageRequestDto(
        String recipientAddress,
        String encryptedEnvelope
) {}