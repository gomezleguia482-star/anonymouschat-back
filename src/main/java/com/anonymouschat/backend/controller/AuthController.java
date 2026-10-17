package com.anonymouschat.backend.controller;

import com.anonymouschat.backend.dto.request.auth.*;
import com.anonymouschat.backend.dto.response.auth.*;
import com.anonymouschat.backend.service.AuthService;
import com.anonymouschat.backend.service.BlindSignatureService;
import com.anonymouschat.backend.service.RateLimitService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.math.BigInteger;
import java.security.Principal;
import java.util.*;
import java.util.regex.Pattern;

@RestController
@RequestMapping("/anonymouschat/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final BlindSignatureService blindSignatureService;
    private final RateLimitService rateLimitService;

    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    );

    @PostMapping("/salt/request")
    public ResponseEntity<?> requestSalt(@Valid
                                         @RequestBody SaltRequestDto request,
                                         HttpServletRequest httpRequest) {

        if (request.id() == null || request.id().isBlank()) {
            return buildErrorResponse("id is required");
        }
        if (!UUID_PATTERN.matcher(request.id()).matches()) {
            return buildErrorResponse("id must be a valid UUID");
        }

        String deviceId = httpRequest.getHeader("X-Device-Id");
        if (deviceId == null || deviceId.isBlank()) {
            return buildErrorResponse("Device identification required");
        }

        SaltResponseDto response = authService.requestSalt(request, deviceId);

        return ResponseEntity.ok(response);
    }

    @PostMapping("/register")
    public ResponseEntity<?> register(@Valid
                                      @RequestBody RegisterRequestDto request,
                                      HttpServletRequest httpRequest) {

        if (request.id() == null || request.id().isBlank()) {
            return buildErrorResponse("id is required");
        }
        if (!UUID_PATTERN.matcher(request.id()).matches()) {
            return buildErrorResponse("id must be a valid UUID");
        }

        if (request.h1() == null || request.h1().isBlank()) {
            return buildErrorResponse("h1 is required");
        }

        String deviceId = httpRequest.getHeader("X-Device-Id");
        if (deviceId == null || deviceId.isBlank()) {
            return buildErrorResponse("Device identification required");
        }

        RegisterResponseDto response = authService.register(request, deviceId);

        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/login/salt")
    public ResponseEntity<?> getSaltForLogin(@Valid @RequestBody SaltRequestDto request) {

        if (request.id() == null || request.id().isBlank()) {
            return buildErrorResponse("id is required");
        }

        if (!UUID_PATTERN.matcher(request.id()).matches()) {
            return buildErrorResponse("id must be a valid UUID");
        }

        SaltResponseDto response = authService.getSaltForLogin(request.id());

        return ResponseEntity.ok(response);
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@Valid @RequestBody LoginRequestDto request) {

        if (request.id() == null || request.id().isBlank()) {
            return buildErrorResponse("id is required");
        }
        if (!UUID_PATTERN.matcher(request.id()).matches()) {
            return buildErrorResponse("id must be a valid UUID");
        }
        if (request.h1() == null || request.h1().isBlank()) {
            return buildErrorResponse("h1 is required");
        }

        RegisterResponseDto response = authService.login(request);

        return ResponseEntity.ok(response);
    }

    /**
     * Clave pública RSA vigente para firma ciega + su epoch. PÚBLICO
     * a propósito -- no requiere JWT. Pedir la clave no revela nada
     * sobre quién sos, así que no hay motivo para exigir auth acá; lo
     * que sí requiere JWT es el paso siguiente (/blind-token), que es
     * el único punto donde el JWT real y el proceso de emisión del
     * token anónimo conviven.
     */
    @GetMapping("/blind-pubkey")
    public ResponseEntity<?> getBlindPublicKey() {
        BlindSignatureService.PublicKeyMaterial material = blindSignatureService.getCurrentPublicKey();
        return ResponseEntity.ok(new BlindPubKeyResponseDto(
                material.modulusN(),
                material.publicExponentE(),
                material.keyEpoch()
        ));
    }

    /**
     * BATCH: firma a ciegas una LISTA de valores cegados en una sola
     * request, en vez de una petición HTTP por token (antes: 8
     * round-trips para un lote; ahora: 1). El orden de "signatures" en
     * la respuesta corresponde 1 a 1 con el orden de "blindedList" en
     * el request -- el cliente empareja por índice.
     *
     * Mismo criterio de auth y rate-limit que antes -- requiere JWT
     * válido, contado por accountId real (transitorio, nunca
     * persistido junto al token).
     */
    @PostMapping("/blind-token")
    public ResponseEntity<?> requestBlindTokenBatch(
            @RequestBody BlindTokenBatchRequestDto request,
            Principal principal) {

        if (principal == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        String accountId = principal.getName();
        if (!rateLimitService.registerBlindTokenAttempt(accountId)) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).body(Map.of(
                    "errorCode", "RATE_LIMITED",
                    "message", "Too many blind-token requests, try again later"
            ));
        }

        if (request.blindedList() == null || request.blindedList().isEmpty()) {
            return buildErrorResponse("blindedList is required and cannot be empty");
        }

        // Tope defensivo -- ningún cliente legítimo debería pedir más
        // de un lote razonable de una sola vez (el pool normal pide 8).
        if (request.blindedList().size() > 32) {
            return buildErrorResponse("blindedList too large -- max 32 per request");
        }

        if (!blindSignatureService.isEpochValid(request.keyEpoch())) {
            return ResponseEntity.status(HttpStatus.GONE).body(Map.of(
                    "errorCode", "EPOCH_EXPIRED",
                    "message", "Key epoch no longer valid -- fetch a fresh public key and retry"
            ));
        }

        try {
            List<String> signatures = new ArrayList<>();
            for (String blindedB64 : request.blindedList()) {
                BigInteger blinded = new BigInteger(1, Base64.getDecoder().decode(blindedB64));
                BigInteger blindSignature = blindSignatureService.signBlinded(blinded, request.keyEpoch());
                signatures.add(Base64.getEncoder().encodeToString(blindSignature.toByteArray()));
            }

            return ResponseEntity.ok(new BlindTokenBatchResponseDto(signatures, request.keyEpoch()));
        } catch (Exception e) {
            return buildErrorResponse("Failed to process blind signature batch request");
        }
    }

    /**
     * Activa/desactiva el "modo pánico" (security wipe) para la
     * cuenta autenticada. Requiere JWT -- el accountId se saca del
     * Principal verificado, nunca del body, para que nadie pueda
     * tocar el toggle de otra cuenta.
     */
    @org.springframework.web.bind.annotation.PatchMapping("/security-wipe")
    public ResponseEntity<?> setSecurityWipe(
            @RequestBody SecurityWipeRequestDto request,
            Principal principal) {

        if (principal == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        boolean result = authService.setSecurityWipeEnabled(principal.getName(), request.enabled());

        return ResponseEntity.ok(new SecurityWipeResponseDto(result));
    }

    /**
     * Lee el estado actual del "modo pánico" -- requiere JWT, mismo
     * criterio que el PATCH: el accountId sale del Principal
     * verificado, nunca de un parámetro.
     */
    @GetMapping("/security-wipe")
    public ResponseEntity<?> getSecurityWipe(Principal principal) {
        if (principal == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        boolean enabled = authService.getSecurityWipeEnabled(principal.getName());

        return ResponseEntity.ok(new SecurityWipeResponseDto(enabled));
    }

    private ResponseEntity<?> buildErrorResponse(String message) {
        Map<String, Object> body = new HashMap<>();
        body.put("errorCode", "VALIDATION_ERROR");
        body.put("message", message);
        return ResponseEntity.badRequest().body(body);
    }
}