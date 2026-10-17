package com.anonymouschat.backend.exception;

import com.anonymouschat.backend.dto.response.ErrorResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import java.util.stream.Collectors;

@Slf4j
@RestControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(RateLimitException.class)
    public ResponseEntity<ErrorResponse> handleRateLimit(RateLimitException e) {
        return ResponseEntity.status(429).body(new ErrorResponse(
                "error",
                "RATE_LIMITED", e.getMessage(),
                0
        ));
    }

    @ExceptionHandler(AccountWipedException.class)
    public ResponseEntity<ErrorResponse> handleAccountWiped(AccountWipedException e) {
        return ResponseEntity.status(401).body(new ErrorResponse(
                "error",
                "ACCOUNT_WIPED",
                e.getMessage(),
                null
        ));
    }

    @ExceptionHandler(InvalidCredentialsException.class)
    public ResponseEntity<ErrorResponse> handleInvalidCredentials(InvalidCredentialsException e) {
        return ResponseEntity.status(401).body(new ErrorResponse(
                "error",
                "INVALID_CREDENTIALS",
                e.getMessage(),
                e.getAttemptsLeft()
        ));
    }

    @ExceptionHandler({AuthException.class, LoginException.class})
    public ResponseEntity<ErrorResponse> handleAuthExceptions(Exception e) {
        return ResponseEntity.status(401).body(new ErrorResponse(
                "error",
                "AUTH_FAILURE",
                e.getMessage(),
                null
        ));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ErrorResponse> handleValidationExceptions(MethodArgumentNotValidException ex) {

        String errorMessage = ex.getBindingResult().getFieldErrors().stream()
                .map(error -> error.getField() + ": invalid format")
                .collect(Collectors.joining(", "));

        ex.getBindingResult().getFieldErrors().forEach(error ->
                log.warn("Validation failed for field {}: {}", error.getField(), error.getRejectedValue())
        );

        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(new ErrorResponse(
                "error",
                "VALIDATION_FAILURE",
                errorMessage,
                null
        ));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ErrorResponse> handleGenericException(Exception e) {
        return ResponseEntity.status(500).body(new ErrorResponse(
                "error",
                "INTERNAL_SERVER_ERROR",
                "an unexpected error occurred try more",
                null
        ));
    }
}