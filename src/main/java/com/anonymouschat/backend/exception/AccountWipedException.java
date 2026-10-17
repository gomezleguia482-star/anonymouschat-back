package com.anonymouschat.backend.exception;

public class AccountWipedException extends RuntimeException {
    public AccountWipedException(String message) {
        super(message);
    }
}