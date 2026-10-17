package com.anonymouschat.backend.exception;

public class InvalidCredentialsException extends RuntimeException {
    private final int attemptsLeft;

    public InvalidCredentialsException(String message, int attemptsLeft) {
        super(message);
        this.attemptsLeft = attemptsLeft;
    }

    public int getAttemptsLeft() {
        return attemptsLeft;
    }
}
