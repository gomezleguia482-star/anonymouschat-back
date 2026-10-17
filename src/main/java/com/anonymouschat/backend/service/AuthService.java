package com.anonymouschat.backend.service;

import com.anonymouschat.backend.dto.request.auth.LoginRequestDto;
import com.anonymouschat.backend.dto.request.auth.RegisterRequestDto;
import com.anonymouschat.backend.dto.request.auth.SaltRequestDto;
import com.anonymouschat.backend.dto.response.auth.RegisterResponseDto;
import com.anonymouschat.backend.dto.response.auth.SaltResponseDto;
import com.anonymouschat.backend.exception.*;
import com.anonymouschat.backend.model.User;
import com.anonymouschat.backend.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);

    private final UserRepository userRepository;
    private final Argon2PasswordEncoder argon2PasswordEncoder;
    private final JwtService jwtService;
    private final RateLimitService rateLimitService;

    private static final SecureRandom secureRandom = new SecureRandom();

    @Transactional
    public SaltResponseDto requestSalt(SaltRequestDto request, String deviceId) {

        if (rateLimitService.isSaltRequestBlocked(deviceId)) {
            throw new RateLimitException("You've reached the maximum number of accounts (3) allowed for this device. Try again in 24 hours");
        }

        if (!rateLimitService.registerSaltRequest(deviceId)) {
            throw new RateLimitException("You've reached the maximum number of accounts (3) allowed for this device. Try again in 24 hours");
        }

        UUID id = UUID.fromString(request.id());

        if (userRepository.existsById(id)) {
            throw new AuthException("This id is already in use. Please generate a new one.");
        }

        String serverSalt = generateServerSalt();

        User pendingUser = User.builder()
                .id(id)
                .serverSalt(serverSalt)
                .registrationCompleted(false)
                .build();

        userRepository.save(pendingUser);

        return new SaltResponseDto(serverSalt);
    }

    @Transactional
    public RegisterResponseDto register(RegisterRequestDto request, String deviceId) {

        if (rateLimitService.isRegisterBlocked(deviceId)) {
            throw new RateLimitException("You've reached the maximum number of accounts (3) allowed for this device. Try again in 24 hours");
        }

        if (!rateLimitService.registerNewAccountAttempt(deviceId)) {
            throw new RateLimitException("You've reached the maximum number of accounts (3) allowed for this device. Try again in 24 hours");
        }

        UUID id = UUID.fromString(request.id());

        User user = userRepository.findById(id)
                .orElseThrow(() -> new AuthException("No pending registration found for this id. Request a salt first."));

        if (user.isRegistrationCompleted()) {
            throw new AuthException("This account is already registered.");
        }

        String authProofHash = argon2PasswordEncoder.encode(request.h1());

        user.setAuthProofHash(authProofHash);
        user.setRegistrationCompleted(true);

        userRepository.save(user);

        String accessToken = jwtService.generateAccessToken(user.getId());

        return new RegisterResponseDto(
                user.getId().toString(),
                accessToken
        );
    }

    public SaltResponseDto getSaltForLogin(String idAsString) {

        if (rateLimitService.isLoginBlocked(idAsString)) {
            throw new RateLimitException("Too many failed attempts. Try again in 15 minutes.");
        }

        UUID id = UUID.fromString(idAsString);

        User user = userRepository.findById(id)
                .filter(User::isRegistrationCompleted)
                .orElseThrow(() -> new LoginException("Invalid id or seed phrase."));

        return new SaltResponseDto(user.getServerSalt());
    }

    @Transactional(noRollbackFor = AccountWipedException.class)
    public RegisterResponseDto login(LoginRequestDto request) {

        String idAsString = request.id();

        if (rateLimitService.isLoginBlocked(idAsString)) {
            throw new RateLimitException("Too many failed attempts. Try again in 15 minutes.");
        }

        UUID id = UUID.fromString(idAsString);

        User user = userRepository.findById(id)
                .filter(User::isRegistrationCompleted)
                .orElseThrow(() -> new LoginException("Invalid Credentials"));

        if (!argon2PasswordEncoder.matches(request.h1(), user.getAuthProofHash())) {

            boolean stillAllowed = rateLimitService.registerFailedLogin(idAsString);
            int remaining = rateLimitService.getRemainingLoginAttempts(idAsString);

            if (!stillAllowed || remaining <= 0) {
                // Se llegó al último intento permitido. Si el usuario
                // activó el "modo pánico" (securityWipeEnabled) desde
                // Settings, la cuenta se borra acá de forma
                // IRREVERSIBLE -- no hay soft-delete, no hay
                // recuperación posible, coherente con el resto del
                // diseño zero-knowledge (el server nunca tuvo forma de
                // "recuperar" nada de esta cuenta ni aunque quisiera).
                if (user.isSecurityWipeEnabled()) {
                    userRepository.delete(user);
                    rateLimitService.clearLoginAttempts(idAsString);

                    log.warn("🔥 Cuenta {} borrada por exceso de intentos fallidos (security wipe activado)", idAsString);

                    // ANTES: InvalidCredentialsException -- el cliente
                    // no podía distinguir este caso de "seed phrase
                    // incorrecta" sin parsear el texto del mensaje.
                    throw new AccountWipedException(
                            "Too many failed attempts. This account has been permanently deleted for security."
                    );
                }

                throw new InvalidCredentialsException("Account locked. Try again later.", 0);
            }

            throw new InvalidCredentialsException(
                    "Invalid id or seed phrase. " + remaining + " attempt(s) remaining.",
                    remaining
            );
        }

        rateLimitService.clearLoginAttempts(idAsString);

        String accessToken = jwtService.generateAccessToken(user.getId());

        return new RegisterResponseDto(
                user.getId().toString(),
                accessToken
        );
    }

    /**
     * Activa/desactiva el "modo pánico" para la cuenta autenticada.
     * accountId viene del Principal (JWT verificado) -- nunca del
     * body de la request, para que nadie pueda tocar el toggle de una
     * cuenta que no es la suya.
     */
    @Transactional
    public boolean setSecurityWipeEnabled(String accountId, boolean enabled) {
        UUID id = UUID.fromString(accountId);

        User user = userRepository.findById(id)
                .orElseThrow(() -> new AuthException("Account not found."));

        user.setSecurityWipeEnabled(enabled);
        userRepository.save(user);

        return enabled;
    }

    /**
     * Lee el estado actual del "modo pánico" para la cuenta
     * autenticada. Fuente de verdad para la UI de Settings -- así el
     * switch nunca miente sobre lo que realmente va a pasar al 5to
     * intento fallido, incluso si el cliente perdió sincronía por
     * cualquier motivo (reinstalación, fallo a mitad de un PATCH, etc.).
     */
    public boolean getSecurityWipeEnabled(String accountId) {
        UUID id = UUID.fromString(accountId);

        User user = userRepository.findById(id)
                .orElseThrow(() -> new AuthException("Account not found."));

        return user.isSecurityWipeEnabled();
    }

    private String generateServerSalt() {
        byte[] saltBytes = new byte[32];
        secureRandom.nextBytes(saltBytes);
        return Base64.getEncoder().encodeToString(saltBytes);
    }
}