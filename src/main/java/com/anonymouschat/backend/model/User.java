package com.anonymouschat.backend.model;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.UUID;

@Entity
@Table(name = "users")
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class User {

    @Id
    @Column(name = "id", length = 36, nullable = false, updatable = false)
    private UUID id;

    @Column(name = "server_salt", length = 64, nullable = false)
    private String serverSalt;

    @Column(name = "auth_proof_hash", columnDefinition = "TEXT")
    private String authProofHash;

    @Column(name = "registration_completed", nullable = false)
    @Builder.Default
    private boolean registrationCompleted = false;

    @Column(name = "security_wipe_enabled", nullable = false)
    @Builder.Default
    private boolean securityWipeEnabled = false;
}