
================================================================================
11. User.java (com.access.control.core) - DÉJÀ FOURNI
================================================================================

package com.access.control.core;

import java.io.Serializable;
import java.time.LocalDateTime;
import java.util.Objects;

/**
 * Classe représentant un utilisateur du système de contrôle d'accès.
 * Contient les informations d'identité et d'authentification.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class User implements Serializable {
    private static final long serialVersionUID = 1L;

    private String userId;
    private String firstName;
    private String lastName;
    private String email;
    private String pinHash;
    private String encryptedPrivateKey;
    private LocalDateTime createdAt;
    private LocalDateTime lastAuthenticationAt;
    private boolean enabled;

    /**
     * Constructeur complet d'un utilisateur.
     *
     * @param userId identifiant unique de l'utilisateur
     * @param firstName prénom de l'utilisateur
     * @param lastName nom de l'utilisateur
     * @param email adresse email de l'utilisateur
     * @param pinHash hash du PIN
     * @param encryptedPrivateKey clé privée chiffrée
     */
    public User(String userId, String firstName, String lastName, String email,
                String pinHash, String encryptedPrivateKey) {
        this.userId = Objects.requireNonNull(userId, "userId ne peut pas être null");
        this.firstName = Objects.requireNonNull(firstName, "firstName ne peut pas être null");
        this.lastName = Objects.requireNonNull(lastName, "lastName ne peut pas être null");
        this.email = Objects.requireNonNull(email, "email ne peut pas être null");
        this.pinHash = Objects.requireNonNull(pinHash, "pinHash ne peut pas être null");
        this.encryptedPrivateKey = Objects.requireNonNull(encryptedPrivateKey, 
                "encryptedPrivateKey ne peut pas être null");
        this.createdAt = LocalDateTime.now();
        this.lastAuthenticationAt = null;
        this.enabled = true;
    }

    public User() {
        this.createdAt = LocalDateTime.now();
        this.enabled = true;
    }

    // Getters et Setters
    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }
    public String getFirstName() { return firstName; }
    public void setFirstName(String firstName) { this.firstName = firstName; }
    public String getLastName() { return lastName; }
    public void setLastName(String lastName) { this.lastName = lastName; }
    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
    public String getFullName() { return firstName + " " + lastName; }
    public String getPinHash() { return pinHash; }
    public void setPinHash(String pinHash) { this.pinHash = pinHash; }
    public String getEncryptedPrivateKey() { return encryptedPrivateKey; }
    public void setEncryptedPrivateKey(String encryptedPrivateKey) { this.encryptedPrivateKey = encryptedPrivateKey; }
    public LocalDateTime getCreatedAt() { return createdAt; }
    public void setCreatedAt(LocalDateTime createdAt) { this.createdAt = createdAt; }
    public LocalDateTime getLastAuthenticationAt() { return lastAuthenticationAt; }
    public void setLastAuthenticationAt(LocalDateTime lastAuthenticationAt) { this.lastAuthenticationAt = lastAuthenticationAt; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        User user = (User) o;
        return Objects.equals(userId, user.userId);
    }

    @Override
    public int hashCode() {
        return Objects.hash(userId);
    }

    @Override
    public String toString() {
        return "User{" +
                "userId='" + userId + '\'' +
                ", firstName='" + firstName + '\'' +
                ", lastName='" + lastName + '\'' +
                ", email='" + email + '\'' +
                ", enabled=" + enabled +
                ", createdAt=" + createdAt +
                ", lastAuthenticationAt=" + lastAuthenticationAt +
                '}';
    }
}