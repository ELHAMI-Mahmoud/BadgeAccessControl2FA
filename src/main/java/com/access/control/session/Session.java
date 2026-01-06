
package com.access.control.session;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;

/**
 * Représente une session utilisateur active.
 * Gère la validation et l'expiration de la session.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class Session {
    private String sessionId;
    private String userId;
    private String token;
    private LocalDateTime createdAt;
    private LocalDateTime expiresAt;
    private LocalDateTime lastActivityAt;
    
    /**
     * Constructeur d'une session.
     *
     * @param sessionId identifiant unique de la session
     * @param userId identifiant de l'utilisateur
     * @param token JWT de la session
     * @param expiresAt date d'expiration de la session
     */
    public Session(String sessionId, String userId, String token, LocalDateTime expiresAt) {
        this.sessionId = sessionId;
        this.userId = userId;
        this.token = token;
        this.createdAt = LocalDateTime.now();
        this.expiresAt = expiresAt;
        this.lastActivityAt = LocalDateTime.now();
    }
    
    /**
     * Vérifie si la session a expiré.
     * @return true si la session a expiré
     */
    public boolean isExpired() {
        return LocalDateTime.now().isAfter(expiresAt);
    }
    
    /**
     * Vérifie si le timeout d'inactivité a été dépassé.
     * @return true si inactivité > 15 minutes
     */
    public boolean isInactivityTimeoutExceeded() {
        long minutesSinceLastActivity = ChronoUnit.MINUTES.between(lastActivityAt, LocalDateTime.now());
        return minutesSinceLastActivity > SessionConfig.SESSION_TIMEOUT_INACTIVITY_MINUTES;
    }
    
    /**
     * Vérifie si le timeout absolu a été dépassé.
     * @return true si durée > 8 heures
     */
    public boolean isAbsoluteTimeoutExceeded() {
        long hoursSinceCreation = ChronoUnit.HOURS.between(createdAt, LocalDateTime.now());
        return hoursSinceCreation > SessionConfig.SESSION_TIMEOUT_ABSOLUTE_HOURS;
    }
    
    /**
     * Vérifie si la session est valide.
     * @return true si la session n'a pas expiré
     */
    public boolean isValid() {
        return !isExpired() && !isInactivityTimeoutExceeded() && !isAbsoluteTimeoutExceeded();
    }
    
    /**
     * Met à jour l'heure de dernière activité.
     */
    public void updateLastActivity() {
        this.lastActivityAt = LocalDateTime.now();
    }
    
    /**
     * Obtient les minutes écoulées depuis la création.
     * @return nombre de minutes
     */
    public long getElapsedMinutes() {
        return ChronoUnit.MINUTES.between(createdAt, LocalDateTime.now());
    }
    
    // Getters
    public String getSessionId() { return sessionId; }
    public String getUserId() { return userId; }
    public String getToken() { return token; }
    public LocalDateTime getCreatedAt() { return createdAt; }
    public LocalDateTime getExpiresAt() { return expiresAt; }
    public LocalDateTime getLastActivityAt() { return lastActivityAt; }
}
