
package com.access.control.session;

/**
 * Configuration centralisée des sessions et des timeouts.
 * Contient les constantes pour la gestion des sessions.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class SessionConfig {
    // Timeouts en minutes
    public static final int SESSION_TIMEOUT_INACTIVITY_MINUTES = 15;
    public static final int SESSION_TIMEOUT_ABSOLUTE_HOURS = 8;
    
    // Grace period en secondes
    public static final int SESSION_GRACE_PERIOD_SECONDS = 30;
    
    // Token refresh threshold en minutes
    public static final int TOKEN_REFRESH_THRESHOLD_MINUTES = 2;
    
    // Algorithme JWT
    public static final String JWT_ALGORITHM = "HMAC-SHA256";
    
    // Clé secrète pour signature JWT (À CHANGER EN PRODUCTION)
    public static final String JWT_SECRET_KEY = "your-secret-key-change-this-in-production-min-32-chars";
    
    // Claims JWT
    public static final String CLAIM_USER_ID = "userId";
    public static final String CLAIM_SESSION_ID = "sessionId";
    public static final String CLAIM_ISSUED_AT = "iat";
    public static final String CLAIM_EXPIRES_AT = "exp";
}
