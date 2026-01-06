
package com.access.control.session;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Gestionnaire centralisé des sessions actives.
 * Crée, valide et gère le cycle de vie des sessions.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class SessionManager {
    private static final Map<String, Session> activeSessions = new ConcurrentHashMap<>();
    
    /**
     * Crée une nouvelle session pour un utilisateur.
     *
     * @param userId identifiant de l'utilisateur
     * @return Session créée
     */
    public static Session createSession(String userId) {
        String sessionId = UUID.randomUUID().toString();
        String token = generateJWT(userId, sessionId);
        
        LocalDateTime expiresAt = LocalDateTime.now()
            .plusMinutes(SessionConfig.SESSION_TIMEOUT_INACTIVITY_MINUTES);
        
        Session session = new Session(sessionId, userId, token, expiresAt);
        activeSessions.put(sessionId, session);
        
        return session;
    }
    
    /**
     * Valide si une session existe et est toujours valide.
     *
     * @param sessionId identifiant de la session
     * @return true si la session est valide
     */
    public static boolean isSessionValid(String sessionId) {
        Session session = activeSessions.get(sessionId);
        if (session == null) {
            return false;
        }
        return session.isValid();
    }
    
    /**
     * Met à jour l'activité d'une session.
     *
     * @param sessionId identifiant de la session
     */
    public static void updateActivity(String sessionId) {
        Session session = activeSessions.get(sessionId);
        if (session != null) {
            session.updateLastActivity();
        }
    }
    
    /**
     * Récupère une session par son identifiant.
     *
     * @param sessionId identifiant de la session
     * @return Session ou null si non trouvée
     */
    public static Session getSession(String sessionId) {
        return activeSessions.get(sessionId);
    }
    
    /**
     * Invalide et supprime une session.
     *
     * @param sessionId identifiant de la session
     */
    public static void invalidateSession(String sessionId) {
        activeSessions.remove(sessionId);
    }
    
    /**
     * Génère un JWT pour la session.
     */
    private static String generateJWT(String userId, String sessionId) {
        return Jwts.builder()
            .claim(SessionConfig.CLAIM_USER_ID, userId)
            .claim(SessionConfig.CLAIM_SESSION_ID, sessionId)
            .issuedAt(new Date())
            .expiration(new Date(System.currentTimeMillis() + 
                SessionConfig.SESSION_TIMEOUT_INACTIVITY_MINUTES * 60 * 1000))
            .signWith(SignatureAlgorithm.HS256, SessionConfig.JWT_SECRET_KEY)
            .compact();
    }
}