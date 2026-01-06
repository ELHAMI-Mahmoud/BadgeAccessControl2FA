
================================================================================
13. AccessControlSystem.java (com.access.control.core)
================================================================================

package com.access.control.core;

import com.access.control.session.Session;
import com.access.control.session.SessionManager;
import com.access.control.audit.AccessLog;
import com.access.control.audit.AuditLogger;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Système de contrôle d'accès complet.
 * Gère les utilisateurs, authentification et autorisation d'accès.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class AccessControlSystem {
    private static final Logger logger = LogManager.getLogger(AccessControlSystem.class);
    private static final Map<String, User> users = new ConcurrentHashMap<>();
    private static final String SOURCE_ADDRESS = "LOCAL_SYSTEM";
    private static final String TERMINAL = "BADGE_READER_01";
    
    /**
     * Enregistre un nouvel utilisateur dans le système.
     *
     * @param user utilisateur à enregistrer
     * @throws IllegalArgumentException si l'utilisateur existe déjà
     */
    public static void registerUser(User user) {
        if (users.containsKey(user.getUserId())) {
            throw new IllegalArgumentException("Utilisateur déjà existant: " + user.getUserId());
        }
        users.put(user.getUserId(), user);
        logger.info("Utilisateur enregistré: {}", user.getUserId());
    }
    
    /**
     * Récupère un utilisateur par son ID.
     *
     * @param userId identifiant de l'utilisateur
     * @return User ou null si non trouvé
     */
    public static User getUser(String userId) {
        return users.get(userId);
    }
    
    /**
     * Effectue le contrôle d'accès complet.
     *
     * @param userId identifiant de l'utilisateur
     * @param sessionId identifiant de la session
     * @return true si l'accès est autorisé
     */
    public static boolean checkAccess(String userId, String sessionId) {
        User user = getUser(userId);
        if (user == null || !user.isEnabled()) {
            AuditLogger.logAccess(userId, AccessLog.EventType.ACCESS_DENIED, 
                "USER_NOT_FOUND", SOURCE_ADDRESS, TERMINAL);
            return false;
        }
        
        if (!SessionManager.isSessionValid(sessionId)) {
            AuditLogger.logAccess(userId, AccessLog.EventType.ACCESS_DENIED, 
                "INVALID_SESSION", SOURCE_ADDRESS, TERMINAL);
            return false;
        }
        
        SessionManager.updateActivity(sessionId);
        
        AuditLogger.logAccess(userId, AccessLog.EventType.ACCESS_GRANTED, 
            "GRANTED", SOURCE_ADDRESS, TERMINAL);
        logger.info("Accès accordé à l'utilisateur: {}", userId);
        
        return true;
    }
    
    /**
     * Déconnecte un utilisateur.
     *
     * @param userId identifiant de l'utilisateur
     * @param sessionId identifiant de la session
     */
    public static void logout(String userId, String sessionId) {
        SessionManager.invalidateSession(sessionId);
        AuditLogger.logAccess(userId, AccessLog.EventType.SESSION_TIMEOUT, 
            "LOGGED_OUT", SOURCE_ADDRESS, TERMINAL);
        logger.info("Utilisateur déconnecté: {}", userId);
    }
}
