================================================================================
8. AuditLogger.java (com.access.control.audit)
================================================================================

package com.access.control.audit;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;

/**
 * Logger d'audit centralisé pour la traçabilité complète.
 * Enregistre tous les événements d'authentification et d'accès.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class AuditLogger {
    private static final Logger logger = LogManager.getLogger(AuditLogger.class);
    private static final ObjectMapper objectMapper = new ObjectMapper();
    private static final List<AccessLog> logs = Collections.synchronizedList(new ArrayList<>());
    
    /**
     * Enregistre un événement d'accès.
     *
     * @param userId identifiant de l'utilisateur
     * @param eventType type d'événement
     * @param status statut
     * @param sourceAddress adresse source
     * @param terminal terminal
     */
    public static void logAccess(String userId, AccessLog.EventType eventType, 
                                  String status, String sourceAddress, String terminal) {
        AccessLog log = new AccessLog(userId, eventType, status, sourceAddress, terminal);
        logs.add(log);
        
        try {
            String jsonLog = objectMapper.writeValueAsString(log);
            logger.info("ACCESS_EVENT: {}", jsonLog);
        } catch (Exception e) {
            logger.error("Erreur lors du logging d'accès", e);
        }
    }
    
    /**
     * Récupère tous les logs d'audit.
     * @return liste de tous les logs
     */
    public static List<AccessLog> getAllLogs() {
        return new ArrayList<>(logs);
    }
    
    /**
     * Récupère les logs d'un utilisateur spécifique.
     * @param userId identifiant de l'utilisateur
     * @return liste des logs de l'utilisateur
     */
    public static List<AccessLog> getUserLogs(String userId) {
        List<AccessLog> userLogs = new ArrayList<>();
        for (AccessLog log : logs) {
            if (log.getUserId().equals(userId)) {
                userLogs.add(log);
            }
        }
        return userLogs;
    }
    
    /**
     * Récupère les logs d'un type d'événement.
     * @param eventType type d'événement
     * @return liste des logs du type
     */
    public static List<AccessLog> getLogsByEventType(AccessLog.EventType eventType) {
        List<AccessLog> typeLogs = new ArrayList<>();
        String eventName = eventType.name();
        for (AccessLog log : logs) {
            if (log.getEventType().equals(eventName)) {
                typeLogs.add(log);
            }
        }
        return typeLogs;
    }
}
