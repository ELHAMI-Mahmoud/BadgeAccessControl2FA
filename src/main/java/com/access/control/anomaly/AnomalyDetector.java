
================================================================================
10. AnomalyDetector.java (com.access.control.anomaly)
================================================================================

package com.access.control.anomaly;

import com.access.control.audit.AccessLog;
import com.access.control.audit.AuditLogger;
import java.util.List;

/**
 * Détecteur d'anomalies dans le comportement utilisateur.
 * Utilise l'analyse comportementale pour identifier les activités suspectes.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class AnomalyDetector {
    private static final int FAILED_ATTEMPTS_THRESHOLD = 3;
    private static final int LOCATION_CHANGE_MINUTES = 5;
    
    /**
     * Effectue l'analyse complète des anomalies.
     *
     * @param userId identifiant de l'utilisateur
     * @param sourceAddress adresse source de l'accès
     * @return true si une anomalie est détectée
     */
    public static boolean analyzeAndDetectAnomalies(String userId, 
                                                     String sourceAddress) {
        List<AccessLog> userLogs = AuditLogger.getUserLogs(userId);
        
        // Vérifier les tentatives échouées
        int failedAttempts = BehaviorAnalyzer.countFailedAttempts(userLogs, userId);
        if (failedAttempts >= FAILED_ATTEMPTS_THRESHOLD) {
            return true;
        }
        
        // Vérifier le changement de localisation
        if (BehaviorAnalyzer.detectLocationChange(userLogs, sourceAddress)) {
            return true;
        }
        
        // Vérifier l'heure inhabituelle (log mais n'est pas bloquant)
        if (BehaviorAnalyzer.isUnusualTime()) {
            // Log mais ne bloque pas l'accès
        }
        
        return false;
    }
}