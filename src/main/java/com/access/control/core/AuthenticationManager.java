
package com.access.control.core;

import com.access.control.encryption.AES128CBCEncryptor;
import com.access.control.pin.PINManager;
import com.access.control.pin.PINValidator;
import com.access.control.session.Session;
import com.access.control.session.SessionManager;
import com.access.control.audit.AccessLog;
import com.access.control.audit.AuditLogger;
import com.access.control.anomaly.AnomalyDetector;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Gestionnaire d'authentification 2FA.
 * Orchestre l'ensemble du processus d'authentification et d'autorisation.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class AuthenticationManager {
    private static final Logger logger = LogManager.getLogger(AuthenticationManager.class);
    private static final String SOURCE_ADDRESS = "LOCAL_SYSTEM";
    private static final String TERMINAL = "BADGE_READER_01";
    
    /**
     * Effectue l'authentification complète 2FA.
     *
     * @param user utilisateur à authentifier
     * @param pin code PIN saisi
     * @param privateKeyEncrypted clé privée chiffrée
     * @return Session si succès, null sinon
     */
    public static Session authenticate(User user, String pin, byte[] privateKeyEncrypted) {
        // Étape 1: Vérification du PIN
        if (!PINValidator.isValid(pin)) {
            logAuthenticationFailure(user.getUserId(), "INVALID_PIN_FORMAT");
            return null;
        }
        
        try {
            if (!PINManager.verifyPIN(pin, user.getPinHash())) {
                logAuthenticationFailure(user.getUserId(), "PIN_MISMATCH");
                return null;
            }
        } catch (Exception e) {
            logger.error("Erreur lors de la vérification du PIN", e);
            logAuthenticationFailure(user.getUserId(), "PIN_VERIFICATION_ERROR");
            return null;
        }
        
        // Étape 2: Déchiffrement de la clé privée
        String decryptedKey;
        try {
            decryptedKey = AES128CBCEncryptor.decrypt(
                new String(privateKeyEncrypted), 
                generateKeyFromUser(user)
            );
        } catch (Exception e) {
            logger.error("Erreur lors du déchiffrement de la clé privée", e);
            logAuthenticationFailure(user.getUserId(), "KEY_DECRYPTION_ERROR");
            return null;
        }
        
        // Étape 3: Validation du 2FA
        if (!validateTwoFactorAuth(user.getUserId(), decryptedKey)) {
            logAuthenticationFailure(user.getUserId(), "2FA_VALIDATION_FAILED");
            return null;
        }
        
        // Détection d'anomalies
        boolean anomalyDetected = AnomalyDetector.analyzeAndDetectAnomalies(
            user.getUserId(), SOURCE_ADDRESS);
        
        if (anomalyDetected) {
            logger.warn("Anomalie détectée pour l'utilisateur: {}", user.getUserId());
            logAuthenticationFailure(user.getUserId(), "ANOMALY_DETECTED");
            return null;
        }
        
        // Étape 4: Création de la session
        Session session = SessionManager.createSession(user.getUserId());
        user.setLastAuthenticationAt(java.time.LocalDateTime.now());
        
        logAuthenticationSuccess(user.getUserId(), session.getSessionId());
        
        return session;
    }
    
    private static boolean validateTwoFactorAuth(String userId, String decryptedKey) {
        return decryptedKey != null && !decryptedKey.isEmpty();
    }
    
    private static byte[] generateKeyFromUser(User user) {
        String keyMaterial = user.getUserId();
        byte[] keyBytes = new byte[16];
        byte[] input = keyMaterial.getBytes();
        System.arraycopy(input, 0, keyBytes, 0, Math.min(input.length, 16));
        return keyBytes;
    }
    
    private static void logAuthenticationSuccess(String userId, String sessionId) {
        AuditLogger.logAccess(userId, AccessLog.EventType.AUTHENTICATION_SUCCESS, 
            "SUCCESS", SOURCE_ADDRESS, TERMINAL);
        logger.info("Authentification réussie pour l'utilisateur: {} (Session: {})", 
            userId, sessionId);
    }
    
    private static void logAuthenticationFailure(String userId, String reason) {
        AuditLogger.logAccess(userId, AccessLog.EventType.AUTHENTICATION_FAILURE, 
            "FAILED", SOURCE_ADDRESS, TERMINAL);
        logger.warn("Echec d'authentification pour l'utilisateur: {} - Raison: {}", 
            userId, reason);
    }
}
