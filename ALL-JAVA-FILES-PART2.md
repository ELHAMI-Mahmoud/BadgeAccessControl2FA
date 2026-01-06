================================================================================
12. AuthenticationManager.java (com.access.control.core)
================================================================================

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

================================================================================
14. BadgeAccessControlApp.java (com.access.control.main)
================================================================================

package com.access.control.main;

import com.access.control.core.AccessControlSystem;
import com.access.control.core.AuthenticationManager;
import com.access.control.core.User;
import com.access.control.encryption.AES128CBCEncryptor;
import com.access.control.encryption.CryptographyUtils;
import com.access.control.pin.PINManager;
import com.access.control.session.Session;
import com.access.control.audit.AuditLogger;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import java.util.Scanner;

/**
 * Application principale - Interface d'accueil.
 * Permet de tester les fonctionnalités du système 2FA.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class BadgeAccessControlApp {
    private static final Logger logger = LogManager.getLogger(BadgeAccessControlApp.class);
    private static final Scanner scanner = new Scanner(System.in);
    
    public static void main(String[] args) {
        logger.info("=== Système de Contrôle d'Accès par Badge avec 2FA ===");
        System.out.println("\n=== Système de Contrôle d'Accès par Badge avec 2FA ===\n");
        
        initializeDemoUsers();
        
        boolean running = true;
        while (running) {
            displayMenu();
            String choice = scanner.nextLine().trim();
            
            switch (choice) {
                case "1":
                    demonstrateAuthentication();
                    break;
                case "2":
                    demonstrateAccessControl();
                    break;
                case "3":
                    viewAuditLogs();
                    break;
                case "4":
                    running = false;
                    System.out.println("Au revoir!");
                    break;
                default:
                    System.out.println("Choix invalide. Veuillez réessayer.");
            }
        }
        
        scanner.close();
    }
    
    private static void displayMenu() {
        System.out.println("\n--- Menu Principal ---");
        System.out.println("1. Démonstration d'Authentification 2FA");
        System.out.println("2. Démonstration du Contrôle d'Accès");
        System.out.println("3. Afficher les Logs d'Audit");
        System.out.println("4. Quitter");
        System.out.print("Veuillez choisir une option: ");
    }
    
    private static void initializeDemoUsers() {
        try {
            String demoUserId = "USER001";
            String demoPin = "1234";
            
            byte[] privateKey = CryptographyUtils.generateKey();
            String encryptedPrivateKey = AES128CBCEncryptor.encrypt(
                "PRIVATE_KEY_" + demoUserId, privateKey);
            
            String pinHash = PINManager.hashPIN(demoPin);
            
            User user = new User(demoUserId, "Jean", "Dupont", 
                "jean.dupont@example.com", pinHash, encryptedPrivateKey);
            
            AccessControlSystem.registerUser(user);
            
            System.out.println("✓ Utilisateur de démonstration créé");
            System.out.println("  ID: " + demoUserId);
            System.out.println("  PIN: " + demoPin);
            System.out.println();
            
        } catch (Exception e) {
            logger.error("Erreur lors de l'initialisation des utilisateurs", e);
        }
    }
    
    private static void demonstrateAuthentication() {
        System.out.println("\n--- Authentification 2FA ---");
        System.out.print("Veuillez entrer l'ID utilisateur: ");
        String userId = scanner.nextLine().trim();
        
        User user = AccessControlSystem.getUser(userId);
        if (user == null) {
            System.out.println("✗ Utilisateur non trouvé.");
            return;
        }
        
        System.out.print("Veuillez entrer votre PIN: ");
        String pin = scanner.nextLine().trim();
        
        try {
            byte[] privateKeyBytes = CryptographyUtils.generateKey();
            Session session = AuthenticationManager.authenticate(user, pin, privateKeyBytes);
            
            if (session != null) {
                System.out.println("✓ Authentification réussie!");
                System.out.println("  Session ID: " + session.getSessionId());
                System.out.println("  Token: " + session.getToken().substring(0, 50) + "...");
            } else {
                System.out.println("✗ Authentification échouée.");
            }
        } catch (Exception e) {
            System.out.println("✗ Erreur lors de l'authentification: " + e.getMessage());
            logger.error("Erreur d'authentification", e);
        }
    }
    
    private static void demonstrateAccessControl() {
        System.out.println("\n--- Contrôle d'Accès ---");
        System.out.print("Veuillez entrer l'ID utilisateur: ");
        String userId = scanner.nextLine().trim();
        
        System.out.print("Veuillez entrer l'ID de session: ");
        String sessionId = scanner.nextLine().trim();
        
        boolean accessGranted = AccessControlSystem.checkAccess(userId, sessionId);
        
        if (accessGranted) {
            System.out.println("✓ Accès AUTORISÉ");
        } else {
            System.out.println("✗ Accès REFUSÉ");
        }
    }
    
    private static void viewAuditLogs() {
        System.out.println("\n--- Logs d'Audit ---");
        var logs = AuditLogger.getAllLogs();
        
        if (logs.isEmpty()) {
            System.out.println("Aucun log disponible.");
            return;
        }
        
        System.out.println("Total des événements: " + logs.size());
        System.out.println();
        
        for (var log : logs) {
            System.out.println("Utilisateur: " + log.getUserId());
            System.out.println("  Événement: " + log.getEventType());
            System.out.println("  Statut: " + log.getStatus());
            System.out.println("  Horodatage: " + log.getTimestamp());
            System.out.println("  Adresse: " + log.getSourceAddress());
            System.out.println();
        }
    }
}

================================================================================
15. SmartCardReader.java (com.access.control.smartcard)
================================================================================

package com.access.control.smartcard;

import java.util.HashMap;
import java.util.Map;

/**
 * Lecteur de carte à puce pour la récupération des données.
 * Gère la communication avec les cartes à puce.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class SmartCardReader {
    private static final Map<String, SmartCardData> cardDatabase = new HashMap<>();
    
    /**
     * Lit les données d'une carte à puce.
     *
     * @param cardId identifiant de la carte
     * @return SmartCardData ou null si non trouvée
     */
    public static SmartCardData readCard(String cardId) {
        return cardDatabase.get(cardId);
    }
    
    /**
     * Écrit des données sur une carte à puce.
     *
     * @param cardId identifiant de la carte
     * @param data données à écrire
     */
    public static void writeCard(String cardId, SmartCardData data) {
        cardDatabase.put(cardId, data);
    }
    
    /**
     * Vérifie si une carte est valide.
     *
     * @param cardId identifiant de la carte
     * @return true si la carte existe
     */
    public static boolean isCardValid(String cardId) {
        return cardDatabase.containsKey(cardId);
    }
}

================================================================================
16. SmartCardData.java (com.access.control.smartcard)
================================================================================

package com.access.control.smartcard;

import java.io.Serializable;

/**
 * Représente les données stockées sur une carte à puce.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class SmartCardData implements Serializable {
    private static final long serialVersionUID = 1L;
    
    private String userId;
    private String pinHash;
    private String encryptedPrivateKey;
    private long issuedDate;
    private long expiryDate;
    
    /**
     * Constructeur des données de carte à puce.
     *
     * @param userId ID utilisateur
     * @param pinHash PIN haché
     * @param encryptedPrivateKey clé privée chiffrée
     */
    public SmartCardData(String userId, String pinHash, String encryptedPrivateKey) {
        this.userId = userId;
        this.pinHash = pinHash;
        this.encryptedPrivateKey = encryptedPrivateKey;
        this.issuedDate = System.currentTimeMillis();
        this.expiryDate = System.currentTimeMillis() + (365L * 24 * 60 * 60 * 1000); // 1 an
    }
    
    // Getters
    public String getUserId() { return userId; }
    public String getPinHash() { return pinHash; }
    public String getEncryptedPrivateKey() { return encryptedPrivateKey; }
    public long getIssuedDate() { return issuedDate; }
    public long getExpiryDate() { return expiryDate; }
    
    /**
     * Vérifie si la carte est expirée.
     * @return true si expirée
     */
    public boolean isExpired() {
        return System.currentTimeMillis() > expiryDate;
    }
}

================================================================================
FIN DES FICHIERS .JAVA
================================================================================

FICHIERS TEST À CRÉER DANS src/test/java/...

Tous les fichiers de test sont dans unit-tests.md

================================================================================
