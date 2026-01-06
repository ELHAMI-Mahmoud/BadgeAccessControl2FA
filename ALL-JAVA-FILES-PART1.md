================================================================================
                    TOUS LES FICHIERS .JAVA DU PROJET
                  Système de Contrôle d'Accès par Badge 2FA
================================================================================

Ce document contient le code source complet de tous les fichiers .java.
Chaque classe peut être copiée directement dans Eclipse.

================================================================================
1. AES128CBCEncryptor.java (com.access.control.encryption)
================================================================================

package com.access.control.encryption;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;

/**
 * Responsable du chiffrement et du déchiffrement AES-128-CBC.
 * Utilise un vecteur d'initialisation aléatoire pour chaque chiffrement.
 * 
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class AES128CBCEncryptor {
    private static final String ALGORITHM = "AES";
    private static final String CIPHER_INSTANCE = "AES/CBC/PKCS5Padding";
    private static final int KEY_SIZE = 16; // 128 bits
    private static final int IV_SIZE = 16;  // 128 bits
    
    /**
     * Chiffre un message avec AES-128-CBC.
     * Génère un IV aléatoire et le préfixe au texte chiffré.
     *
     * @param plaintext texte à chiffrer
     * @param key clé de chiffrement (16 octets pour AES-128)
     * @return texte chiffré en Base64 avec IV préfixé
     * @throws Exception si le chiffrement échoue
     */
    public static String encrypt(String plaintext, byte[] key) throws Exception {
        if (plaintext == null || plaintext.isEmpty()) {
            throw new IllegalArgumentException("Le texte à chiffrer ne peut pas être vide");
        }
        
        if (key == null || key.length != KEY_SIZE) {
            throw new IllegalArgumentException("La clé doit faire exactement 16 octets");
        }
        
        byte[] iv = CryptographyUtils.generateIV();
        byte[] encryptedData = performEncryption(plaintext.getBytes(), key, iv);
        
        // Combiner IV et données chiffrées
        byte[] combined = new byte[iv.length + encryptedData.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(encryptedData, 0, combined, iv.length, encryptedData.length);
        
        return CryptographyUtils.encodeBase64(combined);
    }
    
    /**
     * Déchiffre un message chiffré en AES-128-CBC.
     * Extrait l'IV du préfixe du texte chiffré.
     *
     * @param encryptedText texte chiffré en Base64 avec IV préfixé
     * @param key clé de déchiffrement (16 octets pour AES-128)
     * @return texte déchiffré
     * @throws Exception si le déchiffrement échoue
     */
    public static String decrypt(String encryptedText, byte[] key) throws Exception {
        if (encryptedText == null || encryptedText.isEmpty()) {
            throw new IllegalArgumentException("Le texte à déchiffrer ne peut pas être vide");
        }
        
        if (key == null || key.length != KEY_SIZE) {
            throw new IllegalArgumentException("La clé doit faire exactement 16 octets");
        }
        
        byte[] combined = CryptographyUtils.decodeBase64(encryptedText);
        
        if (combined.length < IV_SIZE) {
            throw new IllegalArgumentException("Le texte chiffré est trop court");
        }
        
        byte[] iv = Arrays.copyOfRange(combined, 0, IV_SIZE);
        byte[] encryptedData = Arrays.copyOfRange(combined, IV_SIZE, combined.length);
        
        byte[] decryptedData = performDecryption(encryptedData, key, iv);
        return new String(decryptedData);
    }
    
    private static byte[] performEncryption(byte[] plaintext, byte[] key, byte[] iv) 
            throws Exception {
        Cipher cipher = Cipher.getInstance(CIPHER_INSTANCE);
        SecretKeySpec keySpec = new SecretKeySpec(key, 0, key.length, ALGORITHM);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);
        return cipher.doFinal(plaintext);
    }
    
    private static byte[] performDecryption(byte[] ciphertext, byte[] key, byte[] iv) 
            throws Exception {
        Cipher cipher = Cipher.getInstance(CIPHER_INSTANCE);
        SecretKeySpec keySpec = new SecretKeySpec(key, 0, key.length, ALGORITHM);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);
        return cipher.doFinal(ciphertext);
    }
}

================================================================================
2. PINValidator.java (com.access.control.pin)
================================================================================

package com.access.control.pin;

import java.util.regex.Pattern;

/**
 * Validateur pour les codes PIN.
 * Effectue les vérifications de format et de sécurité.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class PINValidator {
    private static final int MIN_LENGTH = 4;
    private static final int MAX_LENGTH = 12;
    private static final Pattern PIN_PATTERN = Pattern.compile("^[0-9]{" + MIN_LENGTH + "," + MAX_LENGTH + "}$");
    
    /**
     * Valide le format d'un PIN.
     * - Doit contenir uniquement des chiffres
     * - Longueur entre 4 et 12 chiffres
     *
     * @param pin code PIN à valider
     * @return true si le PIN est valide, false sinon
     */
    public static boolean isValid(String pin) {
        if (pin == null || pin.isEmpty()) {
            return false;
        }
        return PIN_PATTERN.matcher(pin).matches();
    }
    
    /**
     * Obtient le message d'erreur pour un PIN invalide.
     * @return message d'erreur descriptif
     */
    public static String getValidationErrorMessage() {
        return String.format("Le PIN doit contenir entre %d et %d chiffres", MIN_LENGTH, MAX_LENGTH);
    }
}

================================================================================
3. PINManager.java (com.access.control.pin)
================================================================================

package com.access.control.pin;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.util.Base64;

/**
 * Gestionnaire de PINs avec hachage sécurisé PBKDF2.
 * Les PINs ne sont jamais stockés en clair.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class PINManager {
    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int ITERATIONS = 65536;
    private static final int KEY_LENGTH = 256;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int SALT_LENGTH = 16;
    
    /**
     * Génère un hash sécurisé du PIN avec salt.
     *
     * @param pin code PIN en clair
     * @return hash du PIN avec salt (format: salt$hash)
     * @throws Exception si le hachage échoue
     */
    public static String hashPIN(String pin) throws Exception {
        if (!PINValidator.isValid(pin)) {
            throw new IllegalArgumentException(PINValidator.getValidationErrorMessage());
        }
        
        byte[] salt = new byte[SALT_LENGTH];
        RANDOM.nextBytes(salt);
        
        byte[] hash = performHash(pin, salt);
        
        String saltBase64 = Base64.getEncoder().encodeToString(salt);
        String hashBase64 = Base64.getEncoder().encodeToString(hash);
        
        return saltBase64 + "$" + hashBase64;
    }
    
    /**
     * Vérifie un PIN contre son hash.
     *
     * @param pin code PIN en clair
     * @param pinHash hash stocké du PIN
     * @return true si le PIN correspond au hash
     * @throws Exception si la vérification échoue
     */
    public static boolean verifyPIN(String pin, String pinHash) throws Exception {
        if (!PINValidator.isValid(pin)) {
            return false;
        }
        
        String[] parts = pinHash.split("\\$");
        if (parts.length != 2) {
            return false;
        }
        
        byte[] salt = Base64.getDecoder().decode(parts[0]);
        byte[] storedHash = Base64.getDecoder().decode(parts[1]);
        
        byte[] computedHash = performHash(pin, salt);
        
        return constantTimeEquals(storedHash, computedHash);
    }
    
    private static byte[] performHash(String pin, byte[] salt) throws NoSuchAlgorithmException, InvalidKeySpecException {
        PBEKeySpec spec = new PBEKeySpec(pin.toCharArray(), salt, ITERATIONS, KEY_LENGTH);
        SecretKeyFactory factory = SecretKeyFactory.getInstance(ALGORITHM);
        return factory.generateSecret(spec).getEncoded();
    }
    
    private static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a.length != b.length) {
            return false;
        }
        
        int result = 0;
        for (int i = 0; i < a.length; i++) {
            result |= a[i] ^ b[i];
        }
        return result == 0;
    }
}

================================================================================
4. SessionConfig.java (com.access.control.session)
================================================================================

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

================================================================================
5. Session.java (com.access.control.session)
================================================================================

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

================================================================================
6. SessionManager.java (com.access.control.session)
================================================================================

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

================================================================================
7. AccessLog.java (com.access.control.audit)
================================================================================

package com.access.control.audit;

import java.time.LocalDateTime;

/**
 * Représente un log d'accès au système.
 * Enregistre tous les événements de contrôle d'accès.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class AccessLog {
    private long id;
    private String userId;
    private LocalDateTime timestamp;
    private String eventType;
    private String status;
    private long durationSeconds;
    private String sourceAddress;
    private String terminal;
    private boolean anomalyDetected;
    private String remarks;
    
    /**
     * Types d'événements enregistrables.
     */
    public enum EventType {
        ACCESS_GRANTED,
        ACCESS_DENIED,
        AUTHENTICATION_SUCCESS,
        AUTHENTICATION_FAILURE,
        PIN_VALIDATION_FAILURE,
        SESSION_TIMEOUT,
        ANOMALY_DETECTED
    }
    
    /**
     * Constructeur d'un log d'accès.
     *
     * @param userId identifiant de l'utilisateur
     * @param eventType type d'événement
     * @param status statut de l'événement
     * @param sourceAddress adresse IP source
     * @param terminal terminal d'origine
     */
    public AccessLog(String userId, EventType eventType, String status, 
                     String sourceAddress, String terminal) {
        this.userId = userId;
        this.timestamp = LocalDateTime.now();
        this.eventType = eventType.name();
        this.status = status;
        this.sourceAddress = sourceAddress;
        this.terminal = terminal;
        this.anomalyDetected = false;
    }
    
    // Getters et Setters
    public long getId() { return id; }
    public String getUserId() { return userId; }
    public LocalDateTime getTimestamp() { return timestamp; }
    public String getEventType() { return eventType; }
    public String getStatus() { return status; }
    public long getDurationSeconds() { return durationSeconds; }
    public void setDurationSeconds(long durationSeconds) { this.durationSeconds = durationSeconds; }
    public String getSourceAddress() { return sourceAddress; }
    public String getTerminal() { return terminal; }
    public boolean isAnomalyDetected() { return anomalyDetected; }
    public void setAnomalyDetected(boolean anomalyDetected) { this.anomalyDetected = anomalyDetected; }
    public String getRemarks() { return remarks; }
    public void setRemarks(String remarks) { this.remarks = remarks; }
}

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

================================================================================
9. BehaviorAnalyzer.java (com.access.control.anomaly)
================================================================================

package com.access.control.anomaly;

import com.access.control.audit.AccessLog;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;

/**
 * Analyseur de comportement utilisateur.
 * Détecte les patterns inhabituels d'accès.
 *
 * @author Système de Contrôle d'Accès
 * @version 1.0.0
 */
public class BehaviorAnalyzer {
    public static final int UNUSUAL_HOUR_START = 22; // 10 PM
    public static final int UNUSUAL_HOUR_END = 6;    // 6 AM
    
    /**
     * Vérifie si un accès se fait à une heure inhabituelle.
     * @return true si accès entre 22h et 6h
     */
    public static boolean isUnusualTime() {
        int hour = LocalDateTime.now().getHour();
        return hour >= UNUSUAL_HOUR_START || hour < UNUSUAL_HOUR_END;
    }
    
    /**
     * Détecte un changement de localisation rapide.
     * @param recentLogs logs récents de l'utilisateur
     * @param currentLocation localisation actuelle
     * @return true si changement en moins de 5 minutes
     */
    public static boolean detectLocationChange(List<AccessLog> recentLogs, 
                                               String currentLocation) {
        if (recentLogs.isEmpty()) {
            return false;
        }
        
        AccessLog lastLog = recentLogs.get(recentLogs.size() - 1);
        long minutesSinceLast = ChronoUnit.MINUTES.between(
            lastLog.getTimestamp(), LocalDateTime.now());
        
        return !lastLog.getSourceAddress().equals(currentLocation) && 
               minutesSinceLast < 5;
    }
    
    /**
     * Compte les tentatives d'authentification échouées.
     * @param recentLogs logs récents
     * @param userId identifiant de l'utilisateur
     * @return nombre de tentatives échouées
     */
    public static int countFailedAttempts(List<AccessLog> recentLogs, String userId) {
        return (int) recentLogs.stream()
            .filter(log -> log.getUserId().equals(userId))
            .filter(log -> log.getStatus().equals("FAILED"))
            .count();
    }
}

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

================================================================================
SUITE DANS LE FICHIER SUIVANT...
================================================================================
