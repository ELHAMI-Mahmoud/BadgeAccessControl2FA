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