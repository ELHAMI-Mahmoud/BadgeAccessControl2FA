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