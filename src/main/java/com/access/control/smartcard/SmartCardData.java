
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
