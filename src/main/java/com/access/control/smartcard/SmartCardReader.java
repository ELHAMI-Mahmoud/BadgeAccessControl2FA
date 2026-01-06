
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
