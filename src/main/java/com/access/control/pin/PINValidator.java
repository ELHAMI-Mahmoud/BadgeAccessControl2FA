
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