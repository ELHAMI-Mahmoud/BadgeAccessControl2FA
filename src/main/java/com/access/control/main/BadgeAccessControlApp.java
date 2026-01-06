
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