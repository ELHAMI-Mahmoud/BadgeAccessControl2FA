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