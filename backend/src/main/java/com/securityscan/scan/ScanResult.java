package com.securityscan.scan;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.OneToOne;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "scan_result")
public class ScanResult {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @OneToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "job_id", nullable = false, unique = true)
    private ScanJob job;

    @Column(name = "engine_name", nullable = false, length = 100)
    private String engineName;

    @Column(name = "engine_version", length = 100)
    private String engineVersion;

    @Column(name = "signature_version", length = 100)
    private String signatureVersion;

    @Enumerated(EnumType.STRING)
    @Column(name = "verdict", nullable = false, length = 30)
    private ScanVerdict verdict;

    @Column(name = "threat_name", length = 255)
    private String threatName;

    @Column(name = "scanned_at", nullable = false)
    private Instant scannedAt;

    @Column(name = "duration_ms")
    private Long durationMs;

    protected ScanResult() {
    }

    public ScanResult(
            ScanJob job,
            String engineName,
            String engineVersion,
            String signatureVersion,
            ScanVerdict verdict,
            String threatName,
            Instant scannedAt,
            Long durationMs) {
        this.job = job;
        this.engineName = engineName;
        this.engineVersion = engineVersion;
        this.signatureVersion = signatureVersion;
        this.verdict = verdict;
        this.threatName = threatName;
        this.scannedAt = scannedAt;
        this.durationMs = durationMs;
    }

    public UUID getId() {
        return id;
    }

    public ScanJob getJob() {
        return job;
    }

    public String getEngineName() {
        return engineName;
    }

    public String getEngineVersion() {
        return engineVersion;
    }

    public String getSignatureVersion() {
        return signatureVersion;
    }

    public ScanVerdict getVerdict() {
        return verdict;
    }

    public String getThreatName() {
        return threatName;
    }

    public Instant getScannedAt() {
        return scannedAt;
    }

    public Long getDurationMs() {
        return durationMs;
    }
}
