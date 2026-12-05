package com.securityscan.scan;

public enum ScanStatus {
    QUEUED,
    SCANNING,
    CLEAN_BY_ENGINE,
    THREAT_DETECTED,
    SCAN_ERROR,
    REJECTED;

    public boolean isTerminal() {
        return this == CLEAN_BY_ENGINE
                || this == THREAT_DETECTED
                || this == SCAN_ERROR
                || this == REJECTED;
    }

    public boolean canTransitionTo(ScanStatus next) {
        if (next == null) {
            return false;
        }
        return switch (this) {
            case QUEUED -> next == SCANNING || next == REJECTED;
            case SCANNING -> next == CLEAN_BY_ENGINE
                    || next == THREAT_DETECTED
                    || next == SCAN_ERROR
                    || next == QUEUED;
            case SCAN_ERROR -> next == QUEUED;
            case CLEAN_BY_ENGINE, THREAT_DETECTED, REJECTED -> false;
        };
    }
}
