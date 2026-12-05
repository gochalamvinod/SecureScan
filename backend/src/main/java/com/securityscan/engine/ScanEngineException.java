package com.securityscan.engine;

public class ScanEngineException extends RuntimeException {

    private final String errorCode;
    private final boolean transientFailure;

    public ScanEngineException(String errorCode, String message, boolean transientFailure) {
        super(message);
        this.errorCode = errorCode;
        this.transientFailure = transientFailure;
    }

    public ScanEngineException(String errorCode, String message, boolean transientFailure, Throwable cause) {
        super(message, cause);
        this.errorCode = errorCode;
        this.transientFailure = transientFailure;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public boolean isTransientFailure() {
        return transientFailure;
    }
}
