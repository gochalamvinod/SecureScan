package com.securityscan.common;

import org.springframework.http.HttpStatus;

public class PayloadTooLargeException extends ApiException {
    public PayloadTooLargeException(String code, String message) {
        super(HttpStatus.CONTENT_TOO_LARGE, code, message);
    }
}
