package com.securityscan.scan;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ScanStatusTest {

    @Test
    void enforcesValidAndInvalidStateTransitions() {
        assertThat(ScanStatus.QUEUED.canTransitionTo(ScanStatus.SCANNING)).isTrue();
        assertThat(ScanStatus.QUEUED.canTransitionTo(ScanStatus.REJECTED)).isTrue();
        assertThat(ScanStatus.QUEUED.canTransitionTo(ScanStatus.CLEAN_BY_ENGINE)).isFalse();

        assertThat(ScanStatus.SCANNING.canTransitionTo(ScanStatus.CLEAN_BY_ENGINE)).isTrue();
        assertThat(ScanStatus.SCANNING.canTransitionTo(ScanStatus.THREAT_DETECTED)).isTrue();
        assertThat(ScanStatus.SCANNING.canTransitionTo(ScanStatus.SCAN_ERROR)).isTrue();
        assertThat(ScanStatus.SCANNING.canTransitionTo(ScanStatus.QUEUED)).isTrue();

        assertThat(ScanStatus.SCAN_ERROR.canTransitionTo(ScanStatus.QUEUED)).isTrue();
        assertThat(ScanStatus.SCAN_ERROR.canTransitionTo(ScanStatus.CLEAN_BY_ENGINE)).isFalse();

        assertThat(ScanStatus.CLEAN_BY_ENGINE.canTransitionTo(ScanStatus.SCAN_ERROR)).isFalse();
        assertThat(ScanStatus.THREAT_DETECTED.canTransitionTo(ScanStatus.QUEUED)).isFalse();
        assertThat(ScanStatus.REJECTED.canTransitionTo(ScanStatus.QUEUED)).isFalse();
    }
}
