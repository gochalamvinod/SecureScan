package com.securityscan.scan;

import com.securityscan.config.AppProperties;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadPoolExecutor;

@Configuration
public class ScanExecutorConfig {

    @Bean(name = "scanTaskExecutor")
    public ThreadPoolTaskExecutor scanTaskExecutor(AppProperties properties, MeterRegistry meterRegistry) {
        AppProperties.Scanner.Worker cfg = properties.getScanner().getWorker();
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(cfg.getCorePoolSize());
        executor.setMaxPoolSize(cfg.getMaxPoolSize());
        executor.setQueueCapacity(cfg.getQueueCapacity());
        executor.setThreadNamePrefix("scan-worker-");
        executor.setRejectedExecutionHandler(new ThreadPoolExecutor.AbortPolicy());
        executor.setWaitForTasksToCompleteOnShutdown(true);
        executor.setAwaitTerminationSeconds(30);
        executor.initialize();

        Gauge.builder("securescan.worker.queue.depth", executor,
                ex -> ex.getThreadPoolExecutor().getQueue().size())
                .description("Current number of scan jobs queued in the worker executor")
                .register(meterRegistry);

        Gauge.builder("securescan.worker.active.count", executor,
                ThreadPoolTaskExecutor::getActiveCount)
                .description("Current number of active scan worker threads")
                .register(meterRegistry);

        return executor;
    }

    @Bean(destroyMethod = "shutdown")
    public ScheduledExecutorService scanRetryScheduler() {
        return Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "scan-retry-scheduler");
            t.setDaemon(true);
            return t;
        });
    }
}
