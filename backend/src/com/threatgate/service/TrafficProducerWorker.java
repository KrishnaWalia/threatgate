package com.threatgate.service;

import com.threatgate.model.InspectionRequest;
import java.util.ArrayList;
import java.util.List;

public class TrafficProducerWorker implements Runnable {
    private final RequestBuffer<InspectionRequest> buffer;
    private final long delayMs;
    private final List<InspectionRequest> fixedBatch;
    private volatile boolean running = true;
    private int producedCount = 0;

    public TrafficProducerWorker(
            RequestBuffer<InspectionRequest> buffer,
            List<InspectionRequest> fixedBatch,
            long delayMs) {
        this.buffer = buffer;
        this.delayMs = Math.max(0L, delayMs);
        this.fixedBatch = new ArrayList<>(fixedBatch);
    }

    @Override
    public void run() {
        try {
            for (InspectionRequest request : fixedBatch) {
                if (!running || Thread.currentThread().isInterrupted()) {
                    break;
                }
                buffer.produce(request);
                incrementProduced();
                if (delayMs > 0) {
                    Thread.sleep(delayMs);
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            running = false;
        }
    }

    public void stopWorker() {
        this.running = false;
    }

    public synchronized int getProducedCount() {
        return producedCount;
    }

    private synchronized void incrementProduced() {
        producedCount++;
    }
}
