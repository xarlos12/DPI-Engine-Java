package dpi;

import java.util.LinkedList;
import java.util.Optional;
import java.util.Queue;

/**
 * Thread-safe bounded queue for passing packets between threads.
 * Used for: Reader → LB → FP communication.
 * 
 * Port of thread_safe_queue.h
 * 
 * C++ uses std::mutex + std::condition_variable.
 * Java uses synchronized + wait/notify (or could use LinkedBlockingQueue,
 * but this is a faithful port showing the explicit mechanics).
 */
public class ThreadSafeQueue<T> {
    private final Queue<T> queue = new LinkedList<>();
    private final int maxSize;
    private volatile boolean shutdown = false;

    public ThreadSafeQueue() {
        this(10000);
    }

    public ThreadSafeQueue(int maxSize) {
        this.maxSize = maxSize;
    }

    /**
     * Push item to queue (blocks if full).
     */
    public synchronized void push(T item) {
        while (queue.size() >= maxSize && !shutdown) {
            try {
                wait();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
        if (shutdown)
            return;

        queue.add(item);
        notifyAll();
    }

    /**
     * Try to push without blocking.
     * 
     * @return true if pushed, false if full or shutdown
     */
    public synchronized boolean tryPush(T item) {
        if (queue.size() >= maxSize || shutdown) {
            return false;
        }
        queue.add(item);
        notifyAll();
        return true;
    }

    /**
     * Pop item from queue (blocks if empty).
     * 
     * @return item, or empty if shutdown and queue is empty
     */
    public synchronized Optional<T> pop() {
        while (queue.isEmpty() && !shutdown) {
            try {
                wait();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return Optional.empty();
            }
        }
        if (queue.isEmpty())
            return Optional.empty();

        T item = queue.poll();
        notifyAll();
        return Optional.ofNullable(item);
    }

    /**
     * Pop with timeout.
     * 
     * @param timeoutMs timeout in milliseconds
     * @return item, or empty if timeout or shutdown
     */
    public synchronized Optional<T> popWithTimeout(long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;

        while (queue.isEmpty() && !shutdown) {
            long remaining = deadline - System.currentTimeMillis();
            if (remaining <= 0)
                return Optional.empty();
            try {
                wait(remaining);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return Optional.empty();
            }
        }
        if (queue.isEmpty())
            return Optional.empty();

        T item = queue.poll();
        notifyAll();
        return Optional.ofNullable(item);
    }

    /** Check if empty. */
    public synchronized boolean isEmpty() {
        return queue.isEmpty();
    }

    /** Get current size. */
    public synchronized int size() {
        return queue.size();
    }

    /** Signal shutdown — wake up all waiting threads. */
    public synchronized void shutdown() {
        shutdown = true;
        notifyAll();
    }

    /** Check if shutdown has been signalled. */
    public synchronized boolean isShutdown() {
        return shutdown;
    }
}
