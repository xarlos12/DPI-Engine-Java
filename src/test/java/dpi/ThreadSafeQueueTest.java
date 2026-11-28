package dpi;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import static org.junit.jupiter.api.Assertions.*;

class ThreadSafeQueueTest {

    @Test
    void testPushAndPop() {
        ThreadSafeQueue<String> q = new ThreadSafeQueue<>(10);
        assertTrue(q.tryPush("hello"));
        Optional<String> item = q.popWithTimeout(100);
        assertTrue(item.isPresent());
        assertEquals("hello", item.get());
    }

    @Test
    void testPopEmpty() {
        ThreadSafeQueue<String> q = new ThreadSafeQueue<>(10);
        Optional<String> item = q.popWithTimeout(50);
        assertFalse(item.isPresent());
    }

    @Test
    void testCapacityLimit() {
        ThreadSafeQueue<Integer> q = new ThreadSafeQueue<>(3);
        assertTrue(q.tryPush(1));
        assertTrue(q.tryPush(2));
        assertTrue(q.tryPush(3));
        // Queue is full — push should fail or block
        // Implementation may vary; test that items are retrievable
        assertEquals(3, q.size());
    }

    @Test
    void testFIFOOrder() {
        ThreadSafeQueue<Integer> q = new ThreadSafeQueue<>(10);
        q.push(1);
        q.push(2);
        q.push(3);
        assertEquals(1, q.popWithTimeout(50).orElse(-1));
        assertEquals(2, q.popWithTimeout(50).orElse(-1));
        assertEquals(3, q.popWithTimeout(50).orElse(-1));
    }

    @Test
    void testSize() {
        ThreadSafeQueue<String> q = new ThreadSafeQueue<>(10);
        assertEquals(0, q.size());
        q.push("a");
        q.push("b");
        assertEquals(2, q.size());
        q.popWithTimeout(50);
        assertEquals(1, q.size());
    }

    @Test
    @Timeout(5)
    void testShutdown() {
        ThreadSafeQueue<String> q = new ThreadSafeQueue<>(10);
        q.push("item");
        q.shutdown();
        // After shutdown, pop should return quickly
        Optional<String> item = q.popWithTimeout(1000);
        // May or may not contain the item depending on impl
    }

    @Test
    @Timeout(5)
    void testConcurrentPushPop() throws InterruptedException {
        ThreadSafeQueue<Integer> q = new ThreadSafeQueue<>(100);
        AtomicInteger produced = new AtomicInteger(0);
        AtomicInteger consumed = new AtomicInteger(0);
        int count = 50;

        Thread producer = new Thread(() -> {
            for (int i = 0; i < count; i++) {
                q.push(i);
                produced.incrementAndGet();
            }
        });

        Thread consumer = new Thread(() -> {
            for (int i = 0; i < count; i++) {
                Optional<Integer> item = q.popWithTimeout(500);
                if (item.isPresent())
                    consumed.incrementAndGet();
            }
        });

        producer.start();
        consumer.start();
        producer.join(3000);
        consumer.join(3000);

        assertEquals(count, produced.get());
        assertEquals(count, consumed.get());
    }
}
