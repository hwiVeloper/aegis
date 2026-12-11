package kr.co.hectofinancial.common.detection.ops;

import kr.co.hectofinancial.common.detection.engine.NamedNode;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

/**
 * Runs block-path Redis calls on a small private daemon pool with a hard deadline (R28), so a black-holed node can
 * never stall the caller (typically the shared scheduler thread) beyond the timeout. A node that fails, is rejected
 * by a saturated pool, or misses the deadline yields a {@link Result} carrying the error.
 */
public final class BoundedCalls {

    public record Result<T>(NamedNode node, T value, Throwable error) {
        public boolean ok() {
            return error == null;
        }
    }

    private static final AtomicInteger SEQ = new AtomicInteger();
    private static final ThreadPoolExecutor POOL = new ThreadPoolExecutor(0, 16, 30, TimeUnit.SECONDS,
            new SynchronousQueue<>(), r -> {
                Thread t = new Thread(r, "detection-block-io-" + SEQ.incrementAndGet());
                t.setDaemon(true);
                return t;
            });

    private BoundedCalls() {
    }

    /** Runs {@code op} for every node in parallel; the results keep the order of {@code nodes}. */
    public static <T> List<Result<T>> fanOut(List<NamedNode> nodes, long timeoutMs, Function<NamedNode, T> op) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        List<Future<T>> futures = new ArrayList<>();
        List<Throwable> submitErrors = new ArrayList<>();
        for (NamedNode n : nodes) {
            Future<T> f = null;
            Throwable err = null;
            try {
                f = POOL.submit(() -> op.apply(n));
            } catch (RejectedExecutionException e) {
                err = e;
            }
            futures.add(f);
            submitErrors.add(err);
        }
        List<Result<T>> out = new ArrayList<>();
        for (int i = 0; i < nodes.size(); i++) {
            NamedNode n = nodes.get(i);
            if (futures.get(i) == null) {
                out.add(new Result<>(n, null, submitErrors.get(i)));
                continue;
            }
            try {
                long left = Math.max(0, deadline - System.nanoTime());
                out.add(new Result<>(n, futures.get(i).get(left, TimeUnit.NANOSECONDS), null));
            } catch (TimeoutException e) {
                futures.get(i).cancel(true);
                out.add(new Result<>(n, null, e));
            } catch (ExecutionException e) {
                out.add(new Result<>(n, null, e.getCause() == null ? e : e.getCause()));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                futures.get(i).cancel(true);
                out.add(new Result<>(n, null, e));
            }
        }
        return out;
    }

    /** One bounded call; throws {@link TimeoutException} at the deadline, or the callable's own exception. */
    public static <T> T call(long timeoutMs, Callable<T> op) throws Exception {
        Future<T> f;
        try {
            f = POOL.submit(op);
        } catch (RejectedExecutionException e) {
            throw e;
        }
        try {
            return f.get(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (TimeoutException | InterruptedException e) {
            f.cancel(true);
            throw e;
        } catch (ExecutionException e) {
            Throwable c = e.getCause();
            if (c instanceof Exception ex) {
                throw ex;
            }
            throw e;
        }
    }
}
