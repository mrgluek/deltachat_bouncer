"""Per-sender token bucket for bot commands.

One account can send commands as fast as its own relay lets it; every reply takes a token from the
bot's shared send budget (outbox.py), so one sender used to be able to delay everybody's replies.
Each sender now has a bucket: COMMAND_BURST commands at once, refilled at COMMAND_RATE_PER_MINUTE.
A command over the limit is ignored without an answer (an answer would cost a send as well).
Pure module: no Delta Chat imports, so config.py can use it.
"""
import threading
import time


class SenderBuckets:
    def __init__(self, rate_per_minute: float, burst: float, max_senders: int = 5000):
        self.rate = max(0.0, rate_per_minute) / 60.0
        self.burst = max(0.0, burst)
        self.max_senders = max_senders
        self._buckets: dict = {}  # sender -> [tokens, updated_at]
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return self.burst > 0 and self.rate > 0

    def allow(self, sender, now: float | None = None) -> bool:
        """Take one token for sender; False when the bucket is empty."""
        if not self.enabled:
            return True
        now = time.time() if now is None else now
        with self._lock:
            entry = self._buckets.get(sender)
            if entry is None:
                if len(self._buckets) >= self.max_senders:
                    self._prune(now)
                entry = self._buckets[sender] = [self.burst, now]
            tokens = min(self.burst, entry[0] + (now - entry[1]) * self.rate)
            entry[1] = now
            if tokens < 1.0:
                entry[0] = tokens
                return False
            entry[0] = tokens - 1.0
            return True

    def _prune(self, now: float):
        """Drop senders whose bucket is full again (they cost nothing to forget); if that frees nothing,
        the oldest quarter."""
        full_after = self.burst / self.rate if self.rate else 0
        for key in [k for k, (_t, at) in self._buckets.items() if now - at >= full_after]:
            del self._buckets[key]
        if len(self._buckets) >= self.max_senders:
            for key in sorted(self._buckets, key=lambda k: self._buckets[k][1])[: self.max_senders // 4]:
                del self._buckets[key]
