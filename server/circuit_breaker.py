import enum
from redis.asyncio import Redis

from server.config import settings


class CircuitState(str, enum.Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitBreaker:
    """Redis-backed circuit breaker per endpoint_id."""

    def __init__(
        self,
        redis: Redis,
        threshold: int = settings.BREAKER_THRESHOLD,
        ttl: int = settings.BREAKER_TTL,
    ) -> None:
        self.redis = redis
        self.threshold = threshold
        self.ttl = ttl

    @staticmethod
    def _state_key(endpoint_id: str) -> str:
        return f"cb:{endpoint_id}:state"

    @staticmethod
    def _failures_key(endpoint_id: str) -> str:
        return f"cb:{endpoint_id}:failures"

    async def get_state(self, endpoint_id: str) -> CircuitState:
        """Return the current circuit state for an endpoint."""
        raw_state = await self.redis.get(self._state_key(endpoint_id))
        if raw_state == CircuitState.OPEN.value:
            return CircuitState.OPEN
        if raw_state == CircuitState.HALF_OPEN.value:
            return CircuitState.HALF_OPEN

        raw_failures = await self.redis.get(self._failures_key(endpoint_id))
        if raw_failures is not None and int(raw_failures) >= self.threshold:
            return CircuitState.HALF_OPEN
        return CircuitState.CLOSED

    async def allow_request(self, endpoint_id: str) -> bool:
        """Return True if a delivery attempt should proceed, False if circuit is OPEN."""
        state_key = self._state_key(endpoint_id)
        raw_state = await self.redis.get(state_key)

        if raw_state == CircuitState.OPEN.value:
            return False
        if raw_state == CircuitState.HALF_OPEN.value:
            # Only 1 probe request is allowed while HALF_OPEN.
            return False

        raw_failures = await self.redis.get(self._failures_key(endpoint_id))
        if raw_failures is not None and int(raw_failures) >= self.threshold:
            # 60s OPEN TTL expired; atomically claim the single HALF_OPEN probe slot.
            acquired = await self.redis.set(
                state_key,
                CircuitState.HALF_OPEN.value,
                ex=self.ttl,
                nx=True,
            )
            return bool(acquired)

        return True

    async def record_success(self, endpoint_id: str) -> None:
        """Reset circuit breaker to CLOSED on successful delivery."""
        await self.redis.delete(
            self._state_key(endpoint_id),
            self._failures_key(endpoint_id),
        )

    async def record_failure(self, endpoint_id: str) -> CircuitState:
        """Record a delivery failure and trip or re-trip the circuit if needed."""
        state_key = self._state_key(endpoint_id)
        failures_key = self._failures_key(endpoint_id)
        raw_state = await self.redis.get(state_key)

        if raw_state == CircuitState.HALF_OPEN.value:
            await self.redis.set(state_key, CircuitState.OPEN.value, ex=self.ttl)
            await self.redis.set(failures_key, self.threshold)
            return CircuitState.OPEN

        failures = await self.redis.incr(failures_key)
        if failures >= self.threshold:
            await self.redis.set(state_key, CircuitState.OPEN.value, ex=self.ttl)
            return CircuitState.OPEN

        return CircuitState.CLOSED
