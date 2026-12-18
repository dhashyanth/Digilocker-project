import time
import logging
import functools
from typing import Callable, Any

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("aladdin365_poc")

def measure_latency(operation_name: str):
    """
    Decorator or helper to measure API and algorithm latency in milliseconds.
    Crucial for POC latency thresholds (e.g. GST <= 5s, Identity <= 3m flow).
    """
    def decorator(func: Callable):
        @functools.wraps(func)
        async def async_wrapper(*args, **kwargs) -> Any:
            start_time = time.perf_counter()
            try:
                result = await func(*args, **kwargs)
                elapsed_ms = (time.perf_counter() - start_time) * 1000
                logger.info(f"[{operation_name}] executed successfully in {elapsed_ms:.2f}ms")
                return result, elapsed_ms
            except Exception as e:
                elapsed_ms = (time.perf_counter() - start_time) * 1000
                logger.error(f"[{operation_name}] FAILED after {elapsed_ms:.2f}ms: {str(e)}")
                raise

        @functools.wraps(func)
        def sync_wrapper(*args, **kwargs) -> Any:
            start_time = time.perf_counter()
            try:
                result = func(*args, **kwargs)
                elapsed_ms = (time.perf_counter() - start_time) * 1000
                logger.info(f"[{operation_name}] executed successfully in {elapsed_ms:.2f}ms")
                return result, elapsed_ms
            except Exception as e:
                elapsed_ms = (time.perf_counter() - start_time) * 1000
                logger.error(f"[{operation_name}] FAILED after {elapsed_ms:.2f}ms: {str(e)}")
                raise

        import asyncio
        if asyncio.iscoroutinefunction(func):
            return async_wrapper
        return sync_wrapper

    return decorator
