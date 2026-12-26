"""Events per second for one worker, with every rule on. Run inside the tests: pytest evaluation/throughput.py -s"""
import time

from tests.conftest import *  # noqa: F403
from tests.conftest import signin


def test_throughput(processor, sources, admin):
    batches = [[signin(i % 9 != 0, -600 + n * 5 + i / 20, user=f"user{i % 40}", ip=f"10.0.{n % 20}.{i % 50}", country="IN") for i in range(100)] for n in range(40)]
    begin = time.perf_counter()
    for n, batch in enumerate(batches):
        processor.run(str(n), next(iter(sources)), next(iter(sources.values())), "json", batch, NOW)  # noqa: F405
    print(f"\n{4000 / (time.perf_counter() - begin):.0f} events a second")
