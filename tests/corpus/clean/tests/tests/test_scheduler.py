"""Scheduler tests: conditional skips, cooperative yields and determinism checks."""

from __future__ import annotations

import asyncio
import sys

import pytest

from scheduler import Job, Scheduler, job_id

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")


@pytest.fixture
def scheduler() -> Scheduler:
    return Scheduler(workers=2)


def test_job_ids_are_stable() -> None:
    # The same job always hashes to the same ID.
    assert job_id(Job("report")) == job_id(Job("report"))
    assert job_id(Job("report")) != job_id(Job("backup"))


@pytest.mark.skipif(sys.platform == "win32", reason="uses fork")
def test_fork_workers(scheduler: Scheduler) -> None:
    scheduler.start()
    assert scheduler.running == 2


@pytest.mark.parametrize(("name", "priority"), [("report", 1), ("backup", 5)])
def test_priority(scheduler: Scheduler, name: str, priority: int) -> None:
    job = scheduler.submit(Job(name, priority=priority))
    assert job.priority == priority


async def test_submit_yields(scheduler: Scheduler) -> None:
    task = asyncio.create_task(scheduler.run_once())
    await asyncio.sleep(0)
    assert not task.done()
    await task


def test_needs_network(online: bool) -> None:
    if not online:
        pytest.skip("needs network")
    assert Scheduler.remote().ping()


def test_rejects_unknown(scheduler: Scheduler) -> None:
    with pytest.raises(KeyError, match="nope"):
        scheduler.cancel("nope")
    assert "it.only(" not in scheduler.describe()
