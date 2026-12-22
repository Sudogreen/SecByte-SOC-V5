import asyncio, json, sys, runpy, io
from pathlib import Path
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from app.stream import Collector, Progress
from app.models import Base, SecurityEvent, Alert, Asset

bridge = Path(__file__).resolve().parents[3] / "bridge"
sample = runpy.run_path(str(bridge / "simulator.py"))["sample"]
reader = runpy.run_path(str(bridge / "reader.py"))


def line(i):
    return json.dumps(sample(i)) + "\n"


def test_minimization():
    r = sample(2)
    r.update(full_log="sensitive", rule={"description": "password=private"})
    output = json.dumps(reader["project"](json.dumps(r).encode()))
    assert "private" not in output and "sensitive" not in output
    assert "4625" in output


def test_malformed_and_partial(tmp_path):
    p = tmp_path / "log"
    p.write_text("bad\n" + line(1) + '{"partial"')
    out = io.StringIO()
    reader["stream"](p, io.StringIO("{}\n"), out, delay=0)
    data = json.loads(out.getvalue())
    assert data["rejected"] == 1 and len(data["items"]) == 1
    assert data["cursor"]["pos"] == p.stat().st_size - len('{"partial"')


async def test_resume_and_rotation(tmp_path, monkeypatch):
    path = tmp_path / "archive.json"
    path.write_text("".join(line(i) for i in range(14)))
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"file": str(path)}))
    monkeypatch.setenv("SECBYTE_STREAM_CONFIG", str(config))
    engine = create_async_engine("sqlite+aiosqlite:///" + str(tmp_path / "test.db"))
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async def until(c, n):
        for i in range(120):
            if c.info.get("received") == n:
                return
            await asyncio.sleep(0.1)
        raise AssertionError(c.info)

    async def stop(task):
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    c = Collector()
    task = asyncio.create_task(c.run(factory))
    try:
        await until(c, 14)
        assert c.info["alerts"] == 4
        await stop(task)
        with path.open("a") as f:
            f.write(line(15))
        c = Collector()
        task = asyncio.create_task(c.run(factory))
        await until(c, 15)
        before = path.read_text()
        path.rename(tmp_path / "previous")
        path.write_text(before + line(16))
        await until(c, 16)
        assert c.info["rotations"] == 1
        async with factory() as db:
            assert (
                await db.scalar(select(func.count()).select_from(SecurityEvent)) == 16
            )
            assert await db.scalar(select(func.count()).select_from(Asset)) == 3
            assert (
                await db.scalar(
                    select(func.count())
                    .select_from(SecurityEvent)
                    .where(SecurityEvent.is_demo == True)
                )
                == 0
            )
            assert await db.scalar(select(func.count()).select_from(Alert)) == 4
        # Disconnection: reader process exits while current file is unavailable.
        moved = tmp_path / "moved"
        path.rename(moved)
        for i in range(40):
            if c.info["state"] == "Retrying":
                break
            await asyncio.sleep(0.1)
        assert c.info["state"] == "Retrying"
        with moved.open("a") as f:
            f.write(line(17))
        moved.rename(path)
        await until(c, 17)
    finally:
        await stop(task)
        await engine.dispose()
