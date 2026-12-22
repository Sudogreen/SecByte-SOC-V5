import pytest
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.ext.asyncio import AsyncSession
from app.models import Base, User
from app.core.security import get_password_hash, verify_password

# Database setup shared for tests
SQLALCHEMY_DATABASE_URL = "sqlite+aiosqlite:///:memory:"
engine = create_async_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

@pytest.fixture
async def db_session():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with TestingSessionLocal() as session:
        yield session
        await session.rollback()

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)

@pytest.mark.asyncio
async def test_user_login_flow(db_session):
    # Test user creation and authentication
    hashed = get_password_hash("password123")
    user = User(username="testuser", email="test@secbyte.local", hashed_password=hashed)
    db_session.add(user)
    await db_session.commit()

    # Verify login
    assert verify_password("password123", user.hashed_password) is True
    assert verify_password("wrong", user.hashed_password) is False
