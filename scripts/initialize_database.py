"""Initialize database tables and a local signing key."""
import asyncio

from dotenv import load_dotenv

load_dotenv()

from backend.main import app, lifespan


async def initialize():
    async with lifespan(app):
        print("Database and signing key initialized.")


if __name__ == "__main__":
    asyncio.run(initialize())
