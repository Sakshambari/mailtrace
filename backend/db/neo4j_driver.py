from neo4j import AsyncGraphDatabase
import os

NEO4J_URI = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.environ.get("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.environ.get("NEO4J_PASSWORD", "mailtrace_password")

class Neo4jDriver:
    def __init__(self):
        self._driver = None

    async def connect(self):
        self._driver = AsyncGraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))

    async def close(self):
        if self._driver:
            await self._driver.close()

    async def execute_write(self, query: str, parameters: dict = None):
        if not self._driver:
            await self.connect()
        async with self._driver.session() as session:
            result = await session.execute_write(lambda tx: tx.run(query, parameters))
            return [record async for record in result]

neo4j_driver = Neo4jDriver()
