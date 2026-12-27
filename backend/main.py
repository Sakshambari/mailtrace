import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, File, UploadFile, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from backend.services.pipeline_service import run_pipeline
from backend.schemas.report import TraceReport

# Database imports — fail gracefully if DB not available
try:
    from backend.db.postgres import engine, Base, AsyncSessionLocal
    from backend.services.storage_service import persist_report
    from backend.services.graph_service import project_to_graph
    from backend.db.neo4j_driver import neo4j_driver
    DB_AVAILABLE = True
except Exception:
    DB_AVAILABLE = False

logger = logging.getLogger("mailtrace")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup/shutdown lifecycle for DB connections."""
    if DB_AVAILABLE:
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            logger.info("PostgreSQL tables created/verified")
        except Exception as e:
            logger.warning(f"PostgreSQL not available: {e}")
        try:
            await neo4j_driver.connect()
            logger.info("Neo4j connected")
        except Exception as e:
            logger.warning(f"Neo4j not available: {e}")
    yield
    if DB_AVAILABLE:
        try:
            await neo4j_driver.close()
        except Exception:
            pass


app = FastAPI(
    title="MailTrace AI API",
    description="API for AI-Powered Email Threat Detection, Geolocation & Forensic Intelligence Platform",
    version="1.0.0",
    lifespan=lifespan,
)

# Configure CORS for local development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allows all origins for local dev
    allow_credentials=True,
    allow_methods=["*"],  # Allows all methods
    allow_headers=["*"],  # Allows all headers
)

class AnalyzeRequest(BaseModel):
    raw_email: str

@app.get("/")
def read_root():
    return {"status": "ok", "message": "MailTrace AI API is running"}


async def _persist_async(report: TraceReport):
    """Best-effort persistence to Postgres and Neo4j. Non-blocking on failure."""
    if not DB_AVAILABLE:
        return

    # Postgres
    try:
        async with AsyncSessionLocal() as session:
            await persist_report(session, report)
        logger.info(f"Report {report.id} persisted to PostgreSQL")
    except Exception as e:
        logger.warning(f"PostgreSQL persist failed: {e}")

    # Neo4j
    try:
        await project_to_graph(report)
        logger.info(f"Report {report.id} projected to Neo4j")
    except Exception as e:
        logger.warning(f"Neo4j projection failed: {e}")


@app.post("/api/v1/analyze", response_model=TraceReport)
async def analyze_email_json(request: AnalyzeRequest, req: Request):
    """
    Analyze an email provided as a raw string in a JSON body.
    """
    try:
        gemini_key = req.headers.get("x-gemini-key")
        vt_key = req.headers.get("x-vt-key")
        report = run_pipeline(request.raw_email, gemini_key=gemini_key, vt_key=vt_key)
        await _persist_async(report)
        return report
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error analyzing email: {str(e)}")


@app.post("/api/v1/analyze/file", response_model=TraceReport)
async def analyze_email_file(req: Request, file: UploadFile = File(...)):
    """
    Analyze an uploaded .eml file.
    """
    try:
        gemini_key = req.headers.get("x-gemini-key")
        vt_key = req.headers.get("x-vt-key")
        content = await file.read()
        raw_email = content.decode("utf-8", errors="replace")
        report = run_pipeline(raw_email, gemini_key=gemini_key, vt_key=vt_key)
        await _persist_async(report)
        return report
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error analyzing email file: {str(e)}")


@app.get("/api/v1/reports")
async def list_reports():
    """List all stored analysis reports (requires Postgres)."""
    if not DB_AVAILABLE:
        raise HTTPException(status_code=503, detail="Database not available")
    try:
        from sqlalchemy import select
        from backend.db.models import AnalysisReport
        async with AsyncSessionLocal() as session:
            result = await session.execute(
                select(AnalysisReport).order_by(AnalysisReport.created_at.desc()).limit(50)
            )
            reports = result.scalars().all()
            return [
                {
                    "id": str(r.id),
                    "created_at": str(r.created_at),
                    "subject": r.subject,
                    "from_address": r.from_address,
                    "overall_threat_level": r.overall_threat_level,
                    "threat_label": r.threat_label,
                }
                for r in reports
            ]
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error listing reports: {str(e)}")
