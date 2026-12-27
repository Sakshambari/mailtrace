import pytest
import os
from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)

def load_test_email(filename: str) -> str:
    path = os.path.join(os.path.dirname(__file__), "data", filename)
    with open(path, "r", encoding="utf-8") as f:
        return f.read()

def test_pipeline_benign():
    raw_email = load_test_email("benign_standard.eml")
    
    response = client.post("/api/v1/analyze", json={"raw_email": raw_email})
    assert response.status_code == 200
    
    data = response.json()
    assert "id" in data
    assert data["parsed_email"]["headers"]["subject"] == "Weekly Project Update"
    
    # Depending on IP and mock lookups, the overall risk could vary, 
    # but the structure should be intact.
    assert data["auth_forensics"]["spf"] in ["PASS", "FAIL", "NEUTRAL", "NONE", "TEMPERROR", "PERMERROR"]
    assert data["content_threat"]["label"] == "benign"


def test_pipeline_phishing():
    raw_email = load_test_email("phishing_basic.eml")
    
    response = client.post("/api/v1/analyze", json={"raw_email": raw_email})
    assert response.status_code == 200
    
    data = response.json()
    assert "parsed_email" in data
    assert data["parsed_email"]["headers"]["subject"] == "URGENT: Password Expiry Notice"
    
    # Should flag as phishing/credential harvesting
    assert data["content_threat"]["label"] in ["phishing", "credential_harvesting"]


def test_pipeline_file_upload():
    raw_email = load_test_email("benign_standard.eml")
    
    response = client.post(
        "/api/v1/analyze/file", 
        files={"file": ("benign_standard.eml", raw_email, "message/rfc822")}
    )
    assert response.status_code == 200
    
    data = response.json()
    assert data["parsed_email"]["headers"]["subject"] == "Weekly Project Update"
