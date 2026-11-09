from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from datetime import datetime, timezone
import html

app = FastAPI(
    title="AI Network Defense Lab",
    description="Vulnerable Web Application for Security Research",
    version="0.1.0"
)


@app.get("/")
def home():
    return {
        "message": "Welcome to AI Network Defense Lab",
        "service": "webapp",
        "version": "0.1.0"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.get("/api/info")
def info():
    return {
        "application": "Security Lab",
        "framework": "FastAPI",
        "environment": "development"
    }


@app.get("/search", response_class=HTMLResponse)
def search(q: str = ""):
    return f"""
    <html>
        <head>
            <title>Search Lab</title>
        </head>
        <body>
            <h1>Search Result</h1>
            <p>You searched for: {q}</p>
        </body>
    </html>
    """


@app.get("/search-safe", response_class=HTMLResponse)
def search_safe(q: str = ""):
    safe_query = html.escape(q, quote=True)

    return f"""
    <html>
        <body>
            <h1>Safe Search Result</h1>
            <p>You searched for: {safe_query}</p>
        </body>
    </html>
    """
