"""
Talos - Main FastAPI Application

This module initializes the FastAPI application and defines the main endpoints
for the Talos security reconnaissance toolkit.
"""

import asyncio
from contextlib import asynccontextmanager
from typing import Dict, Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.schemas import ScanRequest, ScanResponse
from app.scanners.ports import PortScanner
from app.scanners.ssl_check import SSLScanner
from app.scanners.exposed_files import ExposedFilesScanner
from app.scanners.subdomains import SubdomainScanner
from app.scanners.fingerprint import FingerprintScanner
from app.scanners.shodan_scan import ShodanScanner
from app.services.ai_summary import AISummaryService


# Scanner registry mapping module names to scanner classes
SCANNER_REGISTRY: Dict[str, Any] = {
    "ports": PortScanner,
    "ssl": SSLScanner,
    "exposed_files": ExposedFilesScanner,
    "subdomains": SubdomainScanner,
    "fingerprint": FingerprintScanner,
    "shodan": ShodanScanner,
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan context manager for startup and shutdown events."""
    # Startup
    print("🚀 Talos backend starting up...")
    print(f"📝 Available scanners: {', '.join(SCANNER_REGISTRY.keys())}")
    yield
    # Shutdown
    print("👋 Talos backend shutting down...")


app = FastAPI(
    title="Talos API",
    description="Automated Recon & OSINT Toolkit for Authorized Security Testing",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS middleware for CLI access
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
async def health_check():
    """
    Health check endpoint.

    Returns:
        dict: Status information
    """
    return {"status": "ok"}


@app.post("/scan", response_model=ScanResponse)
async def scan_target(request: ScanRequest):
    """
    Main scanning endpoint that orchestrates multiple security scanners.

    Args:
        request: ScanRequest containing target, modules, and options

    Returns:
        ScanResponse: Aggregated results from all requested scanners

    Raises:
        HTTPException: If target is invalid or scanners fail
    """
    # Validate target
    if not request.target or not request.target.strip():
        raise HTTPException(status_code=400, detail="Target cannot be empty")

    target = request.target.strip()

    # Validate requested modules
    invalid_modules = [m for m in request.modules if m not in SCANNER_REGISTRY]
    if invalid_modules:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid modules: {', '.join(invalid_modules)}. "
                   f"Available: {', '.join(SCANNER_REGISTRY.keys())}"
        )

    # Initialize results dictionary
    results: Dict[str, Any] = {}

    # Run scanners asynchronously
    tasks = []
    scanner_names = []

    for module_name in request.modules:
        scanner_class = SCANNER_REGISTRY[module_name]
        scanner = scanner_class()
        tasks.append(scanner.run(target))
        scanner_names.append(module_name)

    # Execute all scanners concurrently
    scanner_results = await asyncio.gather(*tasks, return_exceptions=True)

    # Process results
    for name, result in zip(scanner_names, scanner_results):
        if isinstance(result, Exception):
            results[name] = {
                "module": name,
                "error": str(result),
                "description": "Scanner failed"
            }
        else:
            results[name] = result

    # Generate AI summary if requested
    ai_summary = None
    if request.with_ai_summary:
        try:
            ai_summary = await AISummaryService.summarize(target, results)
        except Exception as e:
            ai_summary = f"AI summary generation failed: {str(e)}"

    return ScanResponse(
        target=target,
        results=results,
        ai_summary=ai_summary
    )


@app.get("/")
async def root():
    """
    Root endpoint with API information.

    Returns:
        dict: API metadata and available endpoints
    """
    return {
        "name": "ReconCraft API",
        "version": "1.0.0",
        "description": "Automated Recon & OSINT Toolkit for Authorized Security Testing",
        "endpoints": {
            "health": "/health",
            "scan": "/scan (POST)",
            "docs": "/docs"
        },
        "available_scanners": list(SCANNER_REGISTRY.keys()),
        "warning": "For authorized security testing only. Unauthorized scanning is illegal."
    }
