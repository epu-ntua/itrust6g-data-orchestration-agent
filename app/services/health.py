"""Health check service for orchestrator components."""
import os
import time
import logging
from typing import Dict, Any
from app.services.redis_storage import redis_client
try:
    from app.services.rabbitmq import _get_connection_parameters as _rmq_params
    import pika  # type: ignore
except Exception:
    _rmq_params = None
    pika = None

logger = logging.getLogger(__name__)

def get_health_status(deep: bool = False) -> Dict[str, Any]:
    """Health check for the orchestrator.

    By default this is a fast process-level probe intended for container
    liveness/readiness checks. Use deep=True for dependency diagnostics.
    """
    current_time = time.strftime("%Y-%m-%d %H:%M:%S")
    health_status = {"status": "healthy", "timestamp": current_time, "components": {}, "mode": "deep" if deep else "basic"}
    components = {
        "api": {"status": "healthy", "timestamp": current_time, "type": "service"},
        "security_agent": {"status": "unknown", "type": "service"},
        "opencti": {"status": "unknown", "type": "service"},
        "siem": {"status": "unknown", "type": "service"},
        "vulnerability_scanner": {"status": "unknown", "type": "service"},
        "gnn": {"status": "unknown", "type": "service"},
        "redis": {"status": "unknown", "type": "database"},
        "langgraph": {"status": "unknown", "type": "library"},
        "rabbitmq": {"status": "unknown", "type": "service"},
    }
    if not deep:
        try:
            if redis_client:
                # A plain ping: redis-py passes keyword arguments to the PING
                # reply callback, which takes none, so ping(socket_timeout=1)
                # failed every time and Redis always read "degraded". The client's
                # own 5 s socket timeout (redis_storage.py) stays under the 10 s
                # k8s probe deadline.
                redis_client.ping()
                components["redis"] = {"status": "healthy", "type": "database"}
            else:
                # REDIS_HOST always has a value: no client means it was unreachable
                # when DOA started, and runs are kept in process memory.
                components["redis"] = {"status": "unavailable", "type": "database",
                                       "error": "unreachable at startup; using in-memory fallback"}
        except Exception as e:
            components["redis"] = {"status": "degraded", "type": "database", "error": str(e)}

        health_status["components"] = {
            "api": components["api"],
            "redis": components["redis"],
        }
        health_status["status"] = "healthy" if components["api"]["status"] == "healthy" else "degraded"
        return health_status

    # SIEM
    try:
        # Check SIEM configuration presence
        from app.services.siem import SIEM_API_URL, SIEM_API_KEY, SIEM_USERNAME, SIEM_PASSWORD
        if SIEM_API_URL and (SIEM_API_KEY or (SIEM_USERNAME and SIEM_PASSWORD)):
            components["siem"]["status"] = "configured"
        else:
            components["siem"]["status"] = "not_configured"
            components["siem"]["error"] = "SIEM API URL and either API key or username/password required"
    except Exception as e:
        components["siem"]["status"] = "unhealthy"
        components["siem"]["error"] = str(e)
    
    # OpenCTI
    try:
        from app.services.opencti import check_opencti_connection
        opencti_health = check_opencti_connection()
        components["opencti"]["status"] = opencti_health["status"]
        components["opencti"]["available"] = opencti_health.get("available", False)
        components["opencti"]["endpoint"] = opencti_health.get("endpoint")
        if opencti_health.get("version"):
            components["opencti"]["version"] = opencti_health.get("version")
        if opencti_health.get("message"):
            components["opencti"]["error"] = opencti_health.get("message")
    except Exception as e:
        components["opencti"]["status"] = "unhealthy"
        components["opencti"]["error"] = str(e)
    
    # Vulnerability Scanner
    try:
        # Check vulnerability scanner configuration instead of calling API
        from app.services.vuln_scanner import VULN_SCANNER_API_URL, VULN_SCANNER_API_KEY
        if VULN_SCANNER_API_URL:
            components["vulnerability_scanner"]["status"] = "configured"
        else:
            components["vulnerability_scanner"]["status"] = "not_configured"
            components["vulnerability_scanner"]["error"] = "Vulnerability scanner API URL not configured"
    except Exception as e:
        components["vulnerability_scanner"]["status"] = "unhealthy"
        components["vulnerability_scanner"]["error"] = str(e)
    # GNN (Correlation Engine)
    try:
        # Test correlation-engine service connectivity
        from app.services.gnn import check_gnn_health
        gnn_health = check_gnn_health()
        components["gnn"]["status"] = gnn_health["status"]
        components["gnn"]["available"] = gnn_health.get("available", False)
        components["gnn"]["endpoint"] = gnn_health.get("endpoint", "unknown")
        if not gnn_health.get("available"):
            components["gnn"]["error"] = gnn_health.get("message", "Service unavailable")
    except Exception as e:
        components["gnn"]["status"] = "error"
        components["gnn"]["error"] = str(e)
    
    # Redis
    try:
        if redis_client:
            # Test Redis connection
            redis_client.ping()
            components["redis"]["status"] = "healthy"
        else:
            components["redis"]["status"] = "unavailable"
            components["redis"]["error"] = "unreachable at startup; using in-memory fallback"
    except Exception as e:
        components["redis"]["status"] = "unhealthy"
        components["redis"]["error"] = str(e)

    # RabbitMQ
    try:
        rabbitmq_configured = bool(os.getenv("RABBITMQ_URL") or os.getenv("RABBITMQ_HOST"))

        if not rabbitmq_configured:
            components["rabbitmq"]["status"] = "not_configured"
            components["rabbitmq"]["message"] = "RabbitMQ not configured (no RABBITMQ_URL/RABBITMQ_HOST)"
        elif _rmq_params and pika:
            params = _rmq_params()
            # Basic configuration presence check
            if getattr(params, 'host', None):
                connection = pika.BlockingConnection(params)
                connection.close()
                components["rabbitmq"]["status"] = "healthy"
            else:
                components["rabbitmq"]["status"] = "not_configured"
                components["rabbitmq"]["error"] = "RabbitMQ host not configured"
        else:
            components["rabbitmq"]["status"] = "not_installed"
            components["rabbitmq"]["message"] = "pika or connector not available"
    except Exception as e:
        components["rabbitmq"]["status"] = "unhealthy"
        components["rabbitmq"]["error"] = str(e)
    
    # Security Agent
    try:
        # Check agent configuration instead of calling API
        from app.agent.agent import initialize_llm
        llm = initialize_llm()
        if llm:
            components["security_agent"]["status"] = "configured"
        else:
            components["security_agent"]["status"] = "not_configured"
            components["security_agent"]["error"] = "LLM not properly configured"
        # LangGraph
        from importlib.util import find_spec
        if find_spec("langgraph"):
            try:
                from app.agent.graph import security_reasoning
                if security_reasoning:
                    components["langgraph"]["status"] = "healthy"
                    components["langgraph"]["type"] = "security_reasoning_graph"
            except ImportError:
                components["langgraph"]["status"] = "installed_but_unused"
                components["langgraph"]["message"] = "LangGraph installed but not active"
        else:
            components["langgraph"]["status"] = "unavailable"
            components["langgraph"]["message"] = "LangGraph not installed"
    except Exception as e:
        components["security_agent"]["status"] = "unhealthy"
        components["security_agent"]["error"] = str(e)
    
    # GPU Detection
    try:
        from app.services.gpu_detection import detect_gpu, get_gpu_metrics
        
        gpu_info = detect_gpu()
        gpu_metrics = get_gpu_metrics() if gpu_info["available"] else {}
        
        components["gpu"] = {
            "status": "available" if gpu_info["available"] else "not_available",
            "type": "hardware",
            "device": gpu_info.get("type"),
            "name": gpu_info.get("name"),
            "memory": gpu_info.get("memory"),
            "driver_version": gpu_info.get("driver_version"),
        }
        
        # Add metrics if GPU is available
        if gpu_metrics.get("available"):
            components["gpu"]["metrics"] = {
                "utilization": gpu_metrics.get("utilization"),
                "memory_used_mb": gpu_metrics.get("memory_used"),
                "memory_total_mb": gpu_metrics.get("memory_total"),
                "memory_percent": gpu_metrics.get("memory_percent"),
                "temperature_celsius": gpu_metrics.get("temperature"),
            }
    
    except Exception as e:
        logger.warning(f"Error detecting GPU: {e}")
        components["gpu"] = {
            "status": "detection_failed",
            "type": "hardware",
            "error": str(e)
        }
    
    health_status["components"] = components
    # The GPU is informational: a CPU-only node is not a degraded one.
    health_status["status"] = (
        "healthy"
        if all(c["status"] in ["healthy", "configured"] for name, c in components.items() if name != "gpu")
        else "degraded"
    )
    return health_status
