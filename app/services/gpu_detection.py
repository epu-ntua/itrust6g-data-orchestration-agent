"""GPU detection and monitoring service for the Security Orchestrator."""
import logging
import subprocess
from typing import Dict, Any

logger = logging.getLogger(__name__)

def detect_gpu() -> Dict[str, Any]:
    """
    Detect available GPU and CUDA support.
    
    Returns:
        Dictionary with GPU information including availability, type, name, memory, etc.
    """
    gpu_info = {
        "available": False,
        "type": None,
        "name": None,
        "memory": None,
        "cuda_version": None,
        "driver_version": None,
        "compute_capability": None,
    }
    
    try:
        # Try nvidia-smi to detect NVIDIA GPUs
        result = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=name,memory.total,driver_version,compute_cap",
                "--format=csv,noheader"
            ],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode == 0:
            output = result.stdout.strip()
            if output:
                # One CSV line per GPU: report the first.
                parts = [p.strip() for p in output.splitlines()[0].split(",")]
                if len(parts) >= 3:
                    gpu_info["available"] = True
                    gpu_info["type"] = "NVIDIA"
                    gpu_info["name"] = parts[0]
                    gpu_info["memory"] = parts[1]
                    gpu_info["driver_version"] = parts[2]
                    if len(parts) >= 4:
                        gpu_info["compute_capability"] = parts[3]
                    
                    logger.info(f"NVIDIA GPU detected: {gpu_info['name']} ({gpu_info['memory']})")
                    return gpu_info
    
    except FileNotFoundError:
        logger.debug("nvidia-smi not found - no NVIDIA GPU available")
    except subprocess.TimeoutExpired:
        logger.warning("nvidia-smi command timed out")
    except Exception as e:
        logger.warning(f"Error detecting GPU: {e}")
    
    # If no GPU detected, log and return default info
    if not gpu_info["available"]:
        logger.info("No GPU detected - running on CPU")
    
    return gpu_info


def get_gpu_metrics() -> Dict[str, Any]:
    """
    Get detailed GPU metrics including utilization, memory usage, and temperature.
    
    Returns:
        Dictionary with GPU metrics
    """
    metrics = {
        "available": False,
        "utilization": None,
        "memory_used": None,
        "memory_total": None,
        "memory_percent": None,
        "temperature": None,
        "power_usage": None,
    }
    
    try:
        # Query detailed GPU metrics
        result = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw",
                "--format=csv,noheader,nounits"
            ],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode == 0:
            output = result.stdout.strip()
            if output:
                # One CSV line per GPU: report the first.
                parts = [p.strip() for p in output.splitlines()[0].split(",")]
                if len(parts) >= 3:
                    metrics["available"] = True
                    
                    try:
                        metrics["utilization"] = float(parts[0]) if parts[0] else None
                        metrics["memory_used"] = float(parts[1]) if parts[1] else None
                        metrics["memory_total"] = float(parts[2]) if parts[2] else None
                        
                        if metrics["memory_used"] and metrics["memory_total"]:
                            metrics["memory_percent"] = (
                                metrics["memory_used"] / metrics["memory_total"] * 100
                            )
                        
                        if len(parts) >= 4:
                            metrics["temperature"] = float(parts[3]) if parts[3] else None
                        
                        if len(parts) >= 5:
                            metrics["power_usage"] = float(parts[4]) if parts[4] else None
                    
                    except (ValueError, ZeroDivisionError) as e:
                        logger.warning(f"Error parsing GPU metrics: {e}")
                    
                    return metrics
    
    except FileNotFoundError:
        logger.debug("nvidia-smi not found")
    except Exception as e:
        logger.warning(f"Error getting GPU metrics: {e}")
    
    return metrics

