"""
Enrichment Decision Service for determining optimal enrichment strategies.

This module provides logic to decide which enrichment services to use
based on alert characteristics and available data.
"""
from typing import Dict, Any
import logging

logger = logging.getLogger(__name__)

def assess_enrichment_needs(alert: Dict[str, Any]) -> Dict[str, Any]:
    """
    Assess what enrichment services are needed for an alert.
    
    Args:
        alert: The alert data to assess
        
    Returns:
        Assessment results with recommended enrichment services
    """
    try:
        recommendations = {
            "opencti": False,
            "siem_recent": True,
            "siem_entity": True,
            "gnn": False,
            "vuln_scanner": False,
            "priority": "standard"
        }
        
        # Check if we have IP addresses - recommend GNN for correlation
        if any(field in alert for field in ["ip", "src_ip", "dst_ip", "remote_ip"]):
            recommendations["gnn"] = True
            recommendations["vuln_scanner"] = True
            
        # Check for CVE - recommend vulnerability scanner
        if any(field in alert for field in ["cve", "cve_id", "vulnerability_id"]):
            recommendations["vuln_scanner"] = True
            
        # Determine priority based on severity
        severity = alert.get("severity", "medium").lower()
        if severity in ["critical", "high"]:
            recommendations["priority"] = "high"
        elif severity == "low":
            recommendations["priority"] = "low"
            
        logger.info(f"Enrichment assessment: {recommendations}")
        return {
            "recommendations": recommendations,
            "reasoning": f"Based on alert severity ({severity}) and available indicators"
        }
        
    except Exception as e:
        logger.error(f"Error assessing enrichment needs: {str(e)}")
        return {
            "recommendations": {
                "opencti": False,
                "siem_recent": True,
                "siem_entity": True,
                "gnn": False,
                "vuln_scanner": False,
                "priority": "standard"
            },
            "reasoning": f"Default assessment due to error: {str(e)}"
        }
