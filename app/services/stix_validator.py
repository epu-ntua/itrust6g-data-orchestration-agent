"""STIX 2.1 Validation Service for Security Orchestrator.

This service validates STIX 2.1 bundles for compliance with the STIX 2.1 specification.
"""
import json
import logging
import os
from typing import Dict, Any
from pathlib import Path
from stix2 import parse
from stix2.exceptions import STIXError

# Configure logging
logger = logging.getLogger(__name__)


def validate_stix_bundle(stix_bundle: Dict[str, Any], allow_custom: bool = False) -> Dict[str, Any]:
    """
    Validate a STIX 2.1 bundle for compliance.
    
    Args:
        stix_bundle: The STIX bundle to validate
        allow_custom: Whether to allow custom properties
        
    Returns:
        Validation result with status and details
    """
    result = {
        "valid": False,
        "bundle_id": None,
        "total_objects": 0,
        "object_types": {},
        "relationships": [],
        "errors": []
    }
    
    try:
        # Parse with STIX 2.1 validation
        parsed = parse(stix_bundle, allow_custom=allow_custom)

        def _obj_get(obj: Any, field: str, default: Any = None) -> Any:
            if isinstance(obj, dict):
                return obj.get(field, default)
            return getattr(obj, field, default)

        # `parse` may return a bundle-like object, a plain dict, or a single
        # STIX object depending on input shape. Normalize to a list.
        parsed_objects = _obj_get(parsed, 'objects')
        if isinstance(parsed_objects, list):
            objects = parsed_objects
        else:
            objects = [parsed]

        result["valid"] = True
        result["bundle_id"] = _obj_get(parsed, 'id')
        result["total_objects"] = len(objects)

        # Count object types
        for obj in objects:
            obj_type = str(_obj_get(obj, 'type') or 'unknown')
            result["object_types"][obj_type] = result["object_types"].get(obj_type, 0) + 1

        # Extract relationships
        relationships = [obj for obj in objects if str(_obj_get(obj, 'type') or '') == 'relationship']
        for rel in relationships:
            source_ref = str(_obj_get(rel, 'source_ref') or '')
            target_ref = str(_obj_get(rel, 'target_ref') or '')
            result["relationships"].append({
                "type": _obj_get(rel, 'relationship_type'),
                "source": source_ref.split('--')[0] if source_ref else '',
                "target": target_ref.split('--')[0] if target_ref else '',
            })

        logger.info(f"STIX validation passed: {result['bundle_id']} ({result['total_objects']} objects)")
        
    except STIXError as e:
        result["errors"].append(f"STIX validation error: {str(e)}")
        logger.error(f"STIX validation failed: {str(e)}")
    except Exception as e:
        result["errors"].append(f"Unexpected error: {str(e)}")
        logger.error(f"STIX validation error: {str(e)}")
    
    return result


def validate_stix_file(file_path: str, allow_custom: bool = False) -> Dict[str, Any]:
    """
    Validate a STIX bundle from a file.
    
    Args:
        file_path: Path to JSON file containing STIX bundle
        allow_custom: Whether to allow custom properties
        
    Returns:
        Validation result with status and details
    """
    try:
        # Resolve path relative to project root if not absolute
        if not os.path.isabs(file_path):
            project_root = Path(__file__).parent.parent.parent
            file_path = project_root / file_path
        
        with open(file_path, 'r') as f:
            data = json.load(f)
        
        # Handle wrapped STIX bundles (from our API responses)
        if 'data' in data and 'stix_object' in data['data']:
            stix_bundle = data['data']['stix_object']
        else:
            stix_bundle = data

        # Our API may store the bundle as a JSON string
        if isinstance(stix_bundle, str):
            stix_bundle = json.loads(stix_bundle)
        
        return validate_stix_bundle(stix_bundle, allow_custom)
        
    except FileNotFoundError:
        return {
            "valid": False,
            "errors": [f"File not found: {file_path}"]
        }
    except json.JSONDecodeError as e:
        return {
            "valid": False,
            "errors": [f"Invalid JSON: {str(e)}"]
        }
    except Exception as e:
        return {
            "valid": False,
            "errors": [f"Error reading file: {str(e)}"]
        }


def print_validation_report(result: Dict[str, Any]):
    """Print a formatted validation report."""
    print("=" * 70)
    print("STIX 2.1 VALIDATION REPORT")
    print("=" * 70)
    
    if result["valid"]:
        print(f"✅ STIX 2.1 VALIDATION: PASSED")
        print(f"\nBundle ID: {result['bundle_id']}")
        print(f"Total Objects: {result['total_objects']}")
        
        print("\nObject Breakdown:")
        for obj_type, count in sorted(result["object_types"].items()):
            print(f"  • {obj_type}: {count}")
        
        if result["relationships"]:
            print(f"\nRelationships: {len(result['relationships'])}")
            for rel in result["relationships"][:3]:  # Show first 3
                print(f"  • {rel['type']}: {rel['source']} → {rel['target']}")
        
        print("\n✅ All objects are valid STIX 2.1 compliant")
    else:
        print(f"❌ STIX 2.1 VALIDATION: FAILED")
        for error in result["errors"]:
            print(f"Error: {error}")
    
    print("=" * 70)


# CLI interface for direct script execution
if __name__ == "__main__":
    import sys
    
    # Default to validating demo output if no arguments provided
    file_path = sys.argv[1] if len(sys.argv) > 1 else "demo/demo_mode_test_output.json"
    
    result = validate_stix_file(file_path)
    print_validation_report(result)
    
    # Exit with appropriate code
    sys.exit(0 if result["valid"] else 1)
