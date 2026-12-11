"""Redis Storage Service for the Security Orchestrator.

This module provides Redis-based storage services with the following features:
1. Connection pooling for better performance and connection management
2. Data compression for larger payloads to reduce memory usage
3. Redis Pub/Sub for real-time notifications of security events
4. In-memory fallback storage if Redis is unavailable
5. TTL-based expiration of stored data

PubSub channels:
- alerts:new - Published when a new alert is saved
- alerts:view - Published when an alert is viewed
"""
import json
import os
import logging
import time
import zlib
from typing import Dict, Any
from datetime import datetime, timedelta
import redis

# Configure logging
logger = logging.getLogger(__name__)

# Redis configuration
REDIS_HOST = os.getenv("REDIS_HOST", "redis")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD", "")
REDIS_DB = int(os.getenv("REDIS_DB", "0"))
REDIS_MAX_CONNECTIONS = int(os.getenv("REDIS_MAX_CONNECTIONS", "50"))
COMPRESSION_THRESHOLD = int(os.getenv("COMPRESSION_THRESHOLD", "1024"))  # Bytes, for data compression

# Initialize Redis connection pool
redis_pool = None
redis_client = None

try:
    # Create connection pool for better performance
    redis_pool = redis.ConnectionPool(
        host=REDIS_HOST,
        port=REDIS_PORT,
        password=REDIS_PASSWORD,
        db=REDIS_DB,
        decode_responses=False,  # Keep as bytes for binary data
        socket_timeout=5,  # 5 seconds timeout
        socket_connect_timeout=5,
        max_connections=REDIS_MAX_CONNECTIONS
    )
    
    # Create Redis client from pool
    redis_client = redis.Redis(connection_pool=redis_pool)
    
    # Test connection
    redis_client.ping()
    logger.info(f"Successfully connected to Redis at {REDIS_HOST}:{REDIS_PORT} with connection pool (max: {REDIS_MAX_CONNECTIONS})")
except redis.ConnectionError as e:
    logger.error(f"Failed to connect to Redis: {str(e)}")
    logger.warning("Using in-memory fallback storage")
    redis_client = None
except Exception as e:
    logger.error(f"Redis initialization error: {str(e)}")
    redis_client = None

# Create Redis PubSub client for notifications
pubsub_client = None
if redis_client:
    try:
        pubsub_client = redis_client.pubsub()
        logger.info("Redis PubSub client initialized")
    except Exception as e:
        logger.error(f"Failed to initialize Redis PubSub: {str(e)}")

# In-memory fallback if Redis is unavailable
in_memory_storage = {}

def compress_data(data: str) -> bytes:
    """Compress string data using zlib if it exceeds threshold.
    
    Args:
        data: String data to compress
        
    Returns:
        Compressed data as bytes or original data as bytes if below threshold
    """
    data_bytes = data.encode('utf-8')
    
    # Use a higher compression level (9 is maximum) for large data
    if len(data_bytes) >= COMPRESSION_THRESHOLD:
        try:
            # Use maximum compression level for larger data
            compression_level = 9 if len(data_bytes) > 1_000_000 else 6
            
            compressed = zlib.compress(data_bytes, level=compression_level)
            compression_ratio = len(compressed) / len(data_bytes) if len(data_bytes) > 0 else 1.0
            logger.debug(f"Compressed data from {len(data_bytes)} to {len(compressed)} bytes (ratio: {compression_ratio:.2f})")
            
            # If compression isn't effective (ratio > 0.9), log a warning
            if compression_ratio > 0.9:
                logger.warning(f"Poor compression ratio ({compression_ratio:.2f}) for large data ({len(data_bytes)} bytes)")
                
            return b'c:' + compressed  # Add a marker to indicate compressed data
        except Exception as e:
            logger.error(f"Compression error: {str(e)} - storing uncompressed")
            return b'u:' + data_bytes  # Store uncompressed on error
    return b'u:' + data_bytes  # Add a marker to indicate uncompressed data

def decompress_data(data: bytes) -> str:
    """Decompress data if it was compressed.
    
    Args:
        data: Bytes data that may be compressed
        
    Returns:
        Decompressed data as string
    """
    if data.startswith(b'c:'):  # Compressed data
        decompressed = zlib.decompress(data[2:])
        logger.debug(f"Decompressed data from {len(data)} to {len(decompressed)} bytes")
        return decompressed.decode('utf-8')
    elif data.startswith(b'u:'):  # Uncompressed data
        return data[2:].decode('utf-8')
    else:  # Legacy data without markers
        return data.decode('utf-8')

def publish_notification(channel: str, message: Dict[str, Any]):
    """Publish a notification to Redis PubSub.
    
    Args:
        channel: The channel to publish to
        message: The message to publish
    """
    if pubsub_client:
        try:
            redis_client.publish(channel, json.dumps(message))
            logger.info(f"Published notification to channel {channel}")
        except Exception as e:
            logger.error(f"Failed to publish notification: {str(e)}")
            

def save_alert_data(alert_id: str, data: Dict[str, Any], expiry_hours: int = 72) -> Dict[str, Any]:
    """Save alert data to Redis with expiration.
    
    Args:
        alert_id: Unique alert identifier
        data: Alert data to store
        expiry_hours: Hours until data expires
        
    Returns:
        Status information
    """
    try:
        if redis_client is None:
            # Fallback to in-memory storage if Redis is unavailable. Nothing else
            # evicts from it, so expired records are dropped on every save.
            _now = time.time()
            for _expired in [k for k, v in in_memory_storage.items()
                             if isinstance(v, dict) and v.get("expires_at", 0) < _now]:
                in_memory_storage.pop(_expired, None)
            in_memory_storage[f"alert:{alert_id}"] = {
                "data": data,
                "expires_at": time.time() + (expiry_hours * 60 * 60)
            }
            logger.info(f"Saved alert data to in-memory storage: {alert_id}")
            return {
                "success": True,
                "alert_id": alert_id,
                "storage": "memory",
                "expires_at": datetime.now() + timedelta(hours=expiry_hours)
            }
        
        # Optimize data before storing for large objects
        optimized_data = data
        data_size = None
        
        # Check for large conversation arrays and truncate them
        if (
            isinstance(data, dict) 
            and "analysis_result" in data 
            and isinstance(data["analysis_result"], dict)
            and "assessment" in data["analysis_result"]
            and isinstance(data["analysis_result"]["assessment"], dict)
            and "raw_conversation" in data["analysis_result"]["assessment"]
        ):
            conversation = data["analysis_result"]["assessment"]["raw_conversation"]
            if isinstance(conversation, list) and len(conversation) > 20:
                optimized_data = data.copy()
                optimized_data["analysis_result"] = data["analysis_result"].copy()
                optimized_data["analysis_result"]["assessment"] = data["analysis_result"]["assessment"].copy()
                optimized_data["analysis_result"]["assessment"]["raw_conversation"] = conversation[:20]
                optimized_data["analysis_result"]["assessment"]["raw_conversation"].append("[Truncated to reduce size]")
                logger.info(f"Truncated large conversation with {len(conversation)} steps to 20 steps")
        
        # Serialize the data
        try:
            serialized_data = json.dumps(optimized_data)
            data_size = len(serialized_data)
            
            # Log warning for very large data
            if data_size > 1_000_000:  # 1MB
                logger.warning(f"Storing large data ({data_size/1_000_000:.2f} MB) in Redis for alert {alert_id}")
        except Exception as e:
            logger.error(f"JSON serialization error: {str(e)} - attempting with simplified data")
            # Try again with a simplified version of the data
            simplified_data = {
                "alert": data.get("alert", {}),
                "created_at": data.get("created_at", datetime.now().isoformat()),
                "task_id": data.get("task_id", alert_id),
                "error": f"Original data too complex to serialize: {str(e)}"
            }
            serialized_data = json.dumps(simplified_data)
        
        # Compress data if needed
        compressed_data = compress_data(serialized_data)
        
        # Save to Redis with expiration
        expiry_seconds = int(expiry_hours * 60 * 60)
        redis_client.setex(
            f"alert:{alert_id}",
            expiry_seconds,
            compressed_data
        )
        
        # Save minimal metadata for listing
        metadata = {
            "id": alert_id,
            "created_at": datetime.now().isoformat(),
            "expires_at": (datetime.now() + timedelta(hours=expiry_hours)).isoformat(),
            "source": data.get("source", "unknown"),
            "severity": data.get("severity", "unknown")
        }
        
        # Serialize metadata
        redis_client.hset(f"metadata:{alert_id}", mapping={
            "data": json.dumps(metadata)
        })
        # The metadata and the listing index expire with the record they describe.
        redis_client.expire(f"metadata:{alert_id}", expiry_seconds)

        # Add to sorted set for time-based listing
        redis_client.zadd("alerts", {alert_id: time.time()})
        redis_client.zremrangebyscore("alerts", "-inf", time.time() - expiry_seconds)
        
        # Publish notification
        publish_notification("alerts:new", {
            "event": "new_alert",
            "alert_id": alert_id,
            "timestamp": datetime.now().isoformat(),
            "metadata": metadata
        })
        
        logger.info(f"Saved alert data to Redis: {alert_id}")
        return {
            "success": True,
            "alert_id": alert_id,
            "storage": "redis",
            "compressed": compressed_data.startswith(b'c:'),
            "expires_at": datetime.now() + timedelta(hours=expiry_hours)
        }
    except Exception as e:
        logger.error(f"Error saving alert data: {str(e)}")
        return {"success": False, "error": str(e)}

def get_alert_data(alert_id: str) -> Dict[str, Any]:
    """Retrieve alert data from Redis.
    
    Args:
        alert_id: Unique alert identifier
        
    Returns:
        Alert data or error information
    """
    try:
        if redis_client is None:
            # Fallback to in-memory storage if Redis is unavailable
            if f"alert:{alert_id}" not in in_memory_storage:
                return {"success": False, "error": "Alert not found"}
            
            # Check expiration
            if time.time() > in_memory_storage[f"alert:{alert_id}"]["expires_at"]:
                del in_memory_storage[f"alert:{alert_id}"]
                return {"success": False, "error": "Alert data expired"}
            
            return {
                "success": True,
                "alert_id": alert_id,
                "data": in_memory_storage[f"alert:{alert_id}"]["data"],
                "storage": "memory"
            }
        
        # Get data from Redis
        compressed_data = redis_client.get(f"alert:{alert_id}")
        if not compressed_data:
            return {"success": False, "error": "Alert not found"}
        
        # Decompress and deserialize data
        serialized_data = decompress_data(compressed_data)
        alert_data = json.loads(serialized_data)
        
        # Publish view event
        publish_notification("alerts:view", {
            "event": "alert_viewed",
            "alert_id": alert_id,
            "timestamp": datetime.now().isoformat()
        })
        
        return {
            "success": True,
            "alert_id": alert_id,
            "data": alert_data,
            "storage": "redis",
            "ttl": redis_client.ttl(f"alert:{alert_id}"),
            "compressed": compressed_data.startswith(b'c:')
        }
    except Exception as e:
        logger.error(f"Error retrieving alert data: {str(e)}")
        return {"success": False, "error": str(e)}
