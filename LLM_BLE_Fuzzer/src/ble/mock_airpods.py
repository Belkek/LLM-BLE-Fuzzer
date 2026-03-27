"""Mock data for AirPods to enable BLE fuzzing without actual connection"""
import logging
import random
import uuid
from bleak.backends.characteristic import BleakGATTCharacteristic
from bleak.backends.service import BleakGATTService

logger = logging.getLogger(__name__)

"""Mock data for AirPods to enable BLE fuzzing without actual connection"""

# Constants and functions to simulate AirPods behavior:
# - AIRPODS_MOCK_ADDRESS: Address for mock device
# - APPLE_SERVICES: Dictionary of Apple BLE services and characteristics
# - MOCK_VALUES: Mock data for testing
# - mock_read_gatt_char/mock_write_gatt_char: Simulated BLE operations

# AirPods Mock MAC address pattern
AIRPODS_MOCK_ADDRESS = "AIRPODS-DIRECT-01"

# Known Apple services and characteristics
APPLE_SERVICES = {
    "1800": {  # Generic Access
        "name": "Generic Access",
        "characteristics": {
            "2A00": {"name": "Device Name", "readable": True, "writable": False},
            "2A01": {"name": "Appearance", "readable": True, "writable": False},
            "2A04": {"name": "Peripheral Preferred Connection Parameters", "readable": True, "writable": False}
        }
    },
    "1801": {  # Generic Attribute
        "name": "Generic Attribute",
        "characteristics": {
            "2A05": {"name": "Service Changed", "readable": False, "writable": False, "notifiable": True}
        }
    },
    "180A": {  # Device Information
        "name": "Device Information",
        "characteristics": {
            "2A29": {"name": "Manufacturer Name", "readable": True, "writable": False},
            "2A24": {"name": "Model Number", "readable": True, "writable": False},
            "2A27": {"name": "Hardware Revision", "readable": True, "writable": False},
            "2A26": {"name": "Firmware Revision", "readable": True, "writable": False}
        }
    },
    "74EC2905-327A-4BC2-9B7B-A50531FB7290": {  # Apple Notification Center Service
        "name": "Apple Notification Service",
        "characteristics": {
            "9FBF120D-6301-42D9-8C58-25E699A21DBD": {"name": "Control Point", "readable": False, "writable": True},
            "22EAC6E9-24D6-4BB5-BE44-B36ACE7C7BFB": {"name": "Notification Source", "readable": False, "writable": False, "notifiable": True},
        }
    },
    "FE2D1D23-15E0-40A5-AEF3-3189C8963E9F": {  # Apple Media Service
        "name": "Apple Media Service",
        "characteristics": {
            "D8072A4F-7059-4A3F-8358-A52E9B48E633": {"name": "Media Control Point", "readable": False, "writable": True},
            "2F7CABCE-808D-411F-9A0C-BB92BA96C102": {"name": "Media State", "readable": True, "writable": False, "notifiable": True},
        }
    }
}

# Mock data values for various characteristics
MOCK_VALUES = {
    "2A00": b"AirPods Pro",
    "2A01": b"\x40\x01",  # Appearance: Audio device
    "2A04": b"\x50\x00\x90\x01\x00\x00\x90\x01",  # Connectivity parameters
    "2A29": b"Apple Inc.",
    "2A24": b"AirPods Pro 2",
    "2A27": b"1.0.0",
    "2A26": b"6.8.8",
    # Add more mock values as needed
}

def get_mock_services():
    """Create mock BleakGATTService objects for AirPods"""
    services = []
    
    for service_uuid, service_info in APPLE_SERVICES.items():
        characteristics = []
        for char_uuid, char_info in service_info["characteristics"].items():
            properties = []
            if char_info.get("readable", False):
                properties.append("read")
            if char_info.get("writable", False):
                properties.append("write")
            if char_info.get("notifiable", False):
                properties.append("notify")
                
            # Create a mock characteristic
            char = BleakGATTCharacteristic(
                obj=None,  # No real object
                service_uuid=service_uuid,
                handle=random.randint(1, 100),  # Random handle
                uuid=char_uuid
            )
            
            # Add mock properties
            char.properties = properties
            characteristics.append(char)
        
        # Create a mock service
        service = BleakGATTService(
            obj=None,  # No real object
            uuid=service_uuid
        )
        
        service.characteristics = characteristics
        services.append(service)
    
    return services

async def mock_read_gatt_char(char_uuid):
    """Mock reading a characteristic value"""
    if char_uuid in MOCK_VALUES:
        return MOCK_VALUES[char_uuid]
    else:
        # Generate random data for unknown characteristics
        return bytes([random.randint(0, 255) for _ in range(6)])

async def mock_write_gatt_char(char_uuid, data):
    """Mock writing to a characteristic"""
    logger.info(f"Mock write to {char_uuid}: {data.hex()}")
    return True