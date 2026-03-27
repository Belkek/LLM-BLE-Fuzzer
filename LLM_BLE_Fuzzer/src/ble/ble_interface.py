import logging
import asyncio
from typing import Dict, List, Any, Optional, Union, Tuple
import time
import platform
import subprocess

from bleak import BleakScanner, BleakClient, BleakError
from src.ble.mock_airpods import AIRPODS_MOCK_ADDRESS, get_mock_services, mock_read_gatt_char, mock_write_gatt_char


logger = logging.getLogger(__name__)

def get_windows_paired_devices():
    """Get list of Bluetooth devices paired with Windows including audio devices"""
    try:
        # Broader query that includes audio devices and media devices
        cmd = """powershell "Get-PnpDevice | Where-Object { ($_.Class -eq 'Bluetooth' -or $_.Class -eq 'AudioEndpoint' -or $_.Class -eq 'Media') -and $_.Status -eq 'OK' } | Format-List FriendlyName, DeviceID" """
        result = subprocess.run(cmd, capture_output=True, text=True, shell=True)
        output = result.stdout.strip()
        
        # Print all found devices for debugging
        logger.info(f"Found devices: {output}")
        
        # Extract MAC addresses from device output
        addresses = []
        device_names = []
        
        for line in output.split('DeviceID'):
            if '_' in line:
                # Extract the name for debugging
                name_part = line.split('FriendlyName:')
                if len(name_part) > 1:
                    device_names.append(name_part[1].strip())
                
                parts = line.split('_')
                if len(parts) >= 3:
                    addr = parts[2].split('&')[0]
                    if len(addr) == 12:  # MAC address is 12 hex characters
                        # Format MAC address with colons
                        formatted_addr = ':'.join([addr[i:i+2] for i in range(0, 12, 2)])
                        addresses.append(formatted_addr.upper())
        
        # Log each found device name for debugging
        for name in device_names:
            logger.info(f"Found paired device name: {name}")
            
        logger.info(f"Found {len(addresses)} paired devices in Windows")
        return addresses
    except Exception as e:
        logger.warning(f"Error getting paired devices: {e}")
        logger.exception("Details:")
        return []
    
def get_all_bluetooth_devices():
    """Alternative method to detect all Bluetooth devices using WMI"""
    try:
        cmd = """powershell "$devices = Get-WmiObject Win32_PnPEntity | Where-Object{$_.PNPClass -eq 'Bluetooth' -or $_.Name -like '*AirPods*' -or $_.Name -like '*Bluetooth*' -or $_.Name -like '*wireless*'}; $devices | ForEach-Object { $_.Caption }" """
        result = subprocess.run(cmd, capture_output=True, text=True, shell=True)
        devices = result.stdout.strip().split("\n")
        
        logger.info(f"WMI found these devices: {devices}")
        return devices
    except Exception as e:
        logger.warning(f"WMI detection error: {e}")
        return []

class BLEDevice:
    """Data class representing a Bluetooth Low Energy device"""

    def __init__(self, address: str, name: Optional[str] = None, rssi: Optional[int] = None, metadata: Optional[Dict[str, Any]] = None):
        self.address = address
        # Store the real name of the device, even if it's an empty string
        self.original_name = name 
        # Display name field - only "Unknown Device" when null or empty string
        self.name = name if name else "Unknown Device"
        self.rssi = rssi
        self.metadata = metadata or {}
        self.last_seen = time.time()
        self.services = {}  # Discovered services
        
    def to_dict(self) -> Dict[str, Any]:
        """Convert device information to dictionary"""
        signal_strength = "Unknown"
        if self.rssi is not None:
            if self.rssi > -60:
                signal_strength = "Strong"
            elif self.rssi > -80:
                signal_strength = "Medium"
            else:
                signal_strength = "Weak"
        
        # Clean metadata, convert bytes objects to hex strings
        processed_metadata = {}
        for key, value in self.metadata.items():
            if isinstance(value, bytes):
                processed_metadata[key] = value.hex()
            elif isinstance(value, dict):
                # Process nested dictionaries
                processed_inner = {}
                for inner_key, inner_value in value.items():
                    if isinstance(inner_value, bytes):
                        processed_inner[inner_key] = inner_value.hex()
                    else:
                        processed_inner[inner_key] = inner_value
                processed_metadata[key] = processed_inner
            else:
                processed_metadata[key] = value
                
        # Clean services, convert bytes objects within to hex strings
        processed_services = {}
        for svc_uuid, svc_data in self.services.items():
            if isinstance(svc_data, dict):
                processed_svc = {}
                for svc_key, svc_value in svc_data.items():
                    if isinstance(svc_value, bytes):
                        processed_svc[svc_key] = svc_value.hex()
                    else:
                        processed_svc[svc_key] = svc_value
                processed_services[svc_uuid] = processed_svc
            elif isinstance(svc_data, bytes):
                processed_services[svc_uuid] = svc_data.hex()
            else:
                processed_services[svc_uuid] = svc_data
                
        return {
            "address": self.address,
            "name": self.name,
            "original_name": self.original_name,
            "rssi": self.rssi,
            "signal": signal_strength,
            "metadata": processed_metadata,
            "last_seen": self.last_seen,
            "services": processed_services
        }

class BLEInterface:
    """
    Basic interface class for interaction with BLE devices.
    Provides functions for device scanning, connection and data exchange.
    """
    
    # Core functionality:
    # - start_scan: Discover BLE devices
    # - connect_to_device: Establish connection
    # - send_command: Send data to BLE characteristics
    # - get_services: Discover services and characteristics
    
    def __init__(self):
        """Initialize the BLE interface"""
        self.discovered_devices = {}  
        self.connected_clients = {}   
        self.is_scanning = False
        self.scan_stop_event = asyncio.Event()
        logger.info("BLE Interface initialized")

    async def connect_to_airpods(self):
        """Connect directly to AirPods using Windows device information"""
        try:
            # Get the AirPods name from WMI
            airpods_name = None
            airpods_devices = get_all_bluetooth_devices()
            for device_name in airpods_devices:
                if "AirPods" in device_name and not "Transport" in device_name and not "Hands-Free" in device_name:
                    airpods_name = device_name
                    break
            
            if not airpods_name:
                logger.error("Could not find AirPods in paired devices")
                return None
                
            logger.info(f"Found AirPods: {airpods_name}")
                
            # Create a dummy BLE device for the AirPods
            # Use a fixed address pattern that the fuzzer can recognize
            airpods_addr = "AIRPODS-DIRECT-01"
            
            ble_device = BLEDevice(
                address=airpods_addr,
                name=airpods_name,
                rssi=-60  # Simulate good signal
            )
            
            self.discovered_devices[airpods_addr] = ble_device
            return ble_device
            
        except Exception as e:
            logger.error(f"Error connecting to AirPods: {e}")
            return None
    
    async def start_scan(self, timeout=15.0):  # Increased timeout
        """Start BLE scan with special handling for AirPods"""
        logger.info(f"Starting BLE scan (timeout: {timeout}s)")
        
        # Get list of Windows paired devices
        paired_addresses = get_windows_paired_devices()
        
        # Also get all Bluetooth devices through WMI
        all_bluetooth_devices = get_all_bluetooth_devices()
        
        # Start services and setup
        self._check_and_start_bluetooth_services()
        
        # Create and configure scanner with longer timeout
        scanner = BleakScanner()
        devices = []
        
        # Log we're starting the scan
        logger.info("Starting BleakScanner discovery...")
        
        # Run the scan
        try:
            devices = await scanner.discover(timeout=timeout)
            logger.info(f"Raw scan found {len(devices)} devices")
            
            # Log all found devices for debugging
            for device in devices:
                logger.info(f"Raw scan device: {device.address} - {getattr(device, 'name', 'Unknown')}")
            
        except Exception as e:
            logger.error(f"Error during BLE scan: {e}")
            logger.exception("Scan error details:")
        
        # Special check for AirPods in all Bluetooth devices
        airpods_detected = False
        for device_name in all_bluetooth_devices:
            if "AirPods" in device_name:
                airpods_detected = True
                logger.info(f"Found AirPods in WMI: {device_name}")
        
        if airpods_detected:
            logger.info("AirPods detected in system but not in BLE scan - they may not be advertising")
            
        # Process results
        paired_devices = []
        for device in devices:
            device_addr = device.address.upper()
            if device_addr in paired_addresses:
                paired_devices.append(device)
                logger.info(f"Found paired device: {device.address} - {getattr(device, 'name', 'Unknown')}")
        
        logger.info(f"Scan completed. Found {len(paired_devices)} paired devices out of {len(devices)} total")

        if len(paired_devices) == 0:
            for device_name in all_bluetooth_devices:
                if "AirPods" in device_name:
                    logger.info("No devices found in BLE scan but AirPods detected - adding direct connection")
                    airpods_device = await self.connect_to_airpods()
                    if airpods_device:
                        paired_devices = [airpods_device]
                        break

        return paired_devices
    
    async def connect_to_device(self, address: str, max_retries: int = 3) -> bool:
        """
        Connect to the device at the specified address
        
        Args:
            address: Address of the device to connect to
            max_retries: Maximum number of retry attempts
            
        Returns:
            True if connection successful, False otherwise
        """
        # Check if this is our mock AirPods
        if address == AIRPODS_MOCK_ADDRESS:
            logger.info(f"Using mock connection for {address}")
            self.connected_clients[address] = "MOCK_CLIENT"
            return True
        retry_count = 0
        while retry_count < max_retries:
            try:
                if address in self.connected_clients:
                    if self.connected_clients[address].is_connected:
                        logger.info(f"Already connected to {address}")
                        return True
                    else:
                        del self.connected_clients[address]
                
                # Create new connection
                client = BleakClient(address)
                await client.connect()
                
                if client.is_connected:
                    self.connected_clients[address] = client
                    logger.info(f"Successfully connected to {address}")
                    return True
                    
            except BleakError as e:
                retry_count += 1
                logger.warning(f"Connection attempt {retry_count} failed: {e}")
                await asyncio.sleep(1)  
                
            except Exception as e:
                logger.error(f"Unexpected error connecting to {address}: {e}")
                logger.exception("Connection error details:")
                return False
                
        logger.error(f"Failed to connect to {address} after {max_retries} attempts")
        return False
    
    async def disconnect_from_device(self, address: str) -> bool:
        """
        Disconnect from the device at the specified address
        
        Args:
            address: Address of the device to disconnect from
            
        Returns:
            True if operation successful, False otherwise
        """
        if address not in self.connected_clients:
            logger.warning(f"Not connected to {address}")
            return True
        
        try:
            client = self.connected_clients[address]
            await client.disconnect()
            del self.connected_clients[address]
            logger.info(f"Disconnected from {address}")
            return True
            
        except Exception as e:
            logger.error(f"Error disconnecting from {address}: {e}")
            return False
    
    async def read_characteristic(self, device_address: str, service_uuid: str, characteristic_uuid: str) -> bytes:
        """
        Read a characteristic from the specified device
        
        Args:
            device_address: Device address
            service_uuid: Service UUID
            characteristic_uuid: Characteristic UUID
            
        Returns:
            Read data (bytes)
            
        Raises:
            ValueError: If not connected to the device
            BleakError: If the read operation fails
        """

        if device_address == AIRPODS_MOCK_ADDRESS:
            logger.info(f"Reading mock characteristic {characteristic_uuid} from {device_address}")
            return await mock_read_gatt_char(characteristic_uuid)
        if device_address not in self.connected_clients:
            connected = await self.connect_to_device(device_address)
            if not connected:
                raise ValueError(f"Could not connect to device {device_address}")
        
        client = self.connected_clients[device_address]
        
        try:
            value = await client.read_gatt_char(characteristic_uuid)
            logger.info(f"Read from {device_address} {service_uuid} {characteristic_uuid}: {value.hex()}")
            return value
            
        except Exception as e:
            logger.error(f"Error reading characteristic: {e}")
            raise
    
    async def write_characteristic(self, device_address: str, service_uuid: str, characteristic_uuid: str, data: bytes, response: bool = True) -> bool:
        """
        Write data to a characteristic of the specified device
        
        Args:
            device_address: Device address
            service_uuid: Service UUID
            characteristic_uuid: Characteristic UUID
            data: Data to write (bytes)
            response: Whether to wait for a response
            
        Returns:
            True if operation successful, False otherwise
            
        Raises:
            ValueError: If not connected to the device
            BleakError: If the write operation fails
        """
        if device_address == AIRPODS_MOCK_ADDRESS:
            logger.info(f"Writing mock characteristic {characteristic_uuid} on {device_address}: {data.hex()}")
            await mock_write_gatt_char(characteristic_uuid, data)
            return True
    
        if device_address not in self.connected_clients:
            connected = await self.connect_to_device(device_address)
            if not connected:
                raise ValueError(f"Could not connect to device {device_address}")
        
        client = self.connected_clients[device_address]
        
        try:
            await client.write_gatt_char(characteristic_uuid, data, response=response)
            logger.info(f"Written to {device_address} {service_uuid} {characteristic_uuid}: {data.hex()}")
            return True
            
        except Exception as e:
            logger.error(f"Error writing characteristic: {e}")
            raise
    
    async def send_command(self, device_address: str, service_uuid: str, characteristic_uuid: str, data: bytes) -> Dict[str, Any]:
        """
        Send a command to a BLE device.
        
        Args:
            device_address: Device address
            service_uuid: Target service UUID
            characteristic_uuid: Target characteristic UUID
            data: Data to send (bytes)
            
        Returns:
            Operation result dictionary
        """
        logger.info(f"Sending command to {device_address}, service: {service_uuid}, char: {characteristic_uuid}")
        
        if not device_address:
            return {"error": "Invalid device address", "success": False}
        
        # Handle mock AirPods
        if device_address == AIRPODS_MOCK_ADDRESS:
            response = {
                "success": True,
                "device_address": device_address,
                "service_uuid": service_uuid,
                "characteristic_uuid": characteristic_uuid
            }
            
            # If a write operation is to be performed
            if data:
                try:
                    logger.info(f"Writing mock data: {data.hex() if isinstance(data, bytes) else data}")
                    await mock_write_gatt_char(characteristic_uuid, data)
                    response["write_success"] = True
                    response["write_data"] = data.hex() if isinstance(data, bytes) else data
                except Exception as e:
                    logger.error(f"Error writing to mock characteristic: {e}")
                    response["write_success"] = False
                    response["write_error"] = str(e)
            
            # Always try a read operation
            try:
                read_value = await mock_read_gatt_char(characteristic_uuid)
                response["read_success"] = True
                response["read_value"] = read_value.hex() if isinstance(read_value, bytes) else read_value
                logger.info(f"Mock read response: {response['read_value']}")
            except Exception as e:
                logger.error(f"Error reading mock characteristic: {e}")
                response["read_success"] = False
                response["read_error"] = str(e)
            
            return response
            
        try:
            # First establish connection
            is_connected = await self.connect_to_device(device_address)
            
            if not is_connected:
                return {"error": "Failed to connect to device", "success": False}
                
            client = self.connected_clients[device_address]
            
            response = {
                "success": True,
                "device_address": device_address,
                "service_uuid": service_uuid,
                "characteristic_uuid": characteristic_uuid
            }
            
            # If a write operation is to be performed
            if data:
                try:
                    logger.info(f"Writing data: {data.hex() if isinstance(data, bytes) else data}")
                    await client.write_gatt_char(characteristic_uuid, data)
                    response["write_success"] = True
                    response["write_data"] = data.hex() if isinstance(data, bytes) else data
                except Exception as e:
                    logger.error(f"Error writing to characteristic: {e}")
                    response["write_success"] = False
                    response["write_error"] = str(e)
            
            # Always try to read operation
            try:
                read_value = await client.read_gatt_char(characteristic_uuid)
                # Store bytes data as hex string
                response["read_success"] = True
                response["read_value"] = read_value.hex() if isinstance(read_value, bytes) else read_value
                logger.info(f"Read response: {response['read_value']}")
            except Exception as e:
                logger.error(f"Error reading characteristic: {e}")
                response["read_success"] = False
                response["read_error"] = str(e)
            
            return response
                
        except Exception as e:
            logger.error(f"Error sending command: {e}")
            return {"error": str(e), "success": False}
        finally:
            # Try to terminate connection
            try:
                await self.disconnect_from_device(device_address)
            except Exception as e:
                logger.warning(f"Error disconnecting: {e}")
                # Disconnection failure is not critical, continue
    
    async def get_services(self, device_address: str) -> Dict[str, Any]:
        """
        Get services and characteristics of the specified device
        
        Args:
            device_address: Device address
            
        Returns:
            Information about services and characteristics
        """
        if device_address == AIRPODS_MOCK_ADDRESS:
            logger.info(f"Returning mock services for {device_address}")
            mock_services = get_mock_services()
            
            # Convert to the format expected by the app
            service_list = []
            for service in mock_services:
                service_data = {
                    "uuid": service.uuid,
                    "description": f"Mock AirPods Service: {service.uuid}",
                    "characteristics": []
                }
                
                for char in service.characteristics:
                    char_data = {
                        "uuid": char.uuid,
                        "description": f"Mock AirPods Characteristic: {char.uuid}",
                        "properties": char.properties
                    }
                    service_data["characteristics"].append(char_data)
                
                service_list.append(service_data)
            
            return service_list
        
        try:
            if device_address not in self.discovered_devices:
                logger.warning(f"Device {device_address} not in discovered devices")
                return {}
            
            # If not yet connected to the device, connect and auto-discover services
            if device_address not in self.connected_clients:
                connected = await self.connect_to_device(device_address)
                if not connected:
                    logger.warning(f"Could not connect to device {device_address} for service discovery")
                    return {}
            
            # Convert service information
            service_list = []
            services = self.discovered_devices[device_address].services
            
            for service_uuid, service_info in services.items():
                service_data = {
                    "uuid": service_uuid,
                    "description": service_info.get("description", ""),
                    "characteristics": []
                }
                
                if "characteristics" in service_info:
                    for char_uuid, char_info in service_info["characteristics"].items():
                        char_data = {
                            "uuid": char_uuid,
                            "description": char_info.get("description", ""),
                            "properties": char_info.get("properties", [])
                        }
                        service_data["characteristics"].append(char_data)
                
                service_list.append(service_data)
            
            return service_list
            
        except Exception as e:
            logger.error(f"Error getting services for device {device_address}: {e}")
            logger.exception("Service discovery error details:")
            return []
    
    def get_discovered_devices(self) -> List[Dict[str, Any]]:
        """Return the list of all discovered devices"""
        return [device.to_dict() for device in self.discovered_devices.values()]
    
    async def _scan_with_alternative_methods(self):
        """Use alternative scanning methods (especially for Windows)"""
        logger.info("Attempting alternative scan method")
        
        if platform.system() == "Windows":
            try:
                # Scan with PowerShell
                devices = await self._scan_with_powershell()
                
                # Add found devices
                for device in devices:
                    if device["address"] in self.discovered_devices:
                        continue
                    
                    ble_device = BLEDevice(
                        address=device["address"],
                        name=device["name"],
                        rssi=-100 if "rssi" not in device else device["rssi"]
                    )
                    self.discovered_devices[device["address"]] = ble_device
                
                logger.info(f"Alternative scan found {len(devices)} devices")
                
            except Exception as e:
                logger.error(f"Alternative scan failed: {e}")
    
    async def _scan_with_powershell(self) -> List[Dict[str, Any]]:
        """List Bluetooth devices using Windows PowerShell"""
        logger.info("Performing alternative Bluetooth device scan with PowerShell")
        devices = []
        
        try:
            # Run PowerShell command
            cmd = "Get-PnpDevice -Class Bluetooth -PresentOnly | Where-Object { $_.Status -eq 'OK' } | Select-Object FriendlyName"
            result = subprocess.run(
                ["powershell", "-Command", cmd], 
                capture_output=True, 
                encoding='cp1252',
                check=False
            )
            
            # Error check
            if result.returncode != 0:
                logger.error(f"PowerShell command error: {result.stderr.strip()}")
                return devices
            
            # Process results line by line
            for line in result.stdout.splitlines():
                if not line.strip():
                    continue
                    
                if "FriendlyName" not in line and "----" not in line:  
                    name = line.strip()
                    
                    # Create a unique address for devices found via PowerShell
                    address = f"PS-{abs(hash(name)) % 10000:04d}"
                    
                    devices.append({
                        "name": name or "Unknown Device",
                        "original_name": name,
                        "address": address,
                        "rssi": -90,  # Default RSSI value
                        "source": "PowerShell"
                    })
            
            logger.info(f"PowerShell scan found {len(devices)} devices")
            return devices
            
        except Exception as e:
            logger.error(f"PowerShell scan error: {e}")
            logger.exception("PowerShell scan error details:")
            return []
    
    def _check_and_start_bluetooth_services(self):
        """Make sure Bluetooth services are running on Windows"""
        # Ensures Windows BLE services are active before scanning
        if platform.system() != "Windows":
            return
            
        # Windows Bluetooth services to check
        bluetooth_services = ["BTAGService", "bthserv", "BthHFSrv"]
        
        try:
            for service in bluetooth_services:
                try:
                    # Check service status
                    result = subprocess.run(
                        ["powershell", "-Command", f"Get-Service -Name {service} -ErrorAction SilentlyContinue | Select-Object -Property Status"], 
                        capture_output=True, 
                        encoding='cp1252',  # Use cp1252 encoding instead of UTF-16-LE
                        check=False
                    )
                    
                    # If service not found or output is empty, service doesn't exist
                    if result.returncode != 0 or not result.stdout.strip():
                        logger.warning(f"Service {service} not found or not accessible")
                        continue
                    
                    # Analyze service status line by line - pay attention to command output format
                    status_output = result.stdout.strip()
                    service_running = False
                    
                    # Check output sections (command output may vary)
                    if "Running" in status_output:
                        service_running = True
                    
                    # Start service or log info based on status
                    if not service_running:
                        logger.info(f"Service {service} status: not running. Trying to start...")
                        # Try to start service
                        start_result = subprocess.run(
                            ["powershell", "-Command", f"Start-Service -Name {service} -ErrorAction SilentlyContinue"], 
                            capture_output=True, 
                            encoding='cp1252',  # Use cp1252 encoding
                            check=False
                        )
                        
                        if start_result.returncode != 0:
                            logger.warning(f"Could not start service {service}: {start_result.stderr.strip()}")
                        else:
                            logger.info(f"Service {service} started.")
                    else:
                        logger.info(f"{service} is already running.")
                except Exception as e:
                    logger.warning(f"Unexpected error processing service {service}: {str(e)}")
                    
        except Exception as e:
            logger.error(f"Error checking Windows Bluetooth services: {str(e)}")
            logger.exception("Service check error details:")