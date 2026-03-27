import os
import logging
import asyncio
import json
import configparser
from typing import Dict, List, Any, Optional
from flask import Flask, render_template, request, jsonify, send_from_directory
import time
import sys
import platform
from datetime import datetime

# Import modules
from src.ble.ble_interface import BLEInterface
from src.llm_engine.llm_core import LLMProcessor
from src.fuzzing.fuzzer_core import AdaptiveFuzzer, FuzzerResult
from src.visualization.dashboard import DashboardGenerator

# Flask routes handle:
# - Device scanning (/api/scan)
# - Service discovery (/services)
# - Test execution (/run_test)
# - Dashboard data (/dashboard/data)
# - LLM integration control (/enable_llm)

# Load configuration
config = configparser.ConfigParser()
config_file = os.path.join(os.path.dirname(__file__), 'config.ini')
if os.path.exists(config_file):
    config.read(config_file)
else:
    config.read(os.path.join(os.path.dirname(__file__), 'config.example.ini'))

# Logging settings
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("fuzzer.log")
    ]
)
logger = logging.getLogger(__name__)

# Flask application
app = Flask(__name__, 
            static_folder='static', 
            template_folder='templates')

# Application classes
ble_interface = BLEInterface()
llm_processor = None  # Dynamically enable LLM support
fuzzer = None
dashboard = DashboardGenerator()

# OpenAI API key - Securely load from environment or config
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY")
if not OPENAI_API_KEY and config.has_option('llm', 'api_key'):
    OPENAI_API_KEY = config.get('llm', 'api_key')
    # Don't use the placeholder value
    if OPENAI_API_KEY == "your_openai_api_key_here":
        OPENAI_API_KEY = None

# BLE protocol definitions
BLE_PROTOCOL_SPECS = {
    "services": {
        "1800": {
            "name": "Generic Access",
            "characteristics": {
                "2A00": {"name": "Device Name", "format": "string"},
                "2A01": {"name": "Appearance", "format": "uint16"},
                "2A04": {"name": "Peripheral Preferred Connection Parameters", "format": "uint8[]"}
            }
        },
        "1801": {
            "name": "Generic Attribute",
            "characteristics": {
                "2A05": {"name": "Service Changed", "format": "uint16[]"}
            }
        }
    },
    "pairing_methods": ["Just Works", "Passkey Entry", "Numeric Comparison", "Out-of-Band"],
    "security_modes": ["Mode 1 Level 1", "Mode 1 Level 2", "Mode 1 Level 3", "Mode 1 Level 4"],
    "att_opcodes": {
        "0x01": "Error Response",
        "0x02": "Exchange MTU Request",
        "0x03": "Exchange MTU Response",
        "0x04": "Find Information Request",
        "0x05": "Find Information Response"
    }
}

# Enable LLM integration
def enable_llm():
    global llm_processor, fuzzer
    
    if not OPENAI_API_KEY:
        logger.warning("No valid OpenAI API key provided. LLM integration disabled.")
        return False
    
    try:
        # Debug print
        logger.info("Attempting to initialize LLMProcessor with API key.")
        logger.info(f"API key: {'Valid key provided' if OPENAI_API_KEY else 'No key'}")
        
        # Make sure we're ONLY passing the API key and nothing else
        llm_processor = LLMProcessor(api_key=OPENAI_API_KEY)
        logger.info("LLM integration enabled")
        
        # Update fuzzer
        if fuzzer:
            fuzzer.llm_processor = llm_processor
        
        return True
    except Exception as e:
        logger.error(f"Failed to initialize LLM: {e}")
        # Print more details about the exception
        import traceback
        logger.error(f"Exception details: {traceback.format_exc()}")
        return False

# Initialize fuzzer
def initialize_fuzzer():
    global fuzzer
    
    try:
        fuzzer = AdaptiveFuzzer(
            ble_interface=ble_interface,
            llm_processor=llm_processor,
            protocol_specs=BLE_PROTOCOL_SPECS,
            callback=on_test_result
        )
        logger.info("Fuzzer initialized")
        return True
    except Exception as e:
        logger.error(f"Failed to initialize fuzzer: {e}")
        return False

# Callback to be called on each test result
def on_test_result(result: FuzzerResult):
    """Test result callback"""
    dashboard.add_result(result.to_dict())

# Flask routes
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/dashboard')
def show_dashboard():
    return render_template('dashboard.html')

@app.route('/api/scan', methods=['GET'])
def scan():
    try:
        timeout = request.args.get('timeout', default=10, type=int)
        logger.info(f"Starting BLE scan with timeout: {timeout}s")
        
        # Run the scan
        devices = asyncio.run(ble_interface.start_scan(timeout=timeout))
        
        # Convert BLEDevice objects to dictionaries
        device_list = []
        for device in devices:
            # Convert BLEDevice to a serializable dictionary
            device_dict = {
                'address': device.address,
                'name': getattr(device, 'name', 'Unknown'),
                'rssi': getattr(device, 'rssi', 0)
            }
            device_list.append(device_dict)
        
        # Check if any devices were found
        if device_list:
            logger.info(f"Scan completed: {len(device_list)} devices found")
        else:
            logger.info("Scan completed: No devices found")
            
        return jsonify({
            'success': True,
            'devices': device_list
        })
        
    except Exception as e:
        logger.error(f"Scan error: {e}")
        logger.exception("Scan error details:")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/phone_scan', methods=['GET'])
def phone_scan():
    try:
        # Forward specialized phone scanning functionality to other scanning function
        # In a real application, phone-specific filtering would be here
        timeout = float(request.args.get('timeout', 15.0))
        logger.info(f"Phone scan started with timeout {timeout}s")
        
        devices = asyncio.run(ble_interface.start_scan(timeout=timeout))
        
        # Filtering: Include only phones (could be enhanced in the future)
        phones = []
        for device in devices:
            # More complex filtering could be added in the future
            phones.append(device)
            
        # Log successful result
        logger.info(f"Phone scan completed: {len(phones)} devices found")
        return jsonify({
            "success": True,
            "devices": phones,
            "message": f"{len(phones)} phones found",
            "status": "success"
        })
    except ValueError as e:
        logger.error(f"Invalid parameter: {str(e)}")
        return jsonify({
            "success": False,
            "error": "Invalid timeout value"
        }), 400
    except Exception as e:
        logger.error(f"Phone scan error: {str(e)}")
        logger.exception("Phone scan error details:")
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@app.route('/services', methods=['GET'])
def get_services():
    try:
        device_address = request.args.get('address')
        if not device_address:
            return jsonify({
                "success": False,
                "error": "Device address required"
            }), 400
            
        logger.info(f"Getting services for device {device_address}")
        services = asyncio.run(ble_interface.get_services(device_address))
        
        if not services:
            logger.info(f"No services found for device {device_address}")
            return jsonify({
                "success": True,
                "services": [],
                "message": "No services found",
                "status": "warning"
            })
            
        logger.info(f"Found {len(services)} services for device {device_address}")
        return jsonify({
            "success": True,
            "services": services,
            "message": f"{len(services)} services found",
            "status": "success"
        })
    except ConnectionError as e:
        logger.error(f"Connection error: {str(e)}")
        return jsonify({
            "success": False,
            "error": "Could not connect to device"
        }), 503
    except Exception as e:
        logger.error(f"Service query error: {str(e)}")
        logger.exception("Service query error details:")
        return jsonify({
            "success": False,
            "error": "An error occurred while retrieving services",
            "details": str(e)
        }), 500

@app.route('/generate_test_cases', methods=['GET'])
def generate_test_cases():
    try:
        if not fuzzer:
            initialize_fuzzer()
            
        if not fuzzer:
            return jsonify({"error": "Fuzzer could not be initialized"}), 500
            
        test_cases = asyncio.run(fuzzer.generate_test_suite())
        return jsonify(test_cases)
    except Exception as e:
        logger.error(f"Test case generation error: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route('/run_test', methods=['POST'])
def run_test():
    """
    Handles test execution requests from the web interface.
    Parses parameters, runs the test, and returns results.
    """
    try:
        data = request.json
        if not data:
            return jsonify({
                "success": False,
                "error": "JSON data required"
            }), 400
            
        # Check for various parameter names
        device_address = data.get("device_address") or data.get("address")
        test_type = data.get("test_type")
        test_duration = data.get("duration", 60)
        test_intensity = data.get("intensity", "medium")
        use_llm = data.get("use_llm", False)
        
        logger.info(f"Received test request: device={device_address}, type={test_type}, duration={test_duration}s, intensity={test_intensity}")
        
        if not device_address:
            logger.error("Missing device address in request")
            return jsonify({
                "success": False,
                "error": "Device address required"
            }), 400
            
        # Create test case (for sample test)
        test_case = {
            "id": f"{test_type}-{int(time.time())}",
            "name": f"{test_type} test",
            "description": f"Automated {test_type} test with {test_intensity} intensity for {test_duration}s",
            "target": test_type,
            "service_uuid": "1800",  # Generic Access
            "characteristic_uuid": "2A00",  # Device Name
            "payload": "0x00",  # Simple read command
            "duration": test_duration,
            "intensity": test_intensity
        }
        
        # Check fuzzer initialization
        if not fuzzer:
            logger.info("Initializing fuzzer")
            success = initialize_fuzzer()
            if not success:
                logger.error("Failed to initialize fuzzer")
                return jsonify({
                    "success": False,
                    "error": "Fuzzer could not be initialized"
                }), 500
        
        # Enable LLM integration if requested but not active
        if use_llm and not llm_processor:
            logger.info("Enabling LLM for test")
            api_key = OPENAI_API_KEY
            if api_key and api_key != "your_openai_api_key_here":
                enable_llm()
                
                if fuzzer and llm_processor:
                    fuzzer.llm_processor = llm_processor
            else:
                logger.warning("LLM requested but no valid API key found")
                
        # Run test
        logger.info(f"Running test on device {device_address}")
        result = asyncio.run(fuzzer.run_single_test(test_case, device_address))
        
        # Process result
        if result.success:
            logger.info("Test completed successfully")
            dashboard.add_result(result.to_dict())
            
            # Edit result for JSON serialization
            result_dict = {}
            
            try:
                # If Result.to_dict() method is not JSON compatible, convert manually
                result_dict = result.to_dict()
            except Exception as e:
                logger.warning(f"Error converting test result to dict: {e}")
                # Manual conversion
                result_dict = {
                    "test_id": result.test_id,
                    "target": result.target,
                    "success": result.success,
                    "execution_time": result.execution_time,
                    "anomaly_detected": result.anomaly_detected,
                }
                
                # Response may need special processing
                if hasattr(result, 'response') and result.response:
                    processed_response = {}
                    for key, value in result.response.items():
                        if isinstance(value, bytes):
                            processed_response[key] = value.hex()
                        elif isinstance(value, dict):
                            processed_inner = {}
                            for inner_key, inner_value in value.items():
                                if isinstance(inner_value, bytes):
                                    processed_inner[inner_key] = inner_value.hex()
                                else:
                                    processed_inner[inner_key] = inner_value
                            processed_response[key] = processed_inner
                        else:
                            processed_response[key] = value
                    result_dict["response"] = processed_response
            
            return jsonify({
                "success": True,
                "result": result_dict,
                "message": "Test completed successfully",
                "status": "success"
            })
        else:
            logger.error(f"Test failed: {result.response.get('error', 'Unknown error')}")
            return jsonify({
                "success": False,
                "result": result.to_dict(),
                "message": "Test failed",
                "status": "error",
                "error": result.response.get("error", "Unknown error")
            })
            
    except ValueError as e:
        logger.error(f"Invalid parameter: {str(e)}")
        return jsonify({
            "success": False,
            "error": "Invalid test parameters",
            "details": str(e)
        }), 400
    except Exception as e:
        logger.error(f"Test run error: {str(e)}")
        logger.exception("Test run error details:")
        return jsonify({
            "success": False,
            "error": f"An error occurred while running the test: {str(e)}",
            "details": str(e)
        }), 500

@app.route('/run_test_suite', methods=['POST'])
def run_test_suite():
    try:
        data = request.json
        device_address = data.get("address")
        test_cases = data.get("test_cases")
        
        if not device_address:
            return jsonify({"error": "Device address required"}), 400
        if not test_cases or not isinstance(test_cases, list):
            return jsonify({"error": "Valid test cases array required"}), 400
            
        if not fuzzer:
            initialize_fuzzer()
            
        # Start async process
        asyncio.create_task(run_test_suite_background(device_address, test_cases))
        
        return jsonify({
            "success": True,
            "message": "Test suite started in background",
            "test_count": len(test_cases)
        })
    except Exception as e:
        logger.error(f"Test suite execution error: {str(e)}")
        return jsonify({"error": str(e)}), 500

async def run_test_suite_background(device_address, test_cases):
    """Runs the test suite in the background"""
    try:
        logger.info(f"Starting background test suite execution: {len(test_cases)} tests")
        results = await fuzzer.run_test_suite(test_cases, device_address)
        logger.info(f"Background test suite completed: {len(results)} tests executed")
    except Exception as e:
        logger.error(f"Background test suite error: {e}")

@app.route('/dashboard/data', methods=['GET'])
def get_dashboard_data():
    """Returns dashboard data"""
    return jsonify(dashboard.get_dashboard_data())

@app.route('/dashboard/export', methods=['GET'])
def export_dashboard():
    """Exports dashboard data as JSON"""
    try:
        filename = f"fuzzer_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        filepath = os.path.join("exports", filename)
        
        # Create exports directory
        os.makedirs("exports", exist_ok=True)
        
        success = dashboard.export_json_data(filepath)
        if success:
            return send_from_directory("exports", filename, as_attachment=True)
        else:
            return jsonify({"error": "Failed to export dashboard data"}), 500
    except Exception as e:
        logger.error(f"Dashboard export error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/send_test', methods=['POST'])
def send_test():
    try:
        data = request.json
        address = data.get("address")
        service_uuid = data.get("service_uuid", "1800")  # Default Generic Access
        characteristic_uuid = data.get("characteristic_uuid", "2A00")  # Default Device Name
        test_data = data.get("test_data")
        
        if not address:
            return jsonify({"result": "Device address not specified!"}), 400
        if not test_data:
            return jsonify({"result": "Test data not specified!"}), 400
        
        # Prepare test data
        if isinstance(test_data, str):
            if test_data.startswith("0x"):
                # Convert hexadecimal format to byte array
                payload = bytes.fromhex(test_data[2:])
            else:
                # Send as plain text
                payload = test_data.encode()
        elif isinstance(test_data, list):
            # Convert byte list to byte array
            payload = bytes(test_data)
        else:
            payload = str(test_data).encode()
            
        # Send command
        result = asyncio.run(ble_interface.send_command(address, service_uuid, characteristic_uuid, payload))
        
        # Clean up result for JSON
        processed_result = {}
        for key, value in result.items():
            if isinstance(value, bytes):
                processed_result[key] = value.hex()
            elif isinstance(value, dict):
                processed_inner = {}
                for inner_key, inner_value in value.items():
                    if isinstance(inner_value, bytes):
                        processed_inner[inner_key] = inner_value.hex()
                    else:
                        processed_inner[inner_key] = inner_value
                processed_result[key] = processed_inner
            else:
                processed_result[key] = value
                
        return jsonify({"result": processed_result})
    except Exception as e:
        logger.error(f"Test sending error: {str(e)}")
        return jsonify({"result": f"Error: {str(e)}"}), 500

@app.route('/enable_llm', methods=['POST'])
def api_enable_llm():
    """Enables LLM integration"""
    try:
        global OPENAI_API_KEY
        data = request.json or {}
        api_key = data.get("api_key", OPENAI_API_KEY)
        
        OPENAI_API_KEY = api_key
        
        success = enable_llm()
        return jsonify({"success": success})
    except Exception as e:
        logger.error(f"Error enabling LLM: {e}")
        return jsonify({"success": False, "error": str(e)}), 500

@app.route('/device/<address>/services', methods=['GET'])
async def device_services(address):
    try:
        services = await ble_interface.get_services(address)
        return jsonify({"services": services})
    except Exception as e:
        logger.error(f"Device services error: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route('/generate_tests', methods=['POST'])
def generate_tests():
    try:
        data = request.json
        device_address = data.get("device_address")
        test_type = data.get("test_type")
        use_llm = data.get("use_llm", False)
        
        if not device_address:
            return jsonify({"success": False, "message": "Device address required"}), 400
        if not test_type:
            return jsonify({"success": False, "message": "Test type required"}), 400
            
        if not fuzzer:
            initialize_fuzzer()
            
        if not fuzzer:
            return jsonify({"error": "Fuzzer could not be initialized"}), 500
        
        # Enable LLM integration if requested but not active
        if use_llm and not llm_processor:
            api_key = OPENAI_API_KEY
            if api_key and api_key != "your_openai_api_key_here":
                enable_llm()
        
        # Generate test scenarios
        test_cases = asyncio.run(fuzzer.generate_test_suite())
        
        # Prepare test scenarios for preview
        test_preview = []
        for test in test_cases[:3]:  # Show only first 3 tests as preview
            test_preview.append(f"{test.get('id', 'unknown')} - {test.get('description', 'No description')}")
        
        return jsonify({
            "success": True,
            "test_count": len(test_cases),
            "test_preview": test_preview
        })
    except Exception as e:
        logger.error(f"Test generation error: {str(e)}")
        return jsonify({"success": False, "error": str(e)}), 500

if __name__ == '__main__':
    try:
        # Try to automatically enable LLM integration
        enable_llm()
        
        # Initialize fuzzer
        initialize_fuzzer()
        
        # Start application
        logger.info("Starting LLM-BLEFuzz application...")
        app.run(debug=True, host='0.0.0.0')
    except Exception as e:
        logger.error(f"Application could not be started: {str(e)}")
        sys.exit(1)