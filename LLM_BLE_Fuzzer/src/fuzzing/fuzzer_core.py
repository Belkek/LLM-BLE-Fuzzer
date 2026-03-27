import logging
import asyncio
import json
from typing import Dict, List, Any, Optional, Callable, Union, Tuple
import time
import random

# boofuzz integration for advanced fuzzing (currently commented out)
# from boofuzz import *

from src.llm_engine.llm_core import LLMProcessor
from src.ble.ble_interface import BLEInterface
from src.ble.mock_airpods import AIRPODS_MOCK_ADDRESS  # Import the mock AirPods address constant

logger = logging.getLogger(__name__)

class FuzzerResult:
    """Data class to standardize test results"""
    
    def __init__(self, 
                 test_id: str,
                 target: str,
                 success: bool,
                 response: Dict[str, Any],
                 execution_time: float,
                 anomaly_detected: bool = False,
                 vulnerability: Optional[Dict[str, Any]] = None):
        self.test_id = test_id
        self.target = target
        self.success = success
        self.response = response
        self.execution_time = execution_time
        self.anomaly_detected = anomaly_detected
        self.vulnerability = vulnerability or {}
        self.timestamp = time.time()
        
        # Added fields for enhanced metrics
        self.protocol_state = "unknown"  # Tracks which BLE protocol state is being tested
        self.edge_case_type = "unknown"  # Type of edge case (boundary value, invalid input, etc.)
        self.vulnerability_category = "unknown"  # Main vulnerability category being tested
        self.false_positive_risk = 0  # Risk of false positive (0-100)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert result object to dictionary"""
        return {
            "test_id": self.test_id,
            "target": self.target,
            "success": self.success,
            "response": self.response,
            "execution_time": self.execution_time,
            "anomaly_detected": self.anomaly_detected, 
            "vulnerability": self.vulnerability,
            "timestamp": self.timestamp,
            "protocol_state": self.protocol_state,
            "edge_case_type": self.edge_case_type,
            "vulnerability_category": self.vulnerability_category,
            "false_positive_risk": self.false_positive_risk
        }
    
    @staticmethod
    def from_dict(data: Dict[str, Any]) -> 'FuzzerResult':
        """Create FuzzerResult object from dictionary"""
        result = FuzzerResult(
            test_id=data.get("test_id", "unknown"),
            target=data.get("target", "unknown"),
            success=data.get("success", False),
            response=data.get("response", {}),
            execution_time=data.get("execution_time", 0.0),
            anomaly_detected=data.get("anomaly_detected", False),
            vulnerability=data.get("vulnerability", {})
        )
        # Add the additional fields
        result.protocol_state = data.get("protocol_state", "unknown")
        result.edge_case_type = data.get("edge_case_type", "unknown")
        result.vulnerability_category = data.get("vulnerability_category", "unknown")
        result.false_positive_risk = data.get("false_positive_risk", 0)
        return result

class AdaptiveFuzzer:
    """
    AI-supported adaptive BLE fuzzer.
    Uses insights from LLM to conduct tests on BLE devices.
    """
    # Core fuzzing functions include:
    # - run_airpods_test_suite: Specialized AirPods testing
    # - generate_adaptive_payload: Creates intelligent test data based on device type
    # - run_test_suite: Executes a series of test cases
    # - run_single_test: Executes individual test cases
    
    def __init__(self, 
                 ble_interface: BLEInterface,
                 llm_processor: Optional[LLMProcessor] = None,
                 protocol_specs: Optional[Dict[str, Any]] = None,
                 callback: Optional[Callable[[FuzzerResult], None]] = None,
                 test_delay: float = 0.5):
        """
        Initialize AdaptiveFuzzer instance.
        
        Args:
            ble_interface: Interface for communicating with BLE devices
            llm_processor: LLM processor for generating test scenarios and analyzing results
            protocol_specs: BLE protocol specifications (to be passed to LLM)
            callback: Function to be called with each test result
            test_delay: Wait time between consecutive tests (seconds)
        """
        self.ble_interface = ble_interface
        self.llm_processor = llm_processor
        self.protocol_specs = protocol_specs or {}
        self.callback = callback
        self.test_delay = test_delay
        self.results = []  # Store test results
        self.current_test_suite = []  # Current list of test scenarios
        self.is_running = False
        self.stop_requested = False
        
        # Learning data for adaptive test strategy
        self.learning_context = {
            "anomalies": [],
            "successful_tests": [],
            "failed_tests": []
        }
        
        logger.info("AdaptiveFuzzer initialized")
    
    async def run_airpods_test_suite(self, test_duration=10, intensity="medium") -> List[FuzzerResult]:
        """
        Run an AirPods-specific test suite focusing on Apple-specific services and characteristics.
        
        Args:
            test_duration: Duration of test suite in seconds
            intensity: Test intensity (low, medium, high)
            
        Returns:
            List of test results
        """
        logger.info(f"Starting AirPods test suite (duration: {test_duration}s, intensity: {intensity})")
        
        # Get services from mock AirPods
        services = await self._get_airpods_services()
        
        if not services:
            logger.warning("No services found for AirPods, using default test cases")
            return await self.run_test_suite(self._get_airpods_test_cases(), AIRPODS_MOCK_ADDRESS)
        
        # If we have an LLM processor, use it to analyze AirPods services
        test_plan = []
        if self.llm_processor:
            try:
                # Get LLM recommendations for testing AirPods
                airpods_analysis = await self.llm_processor.analyze_airpods_services(services)
                
                # Extract priority targets from analysis
                priority_targets = airpods_analysis.get("priority_targets", [])
                
                if priority_targets:
                    for target in priority_targets:
                        service_uuid = target.get("service")
                        char_uuid = target.get("characteristic")
                        reason = target.get("reason", "Unknown")
                        
                        if service_uuid and char_uuid:
                            test_case = {
                                "id": f"airpods-{service_uuid}-{char_uuid}-{int(time.time())}",
                                "target": f"AirPods {reason}",
                                "description": f"LLM-recommended test for {reason}",
                                "service_uuid": service_uuid,
                                "characteristic_uuid": char_uuid
                                # Payload will be generated during test execution
                            }
                            test_plan.append(test_case)
                
                logger.info(f"LLM generated {len(test_plan)} test cases for AirPods")
                
            except Exception as e:
                logger.error(f"Error getting LLM recommendations for AirPods: {e}")
        
        # If no test plan was created or LLM failed, use default test cases
        if not test_plan:
            test_plan = self._get_airpods_test_cases()
            logger.info(f"Using {len(test_plan)} default test cases for AirPods")
        
        # Set up adaptive test runner
        start_time = time.time()
        results = []
        self.is_running = True
        
        # Run tests until time expires
        test_index = 0
        while time.time() - start_time < test_duration and not self.stop_requested:
            # Get next test case (loop through test plan)
            test_case = test_plan[test_index % len(test_plan)]
            test_index += 1
            
            # For AirPods testing, generate payload for each test run
            try:
                if self.llm_processor:
                    # Generate adaptive payload
                    payload = await self.generate_adaptive_payload(
                        AIRPODS_MOCK_ADDRESS,
                        test_case.get("service_uuid"),
                        test_case.get("characteristic_uuid"),
                        intensity
                    )
                    test_case["payload"] = payload
                else:
                    # Generate simple payload based on intensity
                    test_case["payload"] = self._generate_simple_payload(intensity)
            except Exception as e:
                logger.error(f"Error generating payload: {e}")
                test_case["payload"] = b'\x00'  # Default safe payload
            
            # Run the test
            logger.info(f"Running AirPods test {test_index}: {test_case.get('id')}")
            result = await self.run_single_test(test_case, AIRPODS_MOCK_ADDRESS)
            
            # Store and process result
            results.append(result)
            self.results.append(result)
            
            # Call callback if needed
            if self.callback:
                try:
                    self.callback(result)
                except Exception as e:
                    logger.error(f"Error in callback: {e}")
            
            # Wait between tests
            await asyncio.sleep(self.test_delay)
        
        self.is_running = False
        logger.info(f"AirPods test suite completed. Ran {len(results)} tests")
        
        return results
    
    async def generate_adaptive_payload(self, device_address, service_uuid, char_uuid, intensity="medium") -> bytes:
        """Generate an adaptive payload based on device type, service, and characteristic"""
        if not self.llm_processor:
            return self._generate_simple_payload(intensity)
        
        try:
            # Get device info
            device_info = {"address": device_address, "name": "AirPods Pro"}
            
            # Ask LLM to generate a payload specific to this target
            payload = await self.llm_processor.generate_adaptive_payload(
                device_info,
                service_uuid,
                char_uuid,
                intensity
            )
            
            return payload
            
        except Exception as e:
            logger.error(f"Error generating adaptive payload: {e}")
            return self._generate_simple_payload(intensity)
    
    async def _get_airpods_services(self) -> List[Dict[str, Any]]:
        """Get services from AirPods"""
        try:
            services = await self.ble_interface.get_services(AIRPODS_MOCK_ADDRESS)
            logger.info(f"Found {len(services)} services for AirPods")
            return services
        except Exception as e:
            logger.error(f"Error getting AirPods services: {e}")
            return []
    
    async def generate_test_suite(self) -> List[Dict[str, Any]]:
        """Generate test scenarios using LLM"""
        if not self.llm_processor:
            logger.warning("No LLM processor available, using predefined test cases")
            return self._get_predefined_test_cases()
        
        logger.info("Generating test cases using LLM")
        
        # Generate test scenarios by passing context info to LLM
        test_cases = await self.llm_processor.generate_test_cases(
            self.protocol_specs,
            context=self.learning_context
        )
        
        if not test_cases:
            logger.warning("Failed to generate test cases, falling back to predefined tests")
            return self._get_predefined_test_cases()
        
        logger.info(f"Generated {len(test_cases)} test cases")
        return test_cases
    
    async def run_test_suite(self, test_cases: List[Dict[str, Any]], device_address: str) -> List[FuzzerResult]:
        """Run the specified test scenarios"""
        results = []
        self.is_running = True
        total_tests = len(test_cases)
        
        logger.info(f"Starting test suite with {total_tests} test cases")
        
        for i, test_case in enumerate(test_cases):
            if self.stop_requested:
                logger.info("Test suite stopped by user request")
                break
                
            try:
                logger.info(f"Running test case {i+1}/{total_tests}: {test_case.get('id', f'unknown-{i}')}")
                
                # Run test scenario
                result = await self.run_single_test(test_case, device_address)
                results.append(result)
                self.results.append(result)
                
                # Call callback (if needed)
                if self.callback:
                    try:
                        self.callback(result)
                    except Exception as callback_error:
                        logger.error(f"Error in callback: {callback_error}")
                
                # Stop test suite in case of critical error
                if not result.success and result.response.get("critical_error"):
                    logger.error("Critical error detected, stopping test suite")
                    break
                    
                # Wait time between tests
                await asyncio.sleep(self.test_delay)
                
            except Exception as e:
                logger.error(f"Error running test case {test_case.get('id', f'unknown-{i}')}: {e}")
                logger.exception("Test case error details:")
                
                # Create result even in case of error
                error_result = FuzzerResult(
                    test_id=test_case.get("id", f"unknown-{i}"),
                    target=test_case.get("target", "unknown"),
                    success=False,
                    response={"error": str(e), "critical_error": True},
                    execution_time=0.0
                )
                results.append(error_result)
                self.results.append(error_result)
                
                # Call callback (if needed)
                if self.callback:
                    try:
                        self.callback(error_result)
                    except Exception as callback_error:
                        logger.error(f"Error in callback: {callback_error}")
        
        self.is_running = False
        
        # Test suite summary
        successful_tests = len([r for r in results if r.success])
        failed_tests = len([r for r in results if not r.success])
        logger.info(f"Test suite completed. Total: {len(results)}, Success: {successful_tests}, Failed: {failed_tests}")
        
        return results
    
    async def run_adaptive_test(self, device_address, service_uuid, char_uuid, intensity="medium") -> FuzzerResult:
        """
        Run a single adaptive test using LLM for payload generation and analysis.
        This creates a more intelligent test than a normal fuzz test.
        """
        test_id = f"adaptiveTest-{int(time.time())}"
        logger.info(f"Running test {test_id} on {device_address}")
        
        # Generate payload with LLM assistance
        payload = await self.generate_adaptive_payload(device_address, service_uuid, char_uuid, intensity)
        
        # Create test case
        test_case = {
            "id": test_id,
            "target": f"Adaptive Test {service_uuid}:{char_uuid}",
            "description": f"LLM-guided adaptive test for {service_uuid}:{char_uuid}",
            "service_uuid": service_uuid,
            "characteristic_uuid": char_uuid,
            "payload": payload
        }
        
        # Run the test
        logger.info(f"Sending data to {device_address}, service: {service_uuid}, char: {char_uuid}")
        result = await self.run_single_test(test_case, device_address)
        
        # Analyze with LLM if available
        if self.llm_processor and result.success:
            try:
                # Analyze device response
                analysis = await self.llm_processor.analyze_device_response(
                    test_case,
                    result.response,
                    context={"device_type": "AirPods Pro" if device_address == AIRPODS_MOCK_ADDRESS else "Unknown Device"}
                )
                
                # Update result with analysis
                if analysis:
                    result.anomaly_detected = analysis.get("result") in ["vulnerability", "anomaly"]
                    result.vulnerability = {
                        "type": analysis.get("result", "unknown"),
                        "confidence": analysis.get("confidence", 0),
                        "details": analysis.get("details", ""),
                        "potential_vulnerabilities": analysis.get("potential_vulnerabilities", []),
                        "severity": analysis.get("severity", "low"),
                        "follow_up_tests": analysis.get("follow_up_tests", [])
                    }
                    
                    # Log analysis result
                    if result.anomaly_detected:
                        logger.warning(f"LLM analysis detected an anomaly: {analysis.get('details')}")
                    else:
                        logger.info(f"LLM analysis result: {analysis.get('result')}")
            except Exception as e:
                logger.error(f"Error analyzing response with LLM: {e}")
        
        return result
    
    async def run_single_test(self, test_case: Dict[str, Any], device_address: str) -> FuzzerResult:
        """Run a single test scenario with enhanced metrics tracking"""
        start_time = time.time()
        
        # Set default values
        target = test_case.get("target", "unknown")
        test_id = test_case.get("id", f"test-{random.randint(1000, 9999)}")
        vulnerability_category = test_case.get("vulnerability_category", "unknown")
        protocol_state = test_case.get("protocol_state", "unknown")
        edge_case_type = test_case.get("edge_case_type", "unknown")
        
        logger.info(f"Running test {test_id} on {device_address} - Category: {vulnerability_category}, State: {protocol_state}")
        
        try:
            # Test case validation
            if not isinstance(test_case, dict):
                raise ValueError(f"Invalid test case format. Expected dict, got {type(test_case)}")
            
            # Prepare test data
            payload = test_case.get("payload", "")
            logger.debug(f"Original payload: {payload}")
            
            if isinstance(payload, str):
                if payload.startswith("0x"):
                    try:
                        # Convert hexadecimal format to bytes
                        # Remove 0x prefix and convert hex to bytes
                        hex_str = payload[2:]  # Remove 0x prefix
                        # Add leading 0 if hex string has odd number of characters
                        if len(hex_str) % 2 != 0:
                            hex_str = "0" + hex_str
                        payload = bytes.fromhex(hex_str)
                    except ValueError as e:
                        logger.error(f"Invalid hex string in payload: {e}")
                        payload = b'\x00'  # Default safe value
                else:
                    # Convert plain text string to bytes
                    payload = payload.encode('utf-8')
            elif isinstance(payload, list):
                # Convert byte list to byte array
                try:
                    # Validate all elements are between 0-255
                    validated_bytes = [max(0, min(255, int(b))) for b in payload]
                    payload = bytes(validated_bytes)
                except (TypeError, ValueError) as e:
                    logger.error(f"Invalid byte list in payload: {e}")
                    payload = b'\x00'  # Default safe value
            elif payload is None or payload == "":
                # Empty payload
                payload = b''
            elif isinstance(payload, bytes):
                # Already in bytes format
                pass
            else:
                # Safe conversion for other payload types
                try:
                    payload = str(payload).encode('utf-8')
                except Exception as e:
                    logger.error(f"Could not convert payload to bytes: {e}")
                    payload = b'\x00'
            
            logger.debug(f"Processed payload: {payload.hex() if isinstance(payload, bytes) else payload}")
            
            # Determine target service and characteristic
            service_uuid = test_case.get("service_uuid")
            characteristic_uuid = test_case.get("characteristic_uuid")
            
            if not service_uuid:
                logger.warning(f"Test case {test_id} missing service_uuid, using default")
                service_uuid = "1800"  # Generic Access Service
                
            if not characteristic_uuid:
                logger.warning(f"Test case {test_id} missing characteristic_uuid, using default")
                characteristic_uuid = "2A00"  # Device Name Characteristic
            
            # Send BLE command and get response
            logger.info(f"Sending data to {device_address}, service: {service_uuid}, char: {characteristic_uuid}")
            response = await self.ble_interface.send_command(
                device_address, 
                service_uuid, 
                characteristic_uuid, 
                payload
            )
            
            execution_time = time.time() - start_time
            
            # Analyze response (if LLM available)
            vulnerability = None
            anomaly_detected = False
            false_positive_risk = 0
            
            if self.llm_processor:
                try:
                    # For AirPods, add device context
                    context = self.learning_context.copy()
                    if device_address == AIRPODS_MOCK_ADDRESS:
                        context["device_type"] = "AirPods Pro"
                    
                    # Add protocol state and edge case info to context
                    context["protocol_state"] = protocol_state
                    context["edge_case_type"] = edge_case_type
                    context["vulnerability_category"] = vulnerability_category
                    
                    analysis = await self.llm_processor.analyze_device_response(
                        test_case,
                        response,
                        context=context
                    )
                    
                    if analysis.get("result") in ["vulnerability", "anomaly"]:
                        anomaly_detected = True
                        false_positive_risk = analysis.get("false_positive_risk", 50)
                        
                        vulnerability = {
                            "type": analysis.get("result", "unknown"),
                            "vulnerability_type": analysis.get("vulnerability_type", "unknown"),
                            "confidence": analysis.get("confidence", 0),
                            "false_positive_risk": false_positive_risk,
                            "evidence": analysis.get("evidence", ""),
                            "details": analysis.get("details", ""),
                            "potential_vulnerabilities": analysis.get("potential_vulnerabilities", []),
                            "severity": analysis.get("severity", "low"),
                            "follow_up_tests": analysis.get("follow_up_tests", []),
                            "relevant_ble_specs": analysis.get("relevant_ble_specs", [])
                        }
                        
                        # Log richer vulnerability details
                        if vulnerability["severity"] in ["high", "critical"]:
                            logger.warning(f"Potential {vulnerability['severity']} vulnerability detected: {vulnerability['vulnerability_type']}")
                            logger.warning(f"Evidence: {vulnerability['evidence']}")
                            logger.warning(f"False positive risk: {false_positive_risk}%")
                        else:
                            logger.info(f"Potential {vulnerability['severity']} vulnerability detected: {vulnerability['vulnerability_type']}")
                            logger.info(f"False positive risk: {false_positive_risk}%")
                except Exception as e:
                    logger.error(f"Error analyzing response: {e}")
                    response["analysis_error"] = str(e)
            
            # Create test result with enhanced metadata
            result = FuzzerResult(
                test_id=test_id,
                target=target,
                success=True,
                response=response,
                execution_time=execution_time,
                anomaly_detected=anomaly_detected,
                vulnerability=vulnerability
            )
            
            # Add additional metadata 
            result.protocol_state = protocol_state
            result.edge_case_type = edge_case_type
            result.vulnerability_category = vulnerability_category
            result.false_positive_risk = false_positive_risk
            
            # Add result to learning context
            self._update_learning_context(result)
            
            return result
    
        except ValueError as e:
            # Validation error
            error_msg = f"Validation error: {str(e)}"
            logger.error(error_msg)
            
            return FuzzerResult(
                test_id=test_id,
                target=target,
                success=False,
                response={"error": error_msg, "critical_error": False},
                execution_time=time.time() - start_time
            )
            
        except ConnectionError as e:
            # Connection error
            error_msg = f"Connection error: {str(e)}"
            logger.error(error_msg)
            
            return FuzzerResult(
                test_id=test_id,
                target=target,
                success=False,
                response={"error": error_msg, "critical_error": True},
                execution_time=time.time() - start_time
            )
            
        except Exception as e:
            # General error
            error_msg = f"Error running test case: {str(e)}"
            logger.error(error_msg)
            logger.exception("Test case error details:")
            
            return FuzzerResult(
                test_id=test_id,
                target=target,
                success=False,
                response={"error": error_msg, "critical_error": False},
                execution_time=time.time() - start_time
            )
    
    def stop(self):
        """Stop the running test process"""
        logger.info("Stop requested for fuzzer")
        self.stop_requested = True
    
    def get_results(self) -> List[Dict[str, Any]]:
        """Return all test results as a list of dictionaries"""
        return [result.to_dict() for result in self.results]
    
    def export_results(self, filename: str) -> bool:
        """Export test results to a JSON file"""
        try:
            with open(filename, 'w') as f:
                json.dump(self.get_results(), f, indent=2)
            logger.info(f"Exported {len(self.results)} test results to {filename}")
            return True
        except Exception as e:
            logger.error(f"Failed to export results: {e}")
            return False
    
    def _update_learning_context(self, result: FuzzerResult) -> None:
        """
        Add test result to learning context.
        This allows subsequent test scenarios to learn from previous test results.
        """
        try:
            # Update context with successful tests, failed tests, and anomalies
            # This is used to inform future test generation
            if result.success:
                # Successful tests
                self.learning_context["successful_tests"].append({
                    "test_id": result.test_id,
                    "target": result.target,
                    "execution_time": result.execution_time,
                    "protocol_state": result.protocol_state,
                    "vulnerability_category": result.vulnerability_category
                })
            else:
                # Failed tests
                self.learning_context["failed_tests"].append({
                    "test_id": result.test_id,
                    "target": result.target,
                    "error": result.response.get("error", "Unknown error"),
                    "protocol_state": result.protocol_state,
                    "vulnerability_category": result.vulnerability_category
                })
            
            # Add to anomalies list if anomaly detected
            if result.anomaly_detected and result.vulnerability:
                # Only add if false positive risk is acceptable
                if result.false_positive_risk < 70:  # 70% threshold for false positives
                    self.learning_context["anomalies"].append({
                        "test_id": result.test_id,
                        "target": result.target,
                        "type": result.vulnerability.get("type", "unknown"),
                        "vulnerability_type": result.vulnerability.get("vulnerability_type", "unknown"),
                        "confidence": result.vulnerability.get("confidence", 0),
                        "severity": result.vulnerability.get("severity", "low"),
                        "details": result.vulnerability.get("details", ""),
                        "evidence": result.vulnerability.get("evidence", ""),
                        "protocol_state": result.protocol_state,
                        "false_positive_risk": result.false_positive_risk
                    })
                else:
                    logger.info(f"Skipping anomaly with high false positive risk ({result.false_positive_risk}%)")
                    
            # Track protocol state coverage for metrics
            if not hasattr(self, "protocol_state_coverage"):
                self.protocol_state_coverage = set()
            
            if result.protocol_state != "unknown":
                self.protocol_state_coverage.add(result.protocol_state)
            
            # Keep lists at reasonable size (keep last 50 results)
            for key in ["successful_tests", "failed_tests", "anomalies"]:
                if len(self.learning_context[key]) > 50:
                    self.learning_context[key] = self.learning_context[key][-50:]
                    
        except Exception as e:
            logger.error(f"Error updating learning context: {e}")
            # Continue - failure to update learning context is not a critical error
    
    def _get_predefined_test_cases(self) -> List[Dict[str, Any]]:
        """Predefined test scenarios to use if LLM is not available"""
        logger.info("Returning default test cases")
        
        # Basic BLE test scenarios targeting the specified vulnerability categories
        return [
            {
                "id": "state-transition-001",
                "name": "Connection Parameter Update Fuzzing",
                "description": "Test improper state transitions with invalid connection parameters",
                "target": "Connection State Machine",
                "vulnerability_category": "state-transition",
                "protocol_state": "connection_update",
                "edge_case_type": "boundary_value",
                "service_uuid": "1801",
                "characteristic_uuid": "2A05",
                "payload": "0x2001FFFF01",
                "secure_behavior": "Device rejects invalid parameters with error code",
                "vulnerable_behavior": "Device crashes, disconnects, or accepts invalid parameters",
                "technical_explanation": "Tests how device handles extreme connection parameter values"
            },
            {
                "id": "malformed-packet-001",
                "name": "ATT Header Malformation",
                "description": "Send malformed ATT packet header to test packet processing",
                "target": "ATT Protocol Handler",
                "vulnerability_category": "malformed-packet",
                "protocol_state": "connected",
                "edge_case_type": "invalid_header",
                "service_uuid": "1801",
                "characteristic_uuid": "2A05",
                "payload": "0xFF0304FFFF",
                "secure_behavior": "Device should return error response for invalid opcode",
                "vulnerable_behavior": "Device may crash, buffer overflow, or memory corruption",
                "technical_explanation": "Tests device's resilience against packets with invalid ATT opcodes"
            },
            {
                "id": "authentication-001",
                "name": "GATT Access Without Authentication",
                "description": "Attempt to access protected characteristic without authentication",
                "target": "Authentication Security",
                "vulnerability_category": "authentication",
                "protocol_state": "connected_unauthenticated",
                "edge_case_type": "permission_bypass",
                "service_uuid": "180F",
                "characteristic_uuid": "2A19",
                "payload": "0x1209",
                "secure_behavior": "Device should return Insufficient Authentication error",
                "vulnerable_behavior": "Device allows access to protected resource without authentication",
                "technical_explanation": "Tests enforcement of authentication requirements"
            },
            {
                "id": "malformed-packet-002",
                "name": "Buffer Overflow Test",
                "description": "Send abnormally large payload to test buffer handling",
                "target": "Data Processing",
                "vulnerability_category": "malformed-packet",
                "protocol_state": "connected",
                "edge_case_type": "buffer_overflow",
                "service_uuid": "1800",
                "characteristic_uuid": "2A00",
                "payload": "0x" + "FF" * 512,  # Large repeated pattern
                "secure_behavior": "Device rejects with error or truncates safely",
                "vulnerable_behavior": "Device crashes or memory corruption occurs",
                "technical_explanation": "Tests device's buffer boundary checking and overflow protection"
            },
            {
                "id": "state-transition-002",
                "name": "Rapid Connection Request Fuzzing",
                "description": "Test rapid connection and disconnection sequences",
                "target": "Connection State Machine",
                "vulnerability_category": "state-transition",
                "protocol_state": "connecting",
                "edge_case_type": "timing_attack",
                "service_uuid": "1800",
                "characteristic_uuid": "2A00",
                "payload": "0x0300",
                "secure_behavior": "Device handles rapid state changes gracefully",
                "vulnerable_behavior": "Device enters undefined state or crashes",
                "technical_explanation": "Tests device's resilience to state machine timing attacks"
            }
        ]
    
    def _get_airpods_test_cases(self) -> List[Dict[str, Any]]:
        """AirPods-specific test cases focusing on Apple services and characteristics"""
        return [
            {
                "id": "airpods-generic-01",
                "target": "Device Name",
                "description": "Read AirPods device name",
                "service_uuid": "1800",
                "characteristic_uuid": "2A00",
                "payload": "0x00",
                "expected_result": "AirPods returns name"
            },
            {
                "id": "airpods-manu-01",
                "target": "Manufacturer Name",
                "description": "Read manufacturer information",
                "service_uuid": "180A",
                "characteristic_uuid": "2A29",
                "payload": "0x00",
                "expected_result": "AirPods returns Apple Inc."
            },
            {
                "id": "airpods-apple-01",
                "target": "Apple Notification Service",
                "description": "Test notification control point",
                "service_uuid": "74EC2905-327A-4BC2-9B7B-A50531FB7290",
                "characteristic_uuid": "9FBF120D-6301-42D9-8C58-25E699A21DBD",
                "payload": "0x01020304",
                "expected_result": "AirPods accepts or rejects command"
            },
            {
                "id": "airpods-media-01",
                "target": "Apple Media Service",
                "description": "Test media control",
                "service_uuid": "FE2D1D23-15E0-40A5-AEF3-3189C8963E9F",
                "characteristic_uuid": "D8072A4F-7059-4A3F-8358-A52E9B48E633",
                "payload": "0x0102",
                "expected_result": "AirPods accepts or rejects media command"
            }
        ]
    
    def _generate_simple_payload(self, intensity="medium") -> bytes:
        """Generate a simple payload based on intensity"""
        if intensity == "low":
            # Simple, safe payload
            return bytes([0x00, 0x01])
        elif intensity == "high":
            # More aggressive, larger payload
            return bytes([random.randint(0, 255) for _ in range(20)])
        else:  # medium
            # Medium complexity payload
            return bytes([random.randint(0, 255) for _ in range(8)])