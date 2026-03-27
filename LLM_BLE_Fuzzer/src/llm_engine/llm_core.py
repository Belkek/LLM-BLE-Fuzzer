from datetime import datetime
import os
import json
import logging
import asyncio
import time
from typing import Dict, List, Any, Optional, Union
import httpx
import re
from openai import OpenAI, AsyncOpenAI

logger = logging.getLogger(__name__)

class LLMProcessor:
    """
    LLM-based processing engine that provides artificial intelligence support 
    for BLE protocol understanding and fuzzing.
    """
    
    # Key functions:
    # - generate_test_cases: Creates test scenarios based on protocol specs
    # - analyze_device_response: Examines device responses for vulnerabilities
    # - analyze_airpods_services: Specialized analysis for AirPods
    # - generate_adaptive_payload: Creates targeted test payloads
    
    def __init__(self, api_key=None, model="gpt-4"):
        """
        Initialize the LLM processor.
        
        Args:
            api_key: OpenAI API key. If None, it's taken from the OPENAI_API_KEY environment variable.
            model: LLM model to use, default is "gpt-4"
        """
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        if not self.api_key:
            raise ValueError("API key must be provided either directly or via OPENAI_API_KEY environment variable")
        
        # Create custom httpx clients without proxies
        sync_http = httpx.Client(timeout=60.0)  # Increase timeout
        
        # Create OpenAI clients with our custom http clients
        self.client = OpenAI(
            api_key=self.api_key,
            http_client=sync_http
        )
        
        # For async client, we'll initialize it only when needed to avoid errors
        self.async_client = None
        self.model = model
        
        # Check if model supports JSON response format
        # Models known to support response_format=json_object
        self.json_format_support = any(supported in model for supported in [
            "gpt-4-turbo", 
            "gpt-4-0125",  # GPT-4 Turbo Preview
            "gpt-4-1106", 
            "gpt-3.5-turbo-1106"
        ])
        
        logger.info(f"LLM Processor initialized with model: {model} (JSON format support: {self.json_format_support})")

    async def _init_async_client(self):
        """Initialize async client on demand"""
        if self.async_client is None:
            async_http = httpx.AsyncClient(timeout=60.0)  # Increase timeout
            self.async_client = AsyncOpenAI(
                api_key=self.api_key,
                http_client=async_http
            )
        return self.async_client
            
    async def generate_test_cases(self, protocol_specs: Dict[str, Any], context: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """
        Generate test scenarios based on BLE protocol specifications.
        Uses GPT-4 to analyze device specifications and suggest appropriate test cases.
        """
        # Initialize async client when needed
        client = await self._init_async_client()
        
        logger.info("Generating test cases with GPT-4")
        
        # Prepare the prompt for GPT-4
        device_type = context.get("device_type", "AirPods Pro")
        
        # Create improved prompt for GPT-4 - focusing more on simplicity and JSON format
        prompt = f"""
        I need EXACTLY 3 BLE fuzzing test cases for {device_type} to discover vulnerabilities.
        
        Specifications:
        ```
        {json.dumps(protocol_specs, indent=2)}
        ```
        
        Cover these vulnerability types:
        1. IMPROPER STATE TRANSITIONS (connection state handling)
        2. MALFORMED PACKET PROCESSING (buffer overflows, invalid inputs)
        3. AUTHENTICATION WEAKNESSES (pairing/encryption issues)
        
        Return a JSON object with this exact structure:
        {{
            "test_cases": [
                {{
                    "id": "TC-001",
                    "name": "Test Name",
                    "description": "Brief description",
                    "vulnerability_category": "state-transition",
                    "service_uuid": "1800",
                    "characteristic_uuid": "2A00",
                    "payload": "0x0102",
                    "protocol_state": "connecting",
                    "edge_case_type": "boundary-value"
                }},
                {{
                    "id": "TC-002",
                    "name": "Second Test Name",
                    "description": "Brief description",
                    "vulnerability_category": "malformed-packet",
                    "service_uuid": "1801",
                    "characteristic_uuid": "2A05",
                    "payload": "0xFFFF",
                    "protocol_state": "connected",
                    "edge_case_type": "invalid-input"
                }},
                {{
                    "id": "TC-003",
                    "name": "Third Test Name",
                    "description": "Brief description",
                    "vulnerability_category": "authentication",
                    "service_uuid": "180F",
                    "characteristic_uuid": "2A19",
                    "payload": "0x0000",
                    "protocol_state": "pairing",
                    "edge_case_type": "permission-bypass"
                }}
            ]
        }}

        IMPORTANT: 
        - Return ONLY valid JSON
        - EXACTLY 3 test cases
        - Keep descriptions short
        - No markdown, no comments
        """
        
        try:
            # Call GPT-4 API - Use strict JSON format settings
            if self.json_format_support:
                response = await client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": "You are a BLE security expert. Return ONLY valid JSON with no markdown, no code blocks, and no explanations."},
                        {"role": "user", "content": prompt}
                    ],
                    temperature=0.5,  # Lower temperature for consistency
                    response_format={"type": "json_object"},
                    max_tokens=10000  # Control token count
                    
                )
            else:
                # For models without JSON response format support
                response = await client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": "You are a BLE security expert. Return ONLY valid JSON with no markdown, no code blocks, and no explanations."},
                        {"role": "user", "content": prompt}
                    ],
                    temperature=0.5
                )
            
            # Extract and process response
            response_text = response.choices[0].message.content
            logger.info(f"GPT-4 response received: {len(response_text)} chars")
            
            # Save the raw response to file for debugging
            timestamp = int(time.time())
            with open(f'llm_response_{timestamp}.json', 'w') as f:
                f.write(response_text)
            
            try:
                # Try direct JSON parsing first
                try:
                    parsed_response = json.loads(response_text)
                    logger.info("Successfully parsed response directly")
                except json.JSONDecodeError as e:
                    logger.warning(f"JSON parse error: {e} - attempting repair")
                    
                    # Try to repair the JSON
                    repaired_json = self._repair_json(response_text)
                    
                    try:
                        parsed_response = json.loads(repaired_json)
                        logger.info("Successfully parsed repaired JSON")
                    except json.JSONDecodeError as e2:
                        logger.error(f"Failed to parse even after repair: {e2}")
                        
                        # Last resort - try parsing each test case separately
                        test_cases = self._extract_test_cases_manually(response_text)
                        if test_cases:
                            logger.info(f"Extracted {len(test_cases)} test cases manually")
                            return test_cases
                        
                        # If all else fails, return default test cases
                        logger.error("All parsing attempts failed - returning default test cases")
                        return self._get_default_test_cases()
                
                # Extract test cases
                test_cases = parsed_response.get("test_cases", [])
                
                # Validate test cases
                if not test_cases:
                    logger.warning("No test cases found in response")
                    return self._get_default_test_cases()
                    
                logger.info(f"Generated {len(test_cases)} test cases")
                return test_cases
                
            except Exception as e:
                logger.error(f"Error processing response: {e}")
                # Save full error details
                with open(f'parse_error_log_{timestamp}.txt', 'w') as f:
                    f.write(f"Error: {str(e)}\n\n")
                    f.write(response_text)
                return self._get_default_test_cases()
                
        except Exception as e:
            logger.error(f"API call error: {e}")
            return self._get_default_test_cases()

    def _extract_test_cases_manually(self, text):
        """Extract test cases using regex as a last resort"""
        test_cases = []
        try:
            # Look for patterns that might be test cases
            import re
            pattern = r'{\s*"id"\s*:\s*"[^"]+".+?}'
            matches = re.findall(pattern, text, re.DOTALL)
            
            for i, match in enumerate(matches):
                try:
                    # Try to repair and parse each potential test case
                    fixed_json = self._repair_json(match)
                    test_case = json.loads(fixed_json)
                    
                    # Ensure it has minimum required fields
                    if all(k in test_case for k in ["id", "name", "vulnerability_category", "service_uuid", "characteristic_uuid"]):
                        test_cases.append(test_case)
                except:
                    logger.warning(f"Failed to parse potential test case {i+1}")
                    
        except Exception as e:
            logger.error(f"Manual extraction error: {e}")
            
        return test_cases
    
    async def analyze_device_response(self, test_case: Dict[str, Any], device_response: Dict[str, Any], context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Uses GPT-4 to interpret device behavior and identify potential issues.
        Returns analysis with vulnerability assessment and confidence level.
        """
        # Initialize async client when needed
        client = await self._init_async_client()
        
        logger.info(f"Analyzing device response with GPT-4 for test case: {test_case.get('id', 'unknown')}")
        # Create detailed prompt with context and device response for GPT-4
        device_type = context.get("device_type", "AirPods Pro")
        service_uuid = test_case.get("service_uuid", "Unknown")
        char_uuid = test_case.get("characteristic_uuid", "Unknown")
        
        # Format payload and response in a readable way
        payload_hex = test_case.get("payload", "")
        response_hex = device_response.get("read_value", "") if device_response else "No response"
        
        # Decode hex values if possible to show ASCII representation
        try:
            if isinstance(payload_hex, str) and payload_hex.startswith("0x"):
                payload_hex = payload_hex[2:]
            elif isinstance(payload_hex, bytes):
                payload_hex = payload_hex.hex()
            payload_bytes = bytes.fromhex(payload_hex)
            payload_ascii = ''.join([chr(b) if 32 <= b <= 126 else '.' for b in payload_bytes])
        except:
            payload_ascii = "Non-printable"
            
        try:
            response_bytes = bytes.fromhex(response_hex)
            response_ascii = ''.join([chr(b) if 32 <= b <= 126 else '.' for b in response_bytes])
        except:
            response_ascii = "Non-printable"
        
        # Create prompt asking for JSON response explicitly
        prompt = f"""
        I need to analyze a BLE device response from an {device_type} for security testing with high precision to minimize false positives.

        Test case details:
        - ID: {test_case.get('id', 'Unknown')}
        - Name: {test_case.get('name', 'Unknown')}
        - Description: {test_case.get('description', 'Unknown')}
        - Vulnerability Category: {test_case.get('vulnerability_category', 'Unknown')}
        - Service UUID: {service_uuid}
        - Characteristic UUID: {char_uuid}

        Command sent:
        - Hex: {payload_hex}
        - ASCII: {payload_ascii}
        - Technical purpose: {test_case.get('technical_explanation', 'Unknown')}

        Device response:
        - Hex: {response_hex}
        - ASCII: {response_ascii}
        - Success: {device_response.get('success', False) if device_response else False}
        - Write success: {device_response.get('write_success', False) if device_response else False}
        - Read success: {device_response.get('read_success', False) if device_response else False}

        Expected secure behavior:
        {test_case.get('secure_behavior', 'Unknown')}

        Expected vulnerable behavior:
        {test_case.get('vulnerable_behavior', 'Unknown')}

        Analyze this response with attention to the following BLE vulnerability categories:
        1. Improper State Transitions - Did the device handle state changes correctly?
        2. Malformed Packet Processing - Did the device properly validate and handle the potentially malformed input?
        3. Authentication Weaknesses - Did the device enforce proper authentication requirements?

        Based on these details:
        1. Does this response indicate a vulnerability? Provide specific evidence.
        2. How confident are you in this assessment? Consider alternative explanations.
        3. Is there a risk of false positive? What might cause a false detection here?
        4. What follow-up tests would confirm this finding?
        5. What BLE specification requirements relate to this behavior?

        Return your analysis in JSON format with the following structure:
        {{
            "result": "normal|anomaly|vulnerability",
            "confidence": <number 0-100>,
            "false_positive_risk": <number 0-100>,
            "evidence": "<specific evidence from response>",
            "alternative_explanations": ["<explanation1>", "<explanation2>", ...],
            "details": "<analysis details>",
            "vulnerability_type": "<specific vulnerability class if applicable>",
            "potential_vulnerabilities": ["<vuln1>", "<vuln2>", ...],
            "severity": "low|medium|high|critical",
            "follow_up_tests": ["<test1>", "<test2>", ...],
            "relevant_ble_specs": ["<spec1>", "<spec2>", ...]
        }}
        """
        
        try:
            # Call GPT-4 API with appropriate settings
            if self.json_format_support:
                response = await client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": "You are a BLE security expert analyzing wireless device responses. Your responses must be valid JSON with no additional text."},
                        {"role": "user", "content": prompt}
                    ],
                    temperature=0.5,
                    response_format={"type": "json_object"}
                )
            else:
                # For models without JSON response format support
                response = await client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": "You are a BLE security expert analyzing wireless device responses. Always respond with properly formatted JSON."},
                        {"role": "user", "content": prompt}
                    ],
                    temperature=0.5
                )
            
            # Extract and parse response
            response_text = response.choices[0].message.content
            logger.info(f"GPT-4 analysis received: {len(response_text)} chars")
            logger.debug(f"Raw GPT-4 analysis: {response_text[:500]}...")
            
            try:
                # First try direct JSON parsing
                try:
                    analysis = json.loads(response_text)
                    logger.info("Successfully parsed analysis as JSON directly")
                except json.JSONDecodeError as e:
                    logger.debug(f"Initial JSON parsing failed: {e}, trying to extract JSON from markdown")
                    
                    # Try to extract JSON from markdown code blocks if direct parsing fails
                    if "```json" in response_text:
                        # Extract JSON from code block
                        parts = response_text.split("```json")
                        if len(parts) > 1:
                            json_block = parts[1].split("```")[0].strip()
                            analysis = json.loads(json_block)
                            logger.info("Successfully parsed JSON from code block")
                    elif "```" in response_text:
                        # Try any code block
                        parts = response_text.split("```")
                        if len(parts) > 1:
                            json_block = parts[1].strip()
                            analysis = json.loads(json_block)
                            logger.info("Successfully parsed JSON from generic code block")
                    else:
                        # Last resort: try to find anything that looks like JSON
                        import re
                        json_pattern = r'\{[\s\S]*\}'
                        match = re.search(json_pattern, response_text)
                        if match:
                            json_candidate = match.group(0)
                            analysis = json.loads(json_candidate)
                            logger.info("Successfully parsed JSON from pattern matching")
                        else:
                            raise ValueError("Could not find valid JSON in the response")
                        
                logger.info(f"Analysis result: {analysis.get('result', 'unknown')}, severity: {analysis.get('severity', 'unknown')}")
                return analysis
            except Exception as parse_error:
                logger.error(f"Failed to parse GPT-4 analysis: {str(parse_error)}")
                logger.error(f"Response sample: {response_text[:200]}...")
                # Log the full response for debugging
                error_log_path = 'analysis_error_log.txt'
                with open(error_log_path, 'w') as error_file:
                    error_file.write(f"Parsing error: {str(parse_error)}\n\n")
                    error_file.write("Full response:\n")
                    error_file.write(response_text)
                logger.error(f"Full analysis response logged to {error_log_path}")
                
                # Create a default analysis from the text response
                return {
                    "result": "unknown",
                    "confidence": 50,
                    "details": f"Failed to parse response: {response_text[:200]}...",
                    "potential_vulnerabilities": [],
                    "severity": "unknown",
                    "follow_up_tests": []
                }
                    
        except Exception as e:
            logger.error(f"Error analyzing device response with GPT-4: {e}")
            return self._get_default_analysis()
    
    async def analyze_airpods_services(self, services_data: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Analyze AirPods service information and suggest testing strategies.
        This method specifically targets Apple AirPods devices.
        """
        # Initialize async client when needed
        client = await self._init_async_client()
        
        logger.info("Analyzing AirPods services with GPT-4")
        
        prompt = f"""
        I'm analyzing the BLE services of an Apple AirPods device for security testing, focusing on state transitions, malformed packet handling, and authentication.

        Here are the discovered services and characteristics:
        ```
        {json.dumps(services_data, indent=2)}
        ```
        
        Based on this information, provide a comprehensive security test plan:

        1. IMPROPER STATE TRANSITIONS:
        - Which services and characteristics manage connection states?
        - What tests could force unexpected state transitions?
        - How might a state transition vulnerability manifest in these services?

        2. MALFORMED PACKET PROCESSING:
        - Which characteristics accept complex data structures?
        - What boundary values and malformed inputs should be tested?
        - Which characteristics might be vulnerable to buffer overflows?

        3. AUTHENTICATION WEAKNESSES:
        - Which services require authentication or handle pairing?
        - How can we test authentication mechanisms for bypasses?
        - What Apple-specific protocols might have authentication flaws?

        For each vulnerability category, identify specific test targets with services and characteristics.

        Return your analysis in JSON format with the following structure:
        {{
            "priority_targets": [
                {{
                    "service": "<service_uuid>", 
                    "characteristic": "<char_uuid>", 
                    "vulnerability_category": "<state-transition|malformed-packet|authentication>",
                    "reason": "<why this is a high-value target>",
                    "protocol_state": "<relevant BLE protocol state>",
                    "test_approach": "<specific test strategy>"
                }},
                ...
            ],
            "state_transition_tests": ["<test1>", "<test2>", ...],
            "malformed_packet_tests": ["<test1>", "<test2>", ...],
            "authentication_tests": ["<test1>", "<test2>", ...],
            "apple_protocols": [
                {{
                    "name": "<protocol_name>",
                    "security_considerations": "<potential weaknesses>",
                    "relevant_characteristics": ["<char1>", "<char2>", ...]
                }},
                ...
            ],
            "coverage_strategy": {
                "high_priority_states": ["<state1>", "<state2>", ...],
                "edge_cases": ["<edge_case1>", "<edge_case2>", ...],
                "boundary_values": ["<boundary1>", "<boundary2>", ...]
            }
        }}
        """
        
        try:
            # Call GPT-4 API - conditionally use response_format
            if self.json_format_support:
                response = await client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": "You are a BLE security expert with deep knowledge of Apple protocols."},
                        {"role": "user", "content": prompt}
                    ],
                    temperature=0.5,
                    response_format={"type": "json_object"}
                )
            else:
                # For models without JSON response format support
                response = await client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": "You are a BLE security expert with deep knowledge of Apple protocols. Always respond with properly formatted JSON."},
                        {"role": "user", "content": prompt}
                    ],
                    temperature=0.5
                )
            
            # Extract and parse response
            response_text = response.choices[0].message.content
            logger.info(f"GPT-4 AirPods analysis received: {len(response_text)} chars")
            
            try:
                # Try to extract JSON from the response
                if "```json" in response_text:
                    # Extract JSON from code block
                    json_text = response_text.split("```json")[1].split("```")[0].strip()
                    analysis = json.loads(json_text)
                elif "```" in response_text:
                    # Try any code block
                    json_text = response_text.split("```")[1].split("```")[0].strip()
                    analysis = json.loads(json_text)
                else:
                    # Try parsing the entire response
                    analysis = json.loads(response_text)
                
                logger.info(f"AirPods analysis contains {len(analysis.get('priority_targets', []))} priority targets")
                return analysis
            except json.JSONDecodeError:
                logger.error(f"Failed to parse GPT-4 AirPods analysis: {response_text[:100]}...")
                return self._get_default_airpods_analysis()
                
        except Exception as e:
            logger.error(f"Error analyzing AirPods services with GPT-4: {e}")
            return self._get_default_airpods_analysis()
    
    async def generate_adaptive_payload(self, device_info: Dict[str, Any], target_service: str, target_char: str, intensity: str = "medium") -> bytes:
        """
        Generate an adaptive fuzzing payload for a specific device and characteristic.
        Uses GPT-4 to create intelligent test payloads based on the target.
        """
        # Initialize async client when needed
        client = await self._init_async_client()
        
        logger.info(f"Generating adaptive payload for {device_info.get('name', 'Unknown')} - {target_service}:{target_char}")
        
        # Create detailed prompt for payload generation
        device_name = device_info.get('name', 'Unknown Device')
        device_type = "AirPods Pro" if "AirPods" in device_name else device_name
        
        # Map intensity to technical description
        if intensity == "low":
            intensity_desc = "minimal fuzzing with standard values"
        elif intensity == "high":
            intensity_desc = "aggressive fuzzing including boundary values and potential overflow data"
        else:  # medium
            intensity_desc = "balanced fuzzing with some invalid values and edge cases"
        
        prompt = f"""
        I need to generate a sophisticated BLE fuzzing payload for an {device_type} device, targeting specific vulnerability categories.

        Target details:
        - Service UUID: {target_service}
        - Characteristic UUID: {target_char}
        - Fuzzing intensity: {intensity} ({intensity_desc})

        VULNERABILITY FOCUS:
        Based on BLE protocol analysis, I want to generate payloads that might expose:

        1. IMPROPER STATE TRANSITIONS:
        - Payloads that force unexpected state changes
        - Data that interrupts normal connection flow
        - Values that may confuse state machines

        2. MALFORMED PACKET PROCESSING:
        - Invalid length fields
        - Incorrect headers
        - Missing mandatory fields
        - Boundary values (max/min values, off-by-one)
        - Buffer overflow attempts

        3. AUTHENTICATION WEAKNESSES:
        - Bypassing authentication requirements
        - Testing replay protection
        - Probing encryption implementation

        For the specific characteristic {target_char}, generate a payload that is:
        1. Protocol-aware (follows BLE structure enough to be processed)
        2. Specifically designed to trigger potential issues
        3. Includes a technical explanation of what vulnerability it might expose
        4. Matches the requested intensity level

        Return a complete response with:
        1. The hex payload prefixed with 0x
        2. A brief explanation of how it targets a specific vulnerability class
        3. What BLE protocol state or requirement it's testing
        """
        
        try:
            # Call GPT-4 API
            response = await client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": "You are a BLE security expert creating precise test payloads."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.5
            )
            
            # Extract and process payload
            payload_text = response.choices[0].message.content.strip()
            logger.info(f"GPT-4 generated payload: {payload_text}")
            
            # Extract hex value
            if '0x' in payload_text:
                # Extract just the hex part - handle both "0x1234" and "payload: 0x1234" formats
                hex_match = re.search(r'0x([0-9a-fA-F]+)', payload_text)
                if hex_match:
                    hex_value = hex_match.group(1)
                else:
                    # Fall back to simple split
                    hex_value = payload_text.split('0x')[1].split()[0].strip()
            else:
                # Look for a pattern that looks like a hex string
                hex_match = re.search(r'([0-9a-fA-F]{4,})', payload_text)
                if hex_match:
                    hex_value = hex_match.group(1)
                else:
                    # Assume the entire response is a hex string
                    hex_value = ''.join(c for c in payload_text if c.isalnum())
            
            # Clean hex value - remove any non-hex characters
            hex_value = ''.join(c for c in hex_value if c in '0123456789abcdefABCDEF')
            
            # Convert to bytes
            try:
                # Add leading zero if odd length
                if len(hex_value) % 2 != 0:
                    hex_value = '0' + hex_value
                    
                payload_bytes = bytes.fromhex(hex_value)
                logger.info(f"Converted payload to bytes, length: {len(payload_bytes)}")
                return payload_bytes
            except ValueError:
                logger.error(f"Invalid hex in payload: {hex_value}")
                return self._get_default_payload(intensity)
                
        except Exception as e:
            logger.error(f"Error generating adaptive payload with GPT-4: {e}")
            return self._get_default_payload(intensity)
    
    def _get_default_test_cases(self) -> List[Dict[str, Any]]:
        """Return predefined test scenarios."""
        logger.info("Returning default test cases")
        
        # Basic BLE test scenarios
        return [
            {
                "id": "default-test-001",
                "name": "Generic Access Service Read",
                "description": "Read Device Name from Generic Access Service",
                "target": "Device Information",
                "service_uuid": "1800",
                "characteristic_uuid": "2A00",
                "payload": "0x00",
                "expected_result": "Success - device returns name",
                "potential_vulnerabilities": ["Information Disclosure"]
            },
            {
                "id": "default-test-002",
                "name": "Generic Access Invalid Write",
                "description": "Attempt to write to Device Name with invalid data",
                "target": "Device Information",
                "service_uuid": "1800",
                "characteristic_uuid": "2A00",
                "payload": "0xFF00FF00",
                "expected_result": "Error - device should reject",
                "potential_vulnerabilities": ["Buffer Overflow", "Access Control"]
            }
        ]
    
    def _get_default_analysis(self) -> Dict[str, Any]:
        """Return default analysis when GPT-4 call fails"""
        return {
            "result": "unknown",
            "confidence": 50,
            "details": "Analysis could not be completed",
            "potential_vulnerabilities": [],
            "severity": "unknown",
            "follow_up_tests": []
        }
    
    def _get_default_airpods_analysis(self) -> Dict[str, Any]:
        """Return default AirPods analysis when GPT-4 call fails"""
        return {
            "priority_targets": [
                {"service": "1800", "characteristic": "2A00", "reason": "Device name"},
                {"service": "180A", "characteristic": "2A29", "reason": "Manufacturer data"}
            ],
            "suggested_tests": ["Read characteristics", "Malformed writes"],
            "apple_protocols": ["Unknown - analysis failed"],
            "fuzzing_strategies": ["Standard BLE fuzzing"]
        }
    
    def _get_default_payload(self, intensity: str) -> bytes:
        """Generate a default payload when GPT-4 call fails"""
        if intensity == "low":
            return bytes.fromhex("0001")
        elif intensity == "high":
            return bytes.fromhex("FFFFFFFF0000FFFF")
        else:  # medium
            return bytes.fromhex("FF00FF00")
        

    def log_full_response(self, response_text, prefix="llm_response"):
        """Log full LLM responses for debugging"""
        try:
            # Create logs directory if it doesn't exist
            os.makedirs("logs", exist_ok=True)
            
            # Create timestamped log file
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            log_path = f"logs/{prefix}_{timestamp}.txt"
            
            with open(log_path, 'w') as log_file:
                log_file.write(response_text)
                
            logger.info(f"Full LLM response logged to {log_path}")
        except Exception as e:
            logger.error(f"Error logging LLM response: {e}")

    def _repair_json(self, text):
        """Attempt to repair malformed JSON from LLM response"""
        logger.info("Attempting to repair malformed JSON")
        
        # First, try to identify if we have a code block and extract just the JSON
        if "```json" in text:
            text = text.split("```json")[1].split("```")[0].strip()
        elif "```" in text:
            text = text.split("```")[1].split("```")[0].strip()
        
        # Find the main JSON structure
        start_idx = text.find('{')
        end_idx = text.rfind('}')
        if start_idx != -1 and end_idx != -1:
            text = text[start_idx:end_idx+1]
        
        # Fix known common JSON syntax errors
        
        # 1. Fix trailing commas before closing brackets
        text = re.sub(r',(\s*[\]}])', r'\1', text)
        
        # 2. Add missing commas between objects in array
        text = re.sub(r'}\s*{', '},{', text)
        
        # 3. Replace single quotes with double quotes (if used for JSON keys/strings)
        text = re.sub(r"'([^']*)':", r'"\1":', text)
        text = re.sub(r':\s*\'([^\']*)\'', r':"\1"', text)
        
        # 4. Fix unclosed quotes
        lines = text.split('\n')
        fixed_lines = []
        in_string = False
        quote_char = None
        
        for line in lines:
            if in_string:
                # We're in an unclosed string from a previous line
                fixed_line = line
                if quote_char in line:
                    in_string = False
                fixed_lines.append(fixed_line)
            else:
                fixed_line = line
                # Count quotes on this line
                quotes = [i for i, char in enumerate(line) if char in ['"', "'"] and (i == 0 or line[i-1] != '\\')]
                if len(quotes) % 2 != 0:
                    # Odd number of quotes means we have an unclosed string
                    in_string = True
                    quote_char = line[quotes[-1]]
                    # Close the quote at the end of the line
                    fixed_line += quote_char
                fixed_lines.append(fixed_line)
        
        text = '\n'.join(fixed_lines)
        
        # 5. Fix escape sequences
        text = text.replace('\\"', '"').replace('\\n', '\n').replace('\\t', '\t')
        
        # 6. Ensure property names are quoted
        def quote_properties(match):
            return f'"{match.group(1)}":'
        
        text = re.sub(r'([a-zA-Z0-9_]+):', quote_properties, text)
        
        # Log the repaired JSON
        logger.debug(f"Repaired JSON: {text[:200]}...")
        
        return text