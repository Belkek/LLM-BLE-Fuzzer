# 🔵 LLM-BLEFuzz

**An LLM-powered adaptive Bluetooth Low Energy (BLE) security fuzzer with a real-time web dashboard.**

LLM-BLEFuzz combines traditional BLE fuzzing techniques with Large Language Model intelligence to generate smarter, context-aware test cases for Bluetooth Low Energy devices. It provides an intuitive web interface for scanning, testing, and analyzing BLE device security — all from your browser.

---

## 🧬 Overview

Bluetooth Low Energy is ubiquitous in IoT devices, wearables, medical equipment, smart locks, and more — yet many of these devices ship with inadequate security testing. LLM-BLEFuzz addresses this gap by offering an adaptive fuzzing framework that leverages OpenAI's language models to intelligently generate and mutate test payloads based on BLE protocol specifications, device responses, and discovered service characteristics.

Unlike conventional fuzzers that rely solely on random or template-based mutations, LLM-BLEFuzz uses an LLM engine to reason about protocol structure, predict likely vulnerability patterns, and iteratively refine its test strategy based on observed device behavior.

## ✨ Features

- **Intelligent Fuzzing** — LLM-guided test case generation that understands BLE protocol semantics (GATT, ATT, GAP) and adapts payloads based on device responses.
- **BLE Device Scanning** — Discover nearby BLE devices with configurable scan timeouts and optional phone-specific filtering.
- **Service & Characteristic Discovery** — Enumerate GATT services and characteristics of target devices before testing.
- **Adaptive Test Engine** — The fuzzer adjusts intensity, payloads, and targeting in real time based on anomaly detection and prior results.
- **Real-Time Web Dashboard** — Monitor test progress, view results, and visualize findings through an interactive browser-based UI.
- **Export & Reporting** — Export all test results and dashboard data as timestamped JSON files for offline analysis.
- **Configurable LLM Integration** — Enable or disable OpenAI-powered intelligence on the fly, via the API or web interface. The tool works with or without LLM support.
- **REST API** — Fully controllable via JSON API endpoints, enabling automation and CI/CD integration.

## 📁 Project Structure
LLM-BLEFuzz/
├── app.py                     # Main Flask application and API routes
├── config.ini                 # Runtime configuration (user-created)
├── config.example.ini         # Example configuration template
├── requirements.txt           # Python dependencies
├── fuzzer.log                 # Runtime log output
│
├── src/
│   ├── ble/
│   │   └── ble_interface.py   # BLE scanning, connection, and command interface
│   ├── llm_engine/
│   │   └── llm_core.py        # OpenAI LLM integration for test generation
│   ├── fuzzing/
│   │   └── fuzzer_core.py     # Adaptive fuzzer engine and result models
│   └── visualization/
│       └── dashboard.py       # Dashboard data aggregation and export
│
├── templates/
│   ├── index.html             # Main web interface
│   └── dashboard.html         # Real-time results dashboard
│
├── static/                    # CSS, JS, and frontend assets
└── exports/                   # Exported JSON result files

## 🚀 Getting Started

### Prerequisites
- **Python 3.9+**
- A **Bluetooth 4.0+** adapter with BLE support
- **Linux** is recommended (BlueZ stack). macOS is supported with CoreBluetooth. Windows support is experimental.
- An **OpenAI API key** (optional, for LLM-powered test generation)

### Installation

# Clone the repository
git clone https://github.com/yourusername/LLM-BLEFuzz.git
cd LLM-BLEFuzz

# Create and activate a virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

### Configuration

# Copy the example config
cp config.example.ini config.ini
Edit `config.ini` with your settings. To enable LLM integration, either set your API key in the config file or export it as an environment variable:
export OPENAI_API_KEY="sk-your-api-key-here"


### Running
python app.py

The web interface will be available at **http://localhost:5000**. The dashboard can be accessed at **http://localhost:5000/dashboard**.

## 🔌 API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/scan?timeout=10` | Scan for nearby BLE devices |
| `GET` | `/phone_scan?timeout=15` | Scan with phone-specific filtering |
| `GET` | `/services?address=XX:XX:XX:XX:XX:XX` | Discover GATT services for a device |
| `POST` | `/run_test` | Execute a single fuzz test against a device |
| `POST` | `/run_test_suite` | Run a full test suite in the background |
| `POST` | `/send_test` | Send a raw test payload to a characteristic |
| `POST` | `/generate_tests` | Generate LLM-guided test cases |
| `GET` | `/generate_test_cases` | Generate a default test suite |
| `POST` | `/enable_llm` | Enable or configure LLM integration at runtime |
| `GET` | `/dashboard/data` | Retrieve current dashboard metrics and results |
| `GET` | `/dashboard/export` | Download all results as a JSON file |

### Example: Running a Test
curl -X POST http://localhost:5000/run_test \
  -H "Content-Type: application/json" \
  -d '{
    "device_address": "AA:BB:CC:DD:EE:FF",
    "test_type": "gatt_fuzzing",
    "duration": 120,
    "intensity": "high",
    "use_llm": true
  }'

### Example: Sending a Raw Payload
curl -X POST http://localhost:5000/send_test \
  -H "Content-Type: application/json" \
  -d '{
    "address": "AA:BB:CC:DD:EE:FF",
    "service_uuid": "1800",
    "characteristic_uuid": "2A00",
    "test_data": "0xDEADBEEF"
  }'

## 🧠 How LLM Integration Works
When LLM integration is enabled, the fuzzer sends BLE protocol context — including service definitions, ATT opcodes, pairing methods, and prior test results — to OpenAI's API. The LLM then generates targeted test payloads designed to probe specific vulnerability classes such as buffer overflows in characteristic writes, malformed ATT protocol exchanges, and edge cases in pairing flows. After each test round, results are fed back to the LLM so it can refine subsequent payloads, creating a feedback loop that progressively explores deeper into the device's attack surface.

The tool is fully functional without LLM integration. When disabled, the adaptive fuzzer falls back to protocol-aware mutation strategies defined in the fuzzer core.

## 🛡️ BLE Protocol Coverage

LLM-BLEFuzz ships with built-in knowledge of core BLE protocol specifications:

- **GATT Services** — Generic Access (0x1800), Generic Attribute (0x1801), and custom service support
- **ATT Protocol** — Error Response, MTU Exchange, Find Information Request/Response, and more
- **Pairing Methods** — Just Works, Passkey Entry, Numeric Comparison, Out-of-Band
- **Security Modes** — Mode 1 Levels 1–4
