import logging
import json
from typing import Dict, List, Any, Optional, Union
import time
import os
from datetime import datetime

logger = logging.getLogger(__name__)

class TestResultsData:
    """Class that processes test results for analysis and visualization"""
    
    def __init__(self):
        """Initialize data processor class"""
        self.results = []
        self.stats = {
            "total_tests": 0,
            "successful_tests": 0,
            "failed_tests": 0,
            "anomalies": 0,
            "vulnerabilities": 0,
            "total_execution_time": 0,
            "average_execution_time": 0,
            "start_time": None,
            "end_time": None
        }
        self.vulnerability_types = {}
        self.target_stats = {}
        
    def add_result(self, result: Dict[str, Any]):
        """
        Add a test result and update statistics
        
        Args:
            result: Test result dictionary
        """
        self.results.append(result)
        
        # Update statistics
        self.stats["total_tests"] += 1
        if result.get("success", False):
            self.stats["successful_tests"] += 1
        else:
            self.stats["failed_tests"] += 1
        
        if result.get("anomaly_detected", False):
            self.stats["anomalies"] += 1
            
        if result.get("vulnerability") and result["vulnerability"].get("type") == "vulnerability":
            self.stats["vulnerabilities"] += 1
            
            # Update vulnerability types
            vuln_types = result["vulnerability"].get("potential_vulnerabilities", [])
            for vuln_type in vuln_types:
                if vuln_type in self.vulnerability_types:
                    self.vulnerability_types[vuln_type] += 1
                else:
                    self.vulnerability_types[vuln_type] = 1
        
        # Update target statistics
        target = result.get("target", "unknown")
        if target not in self.target_stats:
            self.target_stats[target] = {
                "total": 0,
                "success": 0,
                "fail": 0,
                "vulnerabilities": 0
            }
        
        self.target_stats[target]["total"] += 1
        if result.get("success", False):
            self.target_stats[target]["success"] += 1
        else:
            self.target_stats[target]["fail"] += 1
            
        if result.get("vulnerability") and result["vulnerability"].get("type") == "vulnerability":
            self.target_stats[target]["vulnerabilities"] += 1
        
        # Update time statistics
        exec_time = result.get("execution_time", 0)
        self.stats["total_execution_time"] += exec_time
        
        if not self.stats["start_time"] or result.get("timestamp", 0) < self.stats["start_time"]:
            self.stats["start_time"] = result.get("timestamp", 0)
            
        if not self.stats["end_time"] or result.get("timestamp", 0) > self.stats["end_time"]:
            self.stats["end_time"] = result.get("timestamp", 0)
            
        # Update average time
        if self.stats["total_tests"] > 0:
            self.stats["average_execution_time"] = self.stats["total_execution_time"] / self.stats["total_tests"]
    
    def get_stats(self) -> Dict[str, Any]:
        """Return test statistics"""
        return self.stats
    
    def get_vulnerability_summary(self) -> Dict[str, int]:
        """Return vulnerability types and counts"""
        return self.vulnerability_types
    
    def get_target_summary(self) -> Dict[str, Dict[str, int]]:
        """Return test results by target components"""
        return self.target_stats
    
    def get_timeline_data(self) -> List[Dict[str, Any]]:
        """Return data for timeline chart"""
        timeline = []
        for result in sorted(self.results, key=lambda x: x.get("timestamp", 0)):
            timeline.append({
                "timestamp": result.get("timestamp", 0),
                "test_id": result.get("test_id", "unknown"),
                "target": result.get("target", "unknown"),
                "success": result.get("success", False),
                "anomaly": result.get("anomaly_detected", False),
                "execution_time": result.get("execution_time", 0)
            })
        return timeline
    
    def get_vulnerabilities(self) -> List[Dict[str, Any]]:
        """Return all found security vulnerabilities"""
        vulnerabilities = []
        for result in self.results:
            if result.get("vulnerability") and result["vulnerability"].get("type") == "vulnerability":
                vulnerabilities.append({
                    "test_id": result.get("test_id", "unknown"),
                    "target": result.get("target", "unknown"),
                    "timestamp": result.get("timestamp", 0),
                    "vulnerability": result.get("vulnerability", {})
                })
        return vulnerabilities

class DashboardGenerator:
    """Class that generates dashboards for fuzzing results"""
    
    def __init__(self, static_folder: str = "static"):
        """
        Initialize dashboard generator
        
        Args:
            static_folder: Folder containing static files
        """
        self.static_folder = static_folder
        self.test_data = TestResultsData()
        self.report_template = os.path.join("templates", "dashboard.html")
        logger.info("Dashboard generator initialized")
    
    def add_result(self, result: Dict[str, Any]):
        """Add test result and update dashboard"""
        self.test_data.add_result(result)
    
    def add_results(self, results: List[Dict[str, Any]]):
        """Add multiple test results"""
        for result in results:
            self.add_result(result)
        logger.info(f"Added {len(results)} results to dashboard")
    
    def get_dashboard_data(self) -> Dict[str, Any]:
        """Return all data for dashboard"""
        return {
            "stats": self.test_data.get_stats(),
            "vulnerability_summary": self.test_data.get_vulnerability_summary(),
            "target_summary": self.test_data.get_target_summary(),
            "timeline": self.test_data.get_timeline_data(),
            "vulnerabilities": self.test_data.get_vulnerabilities(),
            "last_updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
    
    def generate_html_report(self, output_path: str) -> bool:
        """
        Generate HTML report and save to the specified path
        
        Args:
            output_path: Path to save the HTML report
            
        Returns:
            True if successful, False otherwise
        """
        try:
            if not os.path.exists(self.report_template):
                logger.error(f"Report template not found: {self.report_template}")
                return False
            
            # Read template file
            with open(self.report_template, 'r') as f:
                template = f.read()
            
            # Inject data (simple text replacement)
            dashboard_data = self.get_dashboard_data()
            json_data = json.dumps(dashboard_data)
            
            # Inject as JavaScript data
            report_html = template.replace('var dashboardData = {};', f'var dashboardData = {json_data};')
            
            # Save report
            with open(output_path, 'w') as f:
                f.write(report_html)
            
            logger.info(f"HTML report generated: {output_path}")
            return True
            
        except Exception as e:
            logger.error(f"Error generating HTML report: {e}")
            return False
    
    def export_json_data(self, output_path: str) -> bool:
        """
        Export dashboard data to JSON format
        
        Args:
            output_path: Path to save the JSON file
            
        Returns:
            True if successful, False otherwise
        """
        try:
            with open(output_path, 'w') as f:
                json.dump(self.get_dashboard_data(), f, indent=2)
            logger.info(f"Dashboard data exported to JSON: {output_path}")
            return True
        except Exception as e:
            logger.error(f"Error exporting dashboard data: {e}")
            return False