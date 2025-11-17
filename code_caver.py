# Built-in imports
import sys
import argparse
import json
import csv
import logging
import os
from typing import Optional, Tuple, List, Dict, Set
from dataclasses import dataclass, asdict, field
from datetime import datetime
from enum import IntEnum
from pathlib import Path

# Third party libraries
import pykd


# Configuration constants
MEMORY_SCAN_INCREMENT = 0xA  # Increment size for memory scanning
MEMORY_CHUNK_SIZE = 0x100  # Size of memory chunks to read (L100 in dd command)
CAVE_CHECK_DWORDS = 4  # Number of DWORDs to check for cave analysis
BYTES_PER_DWORD = 4  # Bytes per DWORD
DEFAULT_CONFIG_FILE = "code_caver.config"


class CaveQuality(IntEnum):
    """Quality rating for code caves based on size and alignment."""
    POOR = 1        # < 32 bytes or misaligned
    FAIR = 2        # 32-99 bytes
    GOOD = 3        # 100-255 bytes
    EXCELLENT = 4   # 256-511 bytes
    OUTSTANDING = 5 # >= 512 bytes


PROTECTION_FLAGS = {
    0x01: "PAGE_NOACCESS",
    0x02: "PAGE_READONLY",
    0x04: "PAGE_READWRITE",
    0x08: "PAGE_WRITECOPY",
    0x10: "PAGE_EXECUTE",
    0x20: "PAGE_EXECUTE_READ",
    0x40: "PAGE_EXECUTE_READWRITE",
    0x80: "PAGE_EXECUTE_WRITECOPY",
    0x100: "PAGE_GUARD",
    0x200: "PAGE_NOCACHE",
    0x400: "PAGE_WRITECOMBINE",
}


# Protection constants indicating executable memory
EXEC_PROTECTION_FLAGS = [
    0x10,  # PAGE_EXECUTE
    0x20,  # PAGE_EXECUTE_READ
    0x40,  # PAGE_EXECUTE_READWRITE
    0x80,  # PAGE_EXECUTE_WRITECOPY
]


@dataclass
class CodeCave:
    """Represents a discovered code cave in memory."""
    address: str
    size: int
    protection: str
    protection_value: int
    end_address: str
    quality: CaveQuality = CaveQuality.POOR
    alignment: int = 1
    module_name: Optional[str] = None
    offset_in_module: Optional[int] = None

    def calculate_quality(self, preferred_alignment: int = 16) -> CaveQuality:
        """Calculate quality rating based on size and alignment."""
        # Penalize for poor alignment
        if self.size < 32 or (self.alignment < preferred_alignment):
            return CaveQuality.POOR
        elif self.size < 100:
            return CaveQuality.FAIR
        elif self.size < 256:
            return CaveQuality.GOOD
        elif self.size < 512:
            return CaveQuality.EXCELLENT
        else:
            return CaveQuality.OUTSTANDING

    def is_aligned(self, alignment: int) -> bool:
        """Check if cave address is aligned to specified boundary."""
        try:
            addr_int = int(self.address, 16)
            return addr_int % alignment == 0
        except (ValueError, TypeError):
            return False


class ScanStatistics:
    """Tracks statistics during memory scanning."""
    def __init__(self):
        self.caves: List[CodeCave] = []
        self.total_bytes_scanned = 0
        self.scan_start_time = None
        self.scan_end_time = None
        self.errors_encountered = 0
        self.memory_read_failures = 0
        self.scan_start_address = None
        self.scan_end_address = None

    def add_cave(self, cave: CodeCave):
        """Add a discovered code cave to statistics."""
        self.caves.append(cave)

    def get_total_cave_size(self) -> int:
        """Calculate total size of all discovered caves."""
        return sum(cave.size for cave in self.caves)

    def get_largest_cave(self) -> Optional[CodeCave]:
        """Get the largest code cave found."""
        return max(self.caves, key=lambda c: c.size) if self.caves else None

    def get_scan_duration(self) -> float:
        """Get scan duration in seconds."""
        if self.scan_start_time and self.scan_end_time:
            return (self.scan_end_time - self.scan_start_time).total_seconds()
        return 0.0

    def get_caves_by_quality(self, quality: CaveQuality) -> List[CodeCave]:
        """Get all caves with specific quality rating."""
        return [c for c in self.caves if c.quality == quality]

    def get_quality_distribution(self) -> Dict[str, int]:
        """Get distribution of caves by quality."""
        dist = {q.name: 0 for q in CaveQuality}
        for cave in self.caves:
            dist[cave.quality.name] += 1
        return dist

    def print_summary(self):
        """Print a summary of scan results."""
        pykd.dprintln("\n" + "="*60)
        pykd.dprintln("                    SCAN SUMMARY")
        pykd.dprintln("="*60)
        pykd.dprintln(f"Total code caves found: {len(self.caves)}")
        pykd.dprintln(f"Total cave size: {self.get_total_cave_size()} bytes ({self.get_total_cave_size() / 1024:.2f} KB)")

        largest = self.get_largest_cave()
        if largest:
            pykd.dprintln(f"Largest cave: {largest.size} bytes at 0x{largest.address}")

        if self.caves:
            avg_size = self.get_total_cave_size() / len(self.caves)
            pykd.dprintln(f"Average cave size: {avg_size:.2f} bytes")

        # Quality distribution
        quality_dist = self.get_quality_distribution()
        pykd.dprintln("\nQuality Distribution:")
        for quality_name, count in quality_dist.items():
            if count > 0:
                pykd.dprintln(f"  {quality_name}: {count}")

        duration = self.get_scan_duration()
        if duration > 0:
            pykd.dprintln(f"\nScan duration: {duration:.2f} seconds")

        if self.errors_encountered > 0:
            pykd.dprintln(f"Errors encountered: {self.errors_encountered}")
        if self.memory_read_failures > 0:
            pykd.dprintln(f"Memory read failures: {self.memory_read_failures}")

        pykd.dprintln("="*60)

    def export_json(self, filename: str):
        """Export results to JSON file."""
        data = {
            "scan_info": {
                "scan_time": self.scan_start_time.isoformat() if self.scan_start_time else None,
                "duration_seconds": self.get_scan_duration(),
                "start_address": hex(self.scan_start_address) if self.scan_start_address else None,
                "end_address": hex(self.scan_end_address) if self.scan_end_address else None,
                "errors_encountered": self.errors_encountered,
                "memory_read_failures": self.memory_read_failures,
            },
            "summary": {
                "total_caves": len(self.caves),
                "total_size": self.get_total_cave_size(),
                "average_size": self.get_total_cave_size() / len(self.caves) if self.caves else 0,
                "largest_cave_size": self.get_largest_cave().size if self.get_largest_cave() else 0,
                "quality_distribution": self.get_quality_distribution(),
            },
            "caves": [asdict(cave) for cave in self.caves]
        }
        try:
            with open(filename, 'w') as f:
                json.dump(data, f, indent=2)
            pykd.dprintln(f"[+] Results exported to {filename}")
        except Exception as e:
            pykd.dprintln(f"[!] Failed to export to JSON: {e}")
            logging.error(f"JSON export failed: {e}")

    def export_csv(self, filename: str):
        """Export results to CSV file."""
        try:
            with open(filename, 'w', newline='') as f:
                if self.caves:
                    fieldnames = ['address', 'size', 'protection', 'protection_value',
                                  'end_address', 'quality', 'alignment', 'module_name', 'offset_in_module']
                    writer = csv.DictWriter(f, fieldnames=fieldnames)
                    writer.writeheader()
                    for cave in self.caves:
                        row = asdict(cave)
                        row['quality'] = cave.quality.name
                        writer.writerow(row)
            pykd.dprintln(f"[+] Results exported to {filename}")
        except Exception as e:
            pykd.dprintln(f"[!] Failed to export to CSV: {e}")
            logging.error(f"CSV export failed: {e}")

    def export_html(self, filename: str):
        """Export results to HTML report."""
        try:
            html_content = self._generate_html_report()
            with open(filename, 'w') as f:
                f.write(html_content)
            pykd.dprintln(f"[+] HTML report exported to {filename}")
        except Exception as e:
            pykd.dprintln(f"[!] Failed to export to HTML: {e}")
            logging.error(f"HTML export failed: {e}")

    def _generate_html_report(self) -> str:
        """Generate HTML report content."""
        quality_dist = self.get_quality_distribution()
        largest = self.get_largest_cave()

        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Code Cave Scan Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background-color: #f5f5f5; }}
        .header {{ background-color: #2c3e50; color: white; padding: 20px; border-radius: 5px; }}
        .summary {{ background-color: white; padding: 20px; margin: 20px 0; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin: 20px 0; }}
        .stat-card {{ background-color: #3498db; color: white; padding: 15px; border-radius: 5px; text-align: center; }}
        .stat-card h3 {{ margin: 0; font-size: 2em; }}
        .stat-card p {{ margin: 5px 0 0 0; }}
        table {{ width: 100%; border-collapse: collapse; background-color: white; margin: 20px 0; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        th {{ background-color: #34495e; color: white; padding: 12px; text-align: left; }}
        td {{ padding: 10px; border-bottom: 1px solid #ddd; }}
        tr:hover {{ background-color: #f5f5f5; }}
        .quality-OUTSTANDING {{ color: #27ae60; font-weight: bold; }}
        .quality-EXCELLENT {{ color: #2ecc71; font-weight: bold; }}
        .quality-GOOD {{ color: #3498db; }}
        .quality-FAIR {{ color: #f39c12; }}
        .quality-POOR {{ color: #e74c3c; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Code Cave Scanner Report</h1>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>

    <div class="summary">
        <h2>Scan Information</h2>
        <p><strong>Scan Range:</strong> {hex(self.scan_start_address) if self.scan_start_address else 'N/A'} - {hex(self.scan_end_address) if self.scan_end_address else 'N/A'}</p>
        <p><strong>Duration:</strong> {self.get_scan_duration():.2f} seconds</p>
        <p><strong>Scan Time:</strong> {self.scan_start_time.strftime('%Y-%m-%d %H:%M:%S') if self.scan_start_time else 'N/A'}</p>
    </div>

    <div class="stats">
        <div class="stat-card">
            <h3>{len(self.caves)}</h3>
            <p>Total Caves Found</p>
        </div>
        <div class="stat-card">
            <h3>{self.get_total_cave_size()}</h3>
            <p>Total Bytes ({self.get_total_cave_size() / 1024:.2f} KB)</p>
        </div>
        <div class="stat-card">
            <h3>{largest.size if largest else 0}</h3>
            <p>Largest Cave (bytes)</p>
        </div>
        <div class="stat-card">
            <h3>{self.get_total_cave_size() / len(self.caves) if self.caves else 0:.0f}</h3>
            <p>Average Size (bytes)</p>
        </div>
    </div>

    <div class="summary">
        <h2>Quality Distribution</h2>
        <ul>
"""
        for quality_name, count in quality_dist.items():
            if count > 0:
                html += f'            <li class="quality-{quality_name}"><strong>{quality_name}:</strong> {count} caves</li>\n'

        html += """        </ul>
    </div>

    <div class="summary">
        <h2>Discovered Code Caves</h2>
        <table>
            <thead>
                <tr>
                    <th>#</th>
                    <th>Address</th>
                    <th>Size (bytes)</th>
                    <th>Protection</th>
                    <th>Quality</th>
                    <th>Alignment</th>
                    <th>Module</th>
                </tr>
            </thead>
            <tbody>
"""

        for idx, cave in enumerate(self.caves, 1):
            html += f"""                <tr>
                    <td>{idx}</td>
                    <td>0x{cave.address}</td>
                    <td>{cave.size}</td>
                    <td>{cave.protection}</td>
                    <td class="quality-{cave.quality.name}">{cave.quality.name}</td>
                    <td>{cave.alignment} bytes</td>
                    <td>{cave.module_name or 'N/A'}</td>
                </tr>
"""

        html += """            </tbody>
        </table>
    </div>
</body>
</html>"""
        return html


def setup_logging(log_file: Optional[str] = None, verbose: bool = True):
    """
    Setup logging configuration.

    Args:
        log_file: Optional log file path
        verbose: Whether to use DEBUG level (True) or INFO level (False)
    """
    log_level = logging.DEBUG if verbose else logging.INFO
    handlers = []

    if log_file:
        handlers.append(logging.FileHandler(log_file))

    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(levelname)s - %(message)s',
        handlers=handlers
    )


def load_config(config_file: str) -> Dict:
    """
    Load configuration from JSON file.

    Args:
        config_file: Path to configuration file

    Returns:
        Dictionary of configuration options
    """
    default_config = {
        "min_size": 0,
        "alignment": 1,
        "protection_flags": None,
        "exclude_ranges": [],
        "include_only_ranges": [],
    }

    if not os.path.exists(config_file):
        return default_config

    try:
        with open(config_file, 'r') as f:
            user_config = json.load(f)
            default_config.update(user_config)
            logging.info(f"Loaded configuration from {config_file}")
            return default_config
    except Exception as e:
        pykd.dprintln(f"[!] Failed to load config file: {e}")
        logging.error(f"Config load failed: {e}")
        return default_config


def is_address_in_ranges(address: int, ranges: List[Tuple[int, int]]) -> bool:
    """
    Check if an address falls within any of the specified ranges.

    Args:
        address: Address to check
        ranges: List of (start, end) tuples

    Returns:
        True if address is in any range
    """
    for start, end in ranges:
        if start <= address <= end:
            return True
    return False


def calculate_alignment(address_str: str) -> int:
    """
    Calculate the alignment of an address.

    Args:
        address_str: Hexadecimal address string

    Returns:
        Alignment in bytes (1, 2, 4, 8, 16, etc.)
    """
    try:
        addr = int(address_str, 16)
        if addr == 0:
            return 1

        # Check common alignments
        for alignment in [4096, 256, 128, 64, 32, 16, 8, 4, 2]:
            if addr % alignment == 0:
                return alignment
        return 1
    except (ValueError, TypeError):
        return 1


def get_module_name_for_address(address: int) -> Optional[str]:
    """
    Try to determine which module contains the given address.

    Args:
        address: Memory address

    Returns:
        Module name or None if not found
    """
    try:
        output = run("lm")
        if not output:
            return None

        for line in output.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                try:
                    start = int(parts[0], 16)
                    end = int(parts[1], 16)
                    module = parts[2]
                    if start <= address <= end:
                        return module
                except (ValueError, IndexError):
                    continue
        return None
    except Exception as e:
        logging.debug(f"Failed to get module name for {hex(address)}: {e}")
        return None


def print_welcome_message():
    pykd.dprintln(
        """
==================================================
      Code Cave Scanner by nop - Enhanced
==================================================
        -> https://nop-blog.tech/
        -> https://github.com/nop-tech/
        -> https://twitter.com/thenopcode
==================================================
"""
    )


def get_module_range(module_name: str, verbose: bool = True) -> Tuple[Optional[int], Optional[int]]:
    """
    Retrieves the start and end addresses of a given module.

    Args:
        module_name: Name of the module to search for
        verbose: Whether to print status messages

    Returns:
        Tuple of (start_address, end_address) or (None, None) if module not found
    """
    if verbose:
        pykd.dprintln(f"[*] Searching for module '{module_name}' range")

    output = run(f"lm m {module_name}")
    if not output:
        if verbose:
            pykd.dprintln(f"[!] Failed to execute module search command")
        return None, None

    if "start" in output and "end" in output:
        try:
            lines = output.splitlines()
            for line in lines:
                if module_name in line:
                    parts = line.split()
                    if len(parts) >= 2:
                        start, end = int(parts[0], 16), int(parts[1], 16)
                        if verbose:
                            pykd.dprintln(f"|-> From {hex(start)} to {hex(end)}")
                        return start, end
        except (IndexError, ValueError) as e:
            if verbose:
                pykd.dprintln(f"[!] Failed to parse module address range: {e}")
    else:
        if verbose:
            pykd.dprintln(f"[!] Module '{module_name}' not found.")
    return None, None


def run(cmd: str) -> str:
    """Executes a debugger command and returns its output."""
    try:
        return pykd.dbgCommand(cmd)
    except Exception as e:
        pykd.dprintln(f"[!] Error executing '{cmd}': {e}")
        return ""


def analyze_cave(start_addr: str, verbose: bool = True) -> Tuple[int, int]:
    """
    Analyzes a memory region to locate a code cave starting from a given address.

    This function searches for a contiguous empty memory region, or code cave,
    starting from `start_addr`. It iterates through memory in 4-byte increments,
    stopping when non-zero data is detected, and rewinds to the last empty region
    to set the end address of the identified code cave.

    Args:
        start_addr: The starting memory address (hexadecimal string) from which
            to search for a code cave.
        verbose: Whether to print status messages

    Returns:
        Tuple of (end_address, cave_size) in bytes
    """
    counter = 0  # Used to move through the memory region
    empty_pattern = "00000000 00000000 00000000 00000000"

    while True:
        # Read the memory region, moving through it in 4-byte increments
        output = run(f"dd ({start_addr} + {BYTES_PER_DWORD} * 0n{counter}) L{CAVE_CHECK_DWORDS}")
        if not output:
            # Failed to read memory, stop here
            break

        counter += 1

        # Check if memory region contains data
        if empty_pattern not in output:
            # Rewind to the last empty region to set the end address of the code cave
            output = run(f"dd ({start_addr} + {BYTES_PER_DWORD} * 0n{counter - 1}) L{CAVE_CHECK_DWORDS}")
            if output and output.split():
                try:
                    end_address = int(output.split()[0], 16)
                except (ValueError, IndexError):
                    # If we can't parse, use the calculated address
                    start_int = int(start_addr, 16) if isinstance(start_addr, str) else start_addr
                    end_address = start_int + (counter * BYTES_PER_DWORD)
            else:
                # Fallback calculation
                start_int = int(start_addr, 16) if isinstance(start_addr, str) else start_addr
                end_address = start_int + (counter * BYTES_PER_DWORD)
            break

    # Calculate the code cave size using the counter
    code_cave_size = counter * BYTES_PER_DWORD * CAVE_CHECK_DWORDS
    if verbose:
        pykd.dprintln(f"|-> {code_cave_size} bytes")
    return end_address, code_cave_size


def get_protection(addr: str) -> int:
    """
    Retrieves the memory protection level for a specified address.

    This function executes a debugger command to check the memory protection of
    the given address. If successful, it parses the protection flag from the output
    and converts it to an integer. If the command fails or the output cannot be parsed,
    the function returns 0.

    Args:
        addr (str): The memory address to check, given as a hexadecimal string.

    Returns:
        int: The protection level as a hexadecimal integer, or 0 if the protection
        level cannot be determined.
    """
    output = run(f"!vprot {addr}")
    if "Protect:" not in output:
        pykd.dprintln(f"[!] Failed to determine protection for {addr}")
        return 0

    try:
        protection_hex = output.split("Protect:           ")[1].split()[0]
        return int(protection_hex, 16)
    except (IndexError, ValueError) as e:
        pykd.dprintln(f"[!] Error parsing protection for {addr}: {e}")
        return 0


def analyze_memory_chunk(
    output: str,
    stats: ScanStatistics,
    protection_filter: Optional[List[int]] = None,
    min_size: int = 0,
    required_alignment: int = 1,
    exclude_ranges: Optional[List[Tuple[int, int]]] = None,
    include_only_ranges: Optional[List[Tuple[int, int]]] = None,
    verbose: bool = True
) -> Optional[int]:
    """
    Analyzes a memory chunk for empty executable regions, identifying potential code caves.

    This function examines the provided memory output for empty regions,
    indicating possible code caves. If an empty, executable region is detected,
    it analyzes the cave and adds it to statistics.

    Args:
        output: The memory content output to analyze, formatted as a string with
            hexadecimal address values.
        stats: Statistics tracker to record discovered caves
        protection_filter: List of protection flags to filter by (default: EXEC_PROTECTION_FLAGS)
        min_size: Minimum cave size in bytes to report
        required_alignment: Required address alignment in bytes
        exclude_ranges: List of (start, end) address ranges to exclude
        include_only_ranges: List of (start, end) address ranges to include (exclusive with exclude)
        verbose: Whether to print status messages

    Returns:
        The end address of the last found cave, or None if no cave found
    """
    if protection_filter is None:
        protection_filter = EXEC_PROTECTION_FLAGS

    if exclude_ranges is None:
        exclude_ranges = []

    last_end_address = None
    empty_pattern = "00000000 00000000 00000000 00000000"

    for line in output.splitlines():
        # Check if the region is empty
        if empty_pattern in line:
            parts = line.split()
            if not parts:
                continue

            addr = parts[0]

            try:
                addr_int = int(addr, 16)

                # Check if address should be excluded
                if exclude_ranges and is_address_in_ranges(addr_int, exclude_ranges):
                    logging.debug(f"Skipping excluded address: {addr}")
                    continue

                # Check if address is in include-only ranges
                if include_only_ranges and not is_address_in_ranges(addr_int, include_only_ranges):
                    logging.debug(f"Skipping address not in include range: {addr}")
                    continue

            except (ValueError, TypeError):
                logging.warning(f"Invalid address format: {addr}")
                stats.errors_encountered += 1
                continue

            protection = get_protection(addr)

            if protection in protection_filter:
                try:
                    end_address, cave_size = analyze_cave(start_addr=addr, verbose=verbose)

                    # Calculate alignment
                    alignment = calculate_alignment(addr)

                    # Check alignment requirement
                    if alignment < required_alignment:
                        logging.debug(f"Cave at {addr} doesn't meet alignment requirement ({alignment} < {required_alignment})")
                        continue

                    # Only record if it meets minimum size requirement
                    if cave_size >= min_size:
                        # Get module information
                        module_name = get_module_name_for_address(addr_int)
                        offset_in_module = None

                        if module_name:
                            # Try to calculate offset within module
                            module_start, _ = get_module_range(module_name, verbose=False)
                            if module_start:
                                offset_in_module = addr_int - module_start

                        cave = CodeCave(
                            address=addr,
                            size=cave_size,
                            protection=PROTECTION_FLAGS.get(protection, "UNKNOWN"),
                            protection_value=protection,
                            end_address=hex(end_address),
                            alignment=alignment,
                            module_name=module_name,
                            offset_in_module=offset_in_module
                        )

                        # Calculate quality rating
                        cave.quality = cave.calculate_quality(required_alignment)

                        stats.add_cave(cave)

                        if verbose:
                            pykd.dprintln(
                                f"\n[+] 0x{addr} - {PROTECTION_FLAGS.get(protection)} ({hex(protection)}) "
                                f"| Quality: {cave.quality.name} | Alignment: {alignment}"
                            )

                        last_end_address = end_address

                except Exception as e:
                    logging.error(f"Error analyzing cave at {addr}: {e}")
                    stats.errors_encountered += 1

    return last_end_address


def scan_memory_range(
    start: int,
    end: int,
    stats: ScanStatistics,
    protection_filter: Optional[List[int]] = None,
    min_size: int = 0,
    required_alignment: int = 1,
    exclude_ranges: Optional[List[Tuple[int, int]]] = None,
    include_only_ranges: Optional[List[Tuple[int, int]]] = None,
    verbose: bool = True,
    show_progress: bool = True
) -> None:
    """
    Scans a specified memory range to locate code caves, analyzing memory in chunks.

    This function iterates over a memory address range from `start` to `end` in increments,
    searching for executable memory regions that are empty (code caves). Uses an iterative
    approach to avoid stack overflow issues with large memory ranges.

    Args:
        start: The starting address of the memory range to scan
        end: The ending address of the memory range to scan
        stats: Statistics tracker to record discovered caves
        protection_filter: List of protection flags to filter by (default: EXEC_PROTECTION_FLAGS)
        min_size: Minimum cave size in bytes to report
        required_alignment: Required address alignment in bytes
        exclude_ranges: List of (start, end) address ranges to exclude
        include_only_ranges: List of (start, end) address ranges to include
        verbose: Whether to print detailed status messages
        show_progress: Whether to show progress indicators
    """
    if protection_filter is None:
        protection_filter = EXEC_PROTECTION_FLAGS

    stats.scan_start_time = datetime.now()
    stats.scan_start_address = start
    stats.scan_end_address = end

    total_range = end - start
    address = start
    progress_interval = max(total_range // 20, 0x1000)  # Show progress every ~5%
    next_progress = start + progress_interval

    logging.info(f"Starting scan from {hex(start)} to {hex(end)}")

    while address < end:
        # Show progress indicator
        if show_progress and address >= next_progress:
            percent = ((address - start) / total_range) * 100
            pykd.dprintln(f"[*] Scanning... {percent:.1f}% (0x{address:x})")
            logging.info(f"Scan progress: {percent:.1f}%")
            next_progress += progress_interval

        # Read and analyze memory chunk
        try:
            output = run(f"dd {hex(address)} L{hex(MEMORY_CHUNK_SIZE)}")
            if output:
                last_end = analyze_memory_chunk(
                    output=output,
                    stats=stats,
                    protection_filter=protection_filter,
                    min_size=min_size,
                    required_alignment=required_alignment,
                    exclude_ranges=exclude_ranges,
                    include_only_ranges=include_only_ranges,
                    verbose=verbose
                )

                # If we found a cave, skip past it to avoid re-scanning
                if last_end and last_end > address:
                    address = last_end
                else:
                    address += MEMORY_SCAN_INCREMENT
            else:
                # Failed to read memory, move to next chunk
                stats.memory_read_failures += 1
                logging.debug(f"Memory read failed at {hex(address)}")
                address += MEMORY_SCAN_INCREMENT

        except Exception as e:
            logging.error(f"Error scanning at {hex(address)}: {e}")
            stats.errors_encountered += 1
            address += MEMORY_SCAN_INCREMENT

    stats.scan_end_time = datetime.now()
    logging.info(f"Scan completed. Found {len(stats.caves)} caves in {stats.get_scan_duration():.2f} seconds")


def parse_protection_flags(flags_str: str) -> List[int]:
    """
    Parse protection flags from command-line string.

    Args:
        flags_str: Comma-separated list of protection flag hex values (e.g., "0x20,0x40")

    Returns:
        List of integer protection flag values
    """
    try:
        return [int(flag.strip(), 16) for flag in flags_str.split(',')]
    except ValueError as e:
        pykd.dprintln(f"[!] Invalid protection flag format: {e}")
        return EXEC_PROTECTION_FLAGS


def parse_address_ranges(ranges_str: str) -> List[Tuple[int, int]]:
    """
    Parse address ranges from string format.

    Args:
        ranges_str: Comma-separated list of ranges (e.g., "0x1000-0x2000,0x3000-0x4000")

    Returns:
        List of (start, end) tuples
    """
    ranges = []
    try:
        for range_str in ranges_str.split(','):
            range_str = range_str.strip()
            if '-' in range_str:
                start_str, end_str = range_str.split('-')
                start = int(start_str.strip(), 16)
                end = int(end_str.strip(), 16)
                ranges.append((start, end))
        return ranges
    except (ValueError, IndexError) as e:
        pykd.dprintln(f"[!] Invalid range format: {e}")
        return []


def main():
    parser = argparse.ArgumentParser(
        prog="code_caver",
        add_help=True,
        description="Code Cave Scanner for loaded modules/binary - Enhanced Edition",
        epilog="Example: !py code_caver.py kernel32 --min-size 100 --alignment 16 --export-html report.html"
    )
    parser.add_argument(
        "module_or_start",
        metavar="module_or_start",
        type=str,
        help="Enter module name or start address",
    )
    parser.add_argument(
        "end",
        metavar="endvalue",
        type=str,
        nargs="?",
        help="End address (if start is specified)",
    )
    parser.add_argument(
        "--min-size",
        type=int,
        default=0,
        help="Minimum code cave size in bytes to report (default: 0)",
    )
    parser.add_argument(
        "--alignment",
        type=int,
        default=1,
        help="Required address alignment in bytes (default: 1)",
    )
    parser.add_argument(
        "--export-json",
        type=str,
        metavar="FILE",
        help="Export results to JSON file",
    )
    parser.add_argument(
        "--export-csv",
        type=str,
        metavar="FILE",
        help="Export results to CSV file",
    )
    parser.add_argument(
        "--export-html",
        type=str,
        metavar="FILE",
        help="Export results to HTML report",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress detailed output, show only summary",
    )
    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="Disable progress indicators",
    )
    parser.add_argument(
        "--protection",
        type=str,
        metavar="FLAGS",
        help="Comma-separated protection flags to scan for (e.g., '0x20,0x40')",
    )
    parser.add_argument(
        "--exclude",
        type=str,
        metavar="RANGES",
        help="Exclude address ranges (e.g., '0x1000-0x2000,0x3000-0x4000')",
    )
    parser.add_argument(
        "--include-only",
        type=str,
        metavar="RANGES",
        help="Include only specific address ranges (e.g., '0x1000-0x2000')",
    )
    parser.add_argument(
        "--config",
        type=str,
        metavar="FILE",
        default=DEFAULT_CONFIG_FILE,
        help=f"Load configuration from JSON file (default: {DEFAULT_CONFIG_FILE})",
    )
    parser.add_argument(
        "--log",
        type=str,
        metavar="FILE",
        help="Log output to file",
    )
    parser.add_argument(
        "--min-quality",
        type=str,
        choices=[q.name for q in CaveQuality],
        help="Minimum quality rating to report (POOR, FAIR, GOOD, EXCELLENT, OUTSTANDING)",
    )

    args = parser.parse_args()

    # Setup logging
    setup_logging(log_file=args.log, verbose=not args.quiet)

    # Load configuration file if it exists
    config = {}
    if os.path.exists(args.config):
        config = load_config(args.config)
        pykd.dprintln(f"[*] Loaded configuration from {args.config}")

    # Configure verbosity
    verbose = not args.quiet
    show_progress = not args.no_progress

    if verbose:
        print_welcome_message()

    # Parse protection filter
    protection_filter = None
    if args.protection:
        protection_filter = parse_protection_flags(args.protection)
    elif config.get("protection_flags"):
        protection_filter = config["protection_flags"]

    if protection_filter and verbose:
        pykd.dprintln(f"[*] Using custom protection filter: {[hex(p) for p in protection_filter]}")

    # Parse address ranges for exclusion/inclusion
    exclude_ranges = None
    if args.exclude:
        exclude_ranges = parse_address_ranges(args.exclude)
        if verbose and exclude_ranges:
            pykd.dprintln(f"[*] Excluding address ranges: {exclude_ranges}")

    include_only_ranges = None
    if args.include_only:
        include_only_ranges = parse_address_ranges(args.include_only)
        if verbose and include_only_ranges:
            pykd.dprintln(f"[*] Including only address ranges: {include_only_ranges}")

    # Get configuration values with CLI overrides
    min_size = args.min_size if args.min_size > 0 else config.get("min_size", 0)
    required_alignment = args.alignment if args.alignment > 1 else config.get("alignment", 1)

    # Determine if input is a module name or address range
    start = end = None
    if args.end is None:
        # If no end address, treat the first argument as a module name
        start, end = get_module_range(args.module_or_start, verbose=verbose)
    else:
        # Else, parse the start and end addresses from arguments
        try:
            start = int(args.module_or_start, 16)
            end = int(args.end, 16)
        except ValueError:
            pykd.dprintln("[!] Invalid address format. Use hexadecimal format (e.g., 0x12345678)")
            sys.exit(1)

    if start is None or end is None:
        pykd.dprintln("[!] Could not determine memory range to scan.")
        sys.exit(1)

    if start >= end:
        pykd.dprintln("[!] Invalid range: start address must be less than end address.")
        sys.exit(1)

    if verbose:
        pykd.dprintln(
            f"[*] Scanning for code caves within address range: {hex(start)} - {hex(end)}"
        )
        if min_size > 0:
            pykd.dprintln(f"[*] Minimum cave size filter: {min_size} bytes")
        if required_alignment > 1:
            pykd.dprintln(f"[*] Required alignment: {required_alignment} bytes")

    # Initialize statistics tracker
    stats = ScanStatistics()

    # Perform the scan
    try:
        scan_memory_range(
            start,
            end,
            stats,
            protection_filter=protection_filter,
            min_size=min_size,
            required_alignment=required_alignment,
            exclude_ranges=exclude_ranges,
            include_only_ranges=include_only_ranges,
            verbose=verbose,
            show_progress=show_progress
        )
    except Exception as e:
        pykd.dprintln(f"[!] Scan failed with error: {e}")
        logging.error(f"Scan failed: {e}")
        sys.exit(1)

    # Filter by quality if specified
    if args.min_quality:
        min_quality = CaveQuality[args.min_quality]
        filtered_caves = [c for c in stats.caves if c.quality >= min_quality]
        removed_count = len(stats.caves) - len(filtered_caves)
        stats.caves = filtered_caves
        if verbose and removed_count > 0:
            pykd.dprintln(f"[*] Filtered out {removed_count} caves below {args.min_quality} quality")

    # Print summary
    stats.print_summary()

    # Export results if requested
    if args.export_json:
        stats.export_json(args.export_json)

    if args.export_csv:
        stats.export_csv(args.export_csv)

    if args.export_html:
        stats.export_html(args.export_html)

    if verbose:
        pykd.dprintln("\n[+] Done")


if __name__ == "__main__":
    main()
