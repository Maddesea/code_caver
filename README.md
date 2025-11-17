# code_caver - Enhanced Edition

## Description
This script automates the tedious search process for code caves in library files and loaded modules.
It scans memory for empty executable regions and identifies caves with specific protection flags like PAGE_EXECUTE_READ (0x20) or PAGE_EXECUTE_READWRITE (0x40).

## Features

### Core Functionality
- **Automated Code Cave Detection**: Finds contiguous empty memory regions in executable sections
- **Module or Address Range Scanning**: Scan by module name or specify custom address ranges
- **Protection Flag Filtering**: Filter caves by memory protection attributes
- **Iterative Scanning**: Memory-efficient scanning algorithm prevents stack overflow on large ranges

### Advanced Features
- **Quality Scoring System**: Automatically rates caves from POOR to OUTSTANDING based on size and alignment
- **Alignment Filtering**: Filter caves by address alignment (1, 2, 4, 8, 16, etc. bytes)
- **HTML Report Generation**: Beautiful, interactive HTML reports with statistics and visualizations
- **Module Metadata**: Tracks which module each cave belongs to and its offset within the module
- **Range Exclusion/Inclusion**: Exclude or include specific memory address ranges
- **Configuration File Support**: Save your preferences in a JSON configuration file
- **Logging Support**: Log all operations to file for debugging and auditing
- **Progress Tracking**: Real-time progress indicators for long scans
- **Export Formats**: JSON, CSV, and HTML export options
- **Error Recovery**: Robust error handling with detailed error tracking
- **Quality Filtering**: Filter results by minimum quality rating

### Export Capabilities
- **JSON Export**: Structured data with full scan metadata
- **CSV Export**: Spreadsheet-compatible format for analysis
- **HTML Reports**: Professional reports with color-coded quality ratings and statistics

## Limitations
This script uses Python3 and Pykd to run within WinDbg. If you are unable to execute it inside WinDbg please consider using an older release; the preview version and the most recent version (10.0.22000.194 x86) are not working!

## Installation

If not already done, place pykd.dll in `C:\Program Files\Windows Kits\10\Debuggers\x86\winext` (the path varies depending on your OS and WinDbg version)

## Usage

### Basic Usage

1) Load Pykd inside WinDbg: `.load pykd`
2) Execute the script using one of these methods:

**Method 1: Scan by module name**
```
!py C:\Users\Admin\Desktop\code_caver.py <MODULE_NAME>
```

**Method 2: Scan by address range**
```
!py C:\Users\Admin\Desktop\code_caver.py <START_ADDRESS> <END_ADDRESS>
```

### Advanced Usage Examples

**Filter caves by minimum size (e.g., 100 bytes or larger)**
```
!py code_caver.py kernel32 --min-size 100
```

**Require 16-byte alignment**
```
!py code_caver.py kernel32 --alignment 16
```

**Filter by quality (only show GOOD or better)**
```
!py code_caver.py kernel32 --min-quality GOOD
```

**Export results to HTML report**
```
!py code_caver.py ntdll --export-html report.html
```

**Export results to JSON**
```
!py code_caver.py ntdll --export-json results.json
```

**Export results to CSV**
```
!py code_caver.py kernel32 --export-csv caves.csv
```

**Use custom protection flags (PAGE_EXECUTE_READ and PAGE_EXECUTE_READWRITE only)**
```
!py code_caver.py kernel32 --protection 0x20,0x40
```

**Exclude specific address ranges**
```
!py code_caver.py kernel32 --exclude 0x1000-0x2000,0x5000-0x6000
```

**Include only specific address ranges**
```
!py code_caver.py kernel32 --include-only 0x10000-0x20000
```

**Enable logging to file**
```
!py code_caver.py kernel32 --log scan.log
```

**Use configuration file**
```
!py code_caver.py kernel32 --config my_config.json
```

**Quiet mode with HTML report and logging**
```
!py code_caver.py kernel32 --quiet --export-html report.html --log scan.log
```

**Combine multiple advanced options**
```
!py code_caver.py kernel32 --min-size 100 --alignment 16 --min-quality GOOD --export-html report.html --log scan.log
```

### Command-Line Options

| Option | Description |
|--------|-------------|
| `module_or_start` | Module name or start address (required) |
| `end` | End address (required if start address is used) |
| `--min-size N` | Only report caves of N bytes or larger |
| `--alignment N` | Required address alignment in bytes (default: 1) |
| `--min-quality LEVEL` | Minimum quality rating (POOR, FAIR, GOOD, EXCELLENT, OUTSTANDING) |
| `--export-json FILE` | Export results to JSON file |
| `--export-csv FILE` | Export results to CSV file |
| `--export-html FILE` | Export results to HTML report |
| `--quiet` | Suppress detailed output, show only summary |
| `--no-progress` | Disable progress indicators |
| `--protection FLAGS` | Custom protection flags (comma-separated hex, e.g., '0x20,0x40') |
| `--exclude RANGES` | Exclude address ranges (e.g., '0x1000-0x2000,0x3000-0x4000') |
| `--include-only RANGES` | Include only specific address ranges |
| `--config FILE` | Load configuration from JSON file (default: code_caver.config) |
| `--log FILE` | Log output to file |

### Configuration File

Create a `code_caver.config` JSON file to store default settings:

```json
{
  "min_size": 100,
  "alignment": 16,
  "protection_flags": [32, 64],
  "exclude_ranges": [],
  "include_only_ranges": []
}
```

An example configuration file (`code_caver.config.example`) is provided in the repository.

### Quality Rating System

Code caves are automatically rated based on size and alignment:

| Rating | Criteria |
|--------|----------|
| **POOR** | < 32 bytes or misaligned |
| **FAIR** | 32-99 bytes |
| **GOOD** | 100-255 bytes |
| **EXCELLENT** | 256-511 bytes |
| **OUTSTANDING** | ≥ 512 bytes |

### Output Format

The enhanced version provides comprehensive statistics:
- Total number of code caves found
- Total size of all caves (in bytes and KB)
- Largest cave size and location
- Average cave size
- Quality distribution (breakdown by rating)
- Scan duration
- Error and failure counts
- Module information for each cave

## Protection Flags Reference

| Flag | Value | Description |
|------|-------|-------------|
| PAGE_EXECUTE | 0x10 | Execute access |
| PAGE_EXECUTE_READ | 0x20 | Execute and read access |
| PAGE_EXECUTE_READWRITE | 0x40 | Execute, read, and write access |
| PAGE_EXECUTE_WRITECOPY | 0x80 | Execute, read, and copy-on-write |

## Examples

![code_caver.png](images/code_caver.png)

Newer version:

![code_caver_2.png](images/code_caver_2.png)

## HTML Report Features

The HTML export generates a professional report with:
- Color-coded quality ratings
- Interactive statistics cards
- Sortable table of all discovered caves
- Module information and addresses
- Scan metadata and timing information
- Responsive design for easy viewing

## Use Cases

1. **Binary Exploitation**: Finding space for shellcode injection
2. **Malware Analysis**: Identifying potential injection points
3. **Reverse Engineering**: Understanding memory layout
4. **Security Research**: Analyzing binary protections
5. **CTF Challenges**: Solving binary exploitation challenges

## Advanced Workflows

### Workflow 1: High-Quality Caves Only
```bash
# Find only well-aligned, large caves
!py code_caver.py target.dll --min-size 200 --alignment 16 --min-quality EXCELLENT --export-html report.html
```

### Workflow 2: Targeted Scanning with Exclusions
```bash
# Scan specific module but exclude known problematic regions
!py code_caver.py ntdll --exclude 0x77000000-0x77010000 --log scan.log --export-json results.json
```

### Workflow 3: Audit Mode with Full Logging
```bash
# Comprehensive scan with full logging and all export formats
!py code_caver.py kernel32 --log full_audit.log --export-json data.json --export-csv data.csv --export-html report.html
```

## Troubleshooting

### No caves found
- Try lowering `--min-size` threshold
- Check if the module is loaded with `lm`
- Verify memory permissions with `!vprot`

### Scan is slow
- Use `--no-progress` to disable progress output
- Increase scan increment in source code (advanced users)
- Use `--exclude` to skip known empty regions

### Configuration file not loading
- Ensure file is named `code_caver.config` or specify with `--config`
- Validate JSON syntax
- Check file is in the same directory as the script

## Credits

- Original author: [nop](https://nop-blog.tech/)
- Contributor: [n3rada](https://github.com/n3rada) for the improved code!
- Enhanced edition with advanced features and quality-of-life improvements

## Links

- Website: https://nop-blog.tech/
- GitHub: https://github.com/nop-tech/
- Twitter: https://twitter.com/thenopcode

## License

This project is licensed under the GNU General Public License v3.0 - see the LICENSE file for details.

## Changelog

### Version 2.0 (Enhanced Edition)
- Added quality scoring system (POOR to OUTSTANDING)
- Added alignment filtering and calculation
- Added HTML report generation with beautiful styling
- Added module metadata tracking
- Added range exclusion/inclusion support
- Added configuration file support
- Added comprehensive logging system
- Added quality-based filtering
- Added error recovery and tracking
- Enhanced statistics with quality distribution
- Improved error messages and validation
- Expanded export formats with more metadata
- Performance improvements and bug fixes

### Version 1.x
- Basic code cave scanning
- JSON and CSV export
- Progress indicators
- Module and address range scanning
