# MITRE ATT&CK Kill Chain Hierarchy Parser

This repository contains implementations to extract the MITRE ATT&CK kill chain hierarchy from the `enterprise-attack.json` STIX file and generate structured Markdown output.

## Available Implementations

### Python Version (`parse_attack.py`)
- **Requirements**: Python 3.7+
- **Dependencies**: Standard library only (json, sys, collections, typing)
- **Status**: ✅ Tested and working

### C# Version (`AttackParser.csproj`)
- **Requirements**: .NET 8.0 or later
- **Dependencies**: System.Text.Json (included in .NET)
- **Status**: ✅ Complete implementation

## Usage

### Python Version
```bash
python3 parse_attack.py ~/Downloads/enterprise-attack.json
```

### C# Version
```bash
# First, install .NET 8.0 SDK if not already installed
# On macOS: brew install --cask dotnet

# Build and run the project
dotnet build
dotnet run ~/Downloads/enterprise-attack.json
```

## Output Structure

Both implementations generate identical hierarchical Markdown with the following structure:

```markdown
# Enterprise ATT&CK Kill Chain Hierarchy

## TA0043 Reconnaissance
The adversary is trying to gather information they can use to plan future operations.

### T1589 Gather Victim Identity Information
Adversaries may gather information about the victim's identity that can be used during targeting.

#### T1589.001 Credentials
Adversaries may gather credentials that can be used during targeting.

#### T1589.002 Email Addresses
Adversaries may gather email addresses that can be used during targeting.
```

## Data Processing

Both implementations:
1. **Parse STIX Bundle**: Load and validate the enterprise-attack.json file
2. **Extract Objects**: Identify tactics (x-mitre-tactic) and attack-patterns
3. **Build Hierarchy**: 
   - Map techniques to tactics using `kill_chain_phases`
   - Map sub-techniques to parent techniques using ID patterns (T1234.001 → T1234)
4. **Generate Output**: Create structured Markdown following the kill chain order
5. **Filter Content**: Exclude deprecated and revoked techniques/tactics

## Statistics

From enterprise-attack.json (v17.1):
- **14 tactics** (TA0001-TA0043)
- **351 techniques** (T1001-T1656)
- **472 sub-techniques** (T1001.001-T1656.xxx)
- **245 tactic-technique relationships**
- **468 technique-subtechnique relationships**

## Output Files

- `enterprise_attack_hierarchy.md` - Complete hierarchical Markdown (~1.3MB, ~13k lines)

## Installation Notes

### For C# (.NET SDK)
```bash
# macOS
brew install --cask dotnet

# Ubuntu/Debian
wget https://packages.microsoft.com/config/ubuntu/22.04/packages-microsoft-prod.deb -O packages-microsoft-prod.deb
sudo dpkg -i packages-microsoft-prod.deb
sudo apt-get update && sudo apt-get install -y dotnet-sdk-8.0

# Windows
# Download from https://dotnet.microsoft.com/download
```

### For Python
```bash
# Python 3.7+ is required (uses standard library only)
python3 --version
```

## File Structure

```
.
├── README.md                           # This file
├── parse_attack.py                     # Python implementation
├── AttackParser.csproj                 # C# project file
├── Program.cs                          # C# main program and parser logic
├── Models.cs                           # C# STIX object models
└── enterprise_attack_hierarchy.md     # Generated output
```
