#!/usr/bin/env python3
"""
MITRE ATT&CK Kill Chain Hierarchy Parser
Extracts tactics, techniques, and sub-techniques from enterprise-attack.json
and generates hierarchical Markdown output.
"""

import json
import sys
from collections import defaultdict
from typing import Dict, List, Any

def load_attack_data(file_path: str) -> Dict[str, Any]:
    """Load and parse the enterprise-attack.json file."""
    print("Loading MITRE ATT&CK data...")
    with open(file_path, 'r', encoding='utf-8') as f:
        return json.load(f)

def extract_tactics(objects: List[Dict]) -> Dict[str, Dict[str, Any]]:
    """Extract tactics from STIX objects."""
    tactics = {}
    for obj in objects:
        if obj.get('type') == 'x-mitre-tactic':
            external_refs = obj.get('external_references', [])
            tactic_id = None
            for ref in external_refs:
                if ref.get('source_name') == 'mitre-attack':
                    tactic_id = ref.get('external_id')
                    break
            
            if tactic_id:
                tactics[tactic_id] = {
                    'id': tactic_id,
                    'name': obj.get('name', ''),
                    'description': obj.get('description', ''),
                    'stix_id': obj.get('id', ''),
                    'shortname': obj.get('x_mitre_shortname', '')
                }
    return tactics

def extract_techniques(objects: List[Dict]) -> tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """Extract techniques and sub-techniques from STIX objects."""
    techniques = {}
    subtechniques = {}
    
    for obj in objects:
        if obj.get('type') == 'attack-pattern':
            external_refs = obj.get('external_references', [])
            technique_id = None
            for ref in external_refs:
                if ref.get('source_name') == 'mitre-attack':
                    technique_id = ref.get('external_id')
                    break
            
            if technique_id:
                technique_data = {
                    'id': technique_id,
                    'name': obj.get('name', ''),
                    'description': obj.get('description', ''),
                    'stix_id': obj.get('id', ''),
                    'is_subtechnique': obj.get('x_mitre_is_subtechnique', False),
                    'deprecated': obj.get('x_mitre_deprecated', False),
                    'revoked': obj.get('revoked', False),
                    'kill_chain_phases': obj.get('kill_chain_phases', [])
                }
                
                if technique_data['is_subtechnique']:
                    subtechniques[technique_id] = technique_data
                else:
                    techniques[technique_id] = technique_data
    
    return techniques, subtechniques

def build_tactic_technique_mapping(objects: List[Dict], tactics: Dict, techniques: Dict) -> Dict[str, List[str]]:
    """Build mapping from tactics to techniques using kill_chain_phases."""
    tactic_techniques = defaultdict(list)
    
    # Create mapping of tactic shortname to tactic ID
    shortname_to_id = {}
    for tactic_id, tactic_data in tactics.items():
        shortname_to_id[tactic_data['shortname']] = tactic_id
    
    # Map techniques to tactics using kill_chain_phases
    for technique_id, technique_data in techniques.items():
        if technique_data.get('deprecated', False) or technique_data.get('revoked', False):
            continue
            
        kill_chain_phases = technique_data.get('kill_chain_phases', [])
        for phase in kill_chain_phases:
            if phase.get('kill_chain_name') == 'mitre-attack':
                phase_name = phase.get('phase_name', '')
                if phase_name in shortname_to_id:
                    tactic_id = shortname_to_id[phase_name]
                    if technique_id not in tactic_techniques[tactic_id]:
                        tactic_techniques[tactic_id].append(technique_id)
    
    return dict(tactic_techniques)

def build_technique_subtechnique_mapping(techniques: Dict, subtechniques: Dict) -> Dict[str, List[str]]:
    """Build mapping from techniques to sub-techniques."""
    technique_subtechniques = defaultdict(list)
    
    for sub_id, sub_data in subtechniques.items():
        if sub_data.get('deprecated', False) or sub_data.get('revoked', False):
            continue
            
        # Sub-technique IDs are in format T1234.001, parent is T1234
        if '.' in sub_id:
            parent_id = sub_id.split('.')[0]
            if parent_id in techniques:
                technique_subtechniques[parent_id].append(sub_id)
    
    return dict(technique_subtechniques)

def clean_description(description: str) -> str:
    """Clean up description text for better Markdown formatting."""
    # Remove excessive newlines and clean up formatting
    cleaned = description.strip()
    # Replace multiple spaces with single spaces
    cleaned = ' '.join(cleaned.split())
    # Add proper line breaks for paragraphs
    cleaned = cleaned.replace('. ', '.\n\n')
    return cleaned

def generate_markdown(tactics: Dict, techniques: Dict, subtechniques: Dict, 
                     tactic_techniques: Dict, technique_subtechniques: Dict) -> str:
    """Generate the hierarchical Markdown output."""
    
    md_lines = []
    
    # Document title
    md_lines.append("# Enterprise ATT&CK Kill Chain Hierarchy")
    md_lines.append("")
    
    # Define the standard tactic order
    tactic_order = [
        'TA0043', 'TA0042', 'TA0001', 'TA0002', 'TA0003', 'TA0004', 
        'TA0005', 'TA0006', 'TA0007', 'TA0008', 'TA0009', 'TA0011', 
        'TA0010', 'TA0040'
    ]
    
    # Process tactics in the standard order
    for tactic_id in tactic_order:
        if tactic_id not in tactics:
            continue
            
        tactic = tactics[tactic_id]
        
        # Tactic header
        md_lines.append(f"## {tactic_id} {tactic['name']}")
        md_lines.append("")
        md_lines.append(clean_description(tactic['description']))
        md_lines.append("")
        
        # Get techniques for this tactic
        technique_ids = tactic_techniques.get(tactic_id, [])
        sorted_technique_ids = sorted(technique_ids)
        
        for technique_id in sorted_technique_ids:
            if technique_id in techniques:
                technique = techniques[technique_id]
                
                # Technique header
                md_lines.append(f"### {technique_id} {technique['name']}")
                md_lines.append("")
                md_lines.append(clean_description(technique['description']))
                md_lines.append("")
                
                # Get sub-techniques for this technique
                subtechnique_ids = technique_subtechniques.get(technique_id, [])
                sorted_subtechnique_ids = sorted(subtechnique_ids)
                
                for subtechnique_id in sorted_subtechnique_ids:
                    if subtechnique_id in subtechniques:
                        subtechnique = subtechniques[subtechnique_id]
                        
                        # Sub-technique header
                        md_lines.append(f"#### {subtechnique_id} {subtechnique['name']}")
                        md_lines.append("")
                        md_lines.append(clean_description(subtechnique['description']))
                        md_lines.append("")
    
    return "\n".join(md_lines)

def main():
    if len(sys.argv) != 2:
        print("Usage: python parse_attack.py <path_to_enterprise-attack.json>")
        sys.exit(1)
    
    file_path = sys.argv[1]
    
    try:
        # Load the JSON data
        data = load_attack_data(file_path)
        objects = data.get('objects', [])
        
        print(f"Loaded {len(objects)} STIX objects")
        
        # Extract tactics
        print("Extracting tactics...")
        tactics = extract_tactics(objects)
        print(f"Found {len(tactics)} tactics")
        
        # Extract techniques and sub-techniques
        print("Extracting techniques and sub-techniques...")
        techniques, subtechniques = extract_techniques(objects)
        print(f"Found {len(techniques)} techniques and {len(subtechniques)} sub-techniques")
        
        # Build hierarchy mappings
        print("Building tactic-technique relationships...")
        tactic_techniques = build_tactic_technique_mapping(objects, tactics, techniques)
        
        print("Building technique-subtechnique relationships...")
        technique_subtechniques = build_technique_subtechnique_mapping(techniques, subtechniques)
        
        # Print some statistics
        print(f"Tactic-technique mappings: {sum(len(v) for v in tactic_techniques.values())} total relationships")
        print(f"Technique-subtechnique mappings: {sum(len(v) for v in technique_subtechniques.values())} total relationships")
        
        # Generate Markdown
        print("Generating Markdown output...")
        markdown_output = generate_markdown(
            tactics, techniques, subtechniques, 
            tactic_techniques, technique_subtechniques
        )
        
        # Write output file
        output_file = "enterprise_attack_hierarchy.md"
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(markdown_output)
        
        print(f"Markdown hierarchy written to {output_file}")
        print(f"Generated {len(markdown_output.splitlines())} lines of output")
        
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()
